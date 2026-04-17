package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"github.com/fengtu957/tls-deamon/internal/config"
	"github.com/fengtu957/tls-deamon/internal/state"
)

type Result struct {
	Material *state.CertificateMaterial
	NotAfter time.Time
	Renewed  bool
}

type Manager struct {
	cfg      config.ACMEConfig
	state    *state.Manager
	provider challenge.Provider

	mu     sync.Mutex
	client *lego.Client
}

type user struct {
	email        string
	privateKey   crypto.PrivateKey
	registration *registration.Resource
}

func NewManager(cfg config.ACMEConfig, stateManager *state.Manager, provider challenge.Provider) *Manager {
	return &Manager{
		cfg:      cfg,
		state:    stateManager,
		provider: provider,
	}
}

func (m *Manager) EnsureCertificate(ctx context.Context, job config.Job, renewBefore time.Duration, forceRenew bool) (*Result, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	if !forceRenew {
		existingMaterial, err := m.state.LoadCertificate(job.Name)
		if err == nil {
			leaf, parseErr := state.ParseLeafCertificate(existingMaterial.CertificatePEM)
			if parseErr == nil && time.Until(leaf.NotAfter) > renewBefore {
				return &Result{
					Material: existingMaterial,
					NotAfter: leaf.NotAfter,
					Renewed:  false,
				}, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load certificate: %w", err)
		}
	}

	client, err := m.legoClient()
	if err != nil {
		return nil, err
	}

	request := certificate.ObtainRequest{
		Domains: job.Domains,
		Bundle:  true,
	}

	resource, err := client.Certificate.Obtain(request)
	if err != nil {
		return nil, fmt.Errorf("obtain certificate for job %q: %w", job.Name, err)
	}

	material := &state.CertificateMaterial{
		CertificatePEM:       resource.Certificate,
		PrivateKeyPEM:        resource.PrivateKey,
		IssuerCertificatePEM: resource.IssuerCertificate,
	}
	if err := m.state.SaveCertificate(job.Name, *material); err != nil {
		return nil, fmt.Errorf("save certificate: %w", err)
	}

	leaf, err := state.ParseLeafCertificate(material.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}

	return &Result{
		Material: material,
		NotAfter: leaf.NotAfter,
		Renewed:  true,
	}, nil
}

func (m *Manager) legoClient() (*lego.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.client != nil {
		return m.client, nil
	}

	privateKey, err := m.state.LoadAccountKey()
	if errors.Is(err, os.ErrNotExist) {
		privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ACME account key: %w", err)
		}
		if err := m.state.SaveAccountKey(privateKey); err != nil {
			return nil, fmt.Errorf("save ACME account key: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("load ACME account key: %w", err)
	}

	account := &user{
		email:      m.cfg.Email,
		privateKey: privateKey,
	}

	legoConfig := lego.NewConfig(account)
	legoConfig.CADirURL = m.cfg.DirectoryURL
	legoConfig.Certificate.KeyType = parseCertificateKeyType(m.cfg.CertificateKeyType)

	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("create lego client: %w", err)
	}

	var options []dns01.ChallengeOption
	if m.cfg.PropagationWait > 0 {
		options = append(options, dns01.PropagationWait(m.cfg.PropagationWait, true))
	}
	if err := client.Challenge.SetDNS01Provider(m.provider, options...); err != nil {
		return nil, fmt.Errorf("set DNS-01 provider: %w", err)
	}

	reg, err := client.Registration.ResolveAccountByKey()
	if err != nil {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register ACME account: %w", err)
		}
	}
	account.registration = reg

	m.client = client
	return client, nil
}

func parseCertificateKeyType(value string) certcrypto.KeyType {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "rsa4096":
		return certcrypto.RSA4096
	case "ec256", "ecdsa256":
		return certcrypto.EC256
	case "ec384", "ecdsa384":
		return certcrypto.EC384
	default:
		return certcrypto.RSA2048
	}
}

func (u *user) GetEmail() string {
	return u.email
}

func (u *user) GetRegistration() *registration.Resource {
	return u.registration
}

func (u *user) GetPrivateKey() crypto.PrivateKey {
	return u.privateKey
}
