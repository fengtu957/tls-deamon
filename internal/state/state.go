package state

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type CertificateMaterial struct {
	CertificatePEM       []byte
	PrivateKeyPEM        []byte
	IssuerCertificatePEM []byte
}

type JobMetadata struct {
	QiniuCertID       string    `json:"qiniu_cert_id"`
	DeployedAt        time.Time `json:"deployed_at"`
	CertificateSHA256 string    `json:"certificate_sha256"`
	NotAfter          time.Time `json:"not_after"`
}

type Manager struct {
	root string
}

func NewManager(root string) *Manager {
	return &Manager{root: root}
}

func (m *Manager) EnsureLayout() error {
	dirs := []string{
		m.root,
		filepath.Join(m.root, "account"),
		filepath.Join(m.root, "jobs"),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create state dir %q: %w", dir, err)
		}
	}
	return nil
}

func (m *Manager) LoadAccountKey() (crypto.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Join(m.root, "account", "private_key.pem"))
	if err != nil {
		return nil, err
	}
	return parsePrivateKeyPEM(raw)
}

func (m *Manager) SaveAccountKey(key crypto.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal account key: %w", err)
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return writeFileAtomic(filepath.Join(m.root, "account", "private_key.pem"), pem.EncodeToMemory(block), 0o600)
}

func (m *Manager) LoadCertificate(job string) (*CertificateMaterial, error) {
	jobDir := m.jobDir(job)

	certPEM, err := os.ReadFile(filepath.Join(jobDir, "cert.pem"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(jobDir, "key.pem"))
	if err != nil {
		return nil, err
	}

	issuerPEM, err := os.ReadFile(filepath.Join(jobDir, "issuer.pem"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	return &CertificateMaterial{
		CertificatePEM:       certPEM,
		PrivateKeyPEM:        keyPEM,
		IssuerCertificatePEM: issuerPEM,
	}, nil
}

func (m *Manager) SaveCertificate(job string, material CertificateMaterial) error {
	jobDir := m.jobDir(job)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		return fmt.Errorf("create job dir: %w", err)
	}

	if err := writeFileAtomic(filepath.Join(jobDir, "cert.pem"), material.CertificatePEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(jobDir, "key.pem"), material.PrivateKeyPEM, 0o600); err != nil {
		return err
	}
	if len(material.IssuerCertificatePEM) > 0 {
		if err := writeFileAtomic(filepath.Join(jobDir, "issuer.pem"), material.IssuerCertificatePEM, 0o600); err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) LoadMetadata(job string) (*JobMetadata, error) {
	raw, err := os.ReadFile(filepath.Join(m.jobDir(job), "metadata.json"))
	if err != nil {
		return nil, err
	}

	var metadata JobMetadata
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil, fmt.Errorf("decode metadata: %w", err)
	}
	return &metadata, nil
}

func (m *Manager) SaveMetadata(job string, metadata JobMetadata) error {
	jobDir := m.jobDir(job)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		return fmt.Errorf("create job dir: %w", err)
	}

	raw, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("encode metadata: %w", err)
	}

	return writeFileAtomic(filepath.Join(jobDir, "metadata.json"), append(raw, '\n'), 0o600)
}

func ParseLeafCertificate(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate found in PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

func CertificateSHA256(pemBytes []byte) (string, error) {
	cert, err := ParseLeafCertificate(pemBytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func (m *Manager) jobDir(job string) string {
	return filepath.Join(m.root, "jobs", job)
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}

	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}

func parsePrivateKeyPEM(raw []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no private key found in PEM")
	}

	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	return nil, errors.New("unsupported private key format")
}
