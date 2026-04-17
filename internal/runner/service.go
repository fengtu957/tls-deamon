package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/fengtu957/tls-deamon/internal/acme"
	"github.com/fengtu957/tls-deamon/internal/config"
	"github.com/fengtu957/tls-deamon/internal/qiniu"
	"github.com/fengtu957/tls-deamon/internal/state"
)

type Service struct {
	cfg         *config.Config
	acme        *acme.Manager
	qiniu       *qiniu.Client
	state       *state.Manager
	logger      *slog.Logger
	status      *statusStore
	forceRenew  bool
	reconcileFn func(context.Context, config.Job, bool) (*reconcileOutcome, error)
	reconcile   sync.Mutex
}

func NewService(cfg *config.Config, acmeManager *acme.Manager, qiniuClient *qiniu.Client, stateManager *state.Manager, logger *slog.Logger) *Service {
	jobNames := make([]string, 0, len(cfg.Jobs))
	for _, job := range cfg.Jobs {
		jobNames = append(jobNames, job.Name)
	}

	return &Service{
		cfg:         cfg,
		acme:        acmeManager,
		qiniu:       qiniuClient,
		state:       stateManager,
		logger:      logger,
		status:      newStatusStore(jobNames),
		reconcileFn: nil,
	}
}

func (s *Service) SetForceRenew(force bool) {
	s.forceRenew = force
}

func (s *Service) Run(ctx context.Context) error {
	s.status.setNextRun(time.Now().UTC())
	if err := s.RunOnce(ctx); err != nil {
		s.logger.Error("initial reconciliation finished with errors", slog.Any("error", err))
	}

	ticker := time.NewTicker(s.cfg.RenewCheckInterval)
	defer ticker.Stop()
	s.status.setNextRun(time.Now().UTC().Add(s.cfg.RenewCheckInterval))

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			s.status.clearNextRun()
			if err := s.RunOnce(ctx); err != nil {
				s.logger.Error("scheduled reconciliation finished with errors", slog.Any("error", err))
			}
			s.status.setNextRun(time.Now().UTC().Add(s.cfg.RenewCheckInterval))
		}
	}
}

func (s *Service) RunOnce(ctx context.Context) error {
	s.reconcile.Lock()
	defer s.reconcile.Unlock()

	forceRenew := s.forceRenew
	s.forceRenew = false

	s.status.beginRun()

	var runErrs []error
	for _, job := range s.cfg.Jobs {
		s.status.beginJob(job.Name)
		outcome, err := s.runReconcileJob(ctx, job, forceRenew)
		if err != nil {
			runErrs = append(runErrs, fmt.Errorf("%s: %w", job.Name, err))
			s.status.failJob(job.Name, err)
			s.logger.Error("job failed", slog.String("job", job.Name), slog.Any("error", err))
			continue
		}
		s.status.finishJob(job.Name, outcome.Status, outcome.Message)
	}

	runErr := errors.Join(runErrs...)
	s.status.finishRun(runErr)
	return runErr
}

func (s *Service) Snapshot() Snapshot {
	return s.status.snapshot()
}

type reconcileOutcome struct {
	Status  string
	Message string
}

func (s *Service) runReconcileJob(ctx context.Context, job config.Job, forceRenew bool) (*reconcileOutcome, error) {
	if s.reconcileFn != nil {
		return s.reconcileFn(ctx, job, forceRenew)
	}
	return s.reconcileJob(ctx, job, forceRenew)
}

func (s *Service) reconcileJob(ctx context.Context, job config.Job, forceRenew bool) (*reconcileOutcome, error) {
	renewBefore := s.cfg.RenewBefore
	if job.RenewBefore > 0 {
		renewBefore = job.RenewBefore
	}

	result, err := s.acme.EnsureCertificate(ctx, job, renewBefore, forceRenew)
	if err != nil {
		return nil, err
	}

	leaf, err := state.ParseLeafCertificate(result.Material.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse local certificate: %w", err)
	}
	if err := leaf.VerifyHostname(job.QiniuDomain); err != nil {
		return nil, fmt.Errorf("certificate does not cover qiniu domain %q: %w", job.QiniuDomain, err)
	}

	certificateHash, err := state.CertificateSHA256(result.Material.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("hash certificate: %w", err)
	}

	metadata, err := s.state.LoadMetadata(job.Name)
	needsDeploy := false
	switch {
	case errors.Is(err, os.ErrNotExist):
		needsDeploy = true
	case err != nil:
		return nil, fmt.Errorf("load job metadata: %w", err)
	default:
		needsDeploy = metadata.CertificateSHA256 != certificateHash
	}
	if result.Renewed {
		needsDeploy = true
	}

	if !needsDeploy {
		s.logger.Info("certificate is current",
			slog.String("job", job.Name),
			slog.String("domain", job.QiniuDomain),
			slog.Time("not_after", leaf.NotAfter),
		)
		return &reconcileOutcome{
			Status:  "current",
			Message: "证书有效，且七牛当前使用的就是这份证书。",
		}, nil
	}

	uploadName := fmt.Sprintf("%s-%s", job.CertificateName, time.Now().UTC().Format("20060102T150405Z"))
	certID, err := s.qiniu.UploadCertificate(ctx, qiniu.UploadRequest{
		Name:                 uploadName,
		CommonName:           leaf.Subject.CommonName,
		CertificatePEM:       result.Material.CertificatePEM,
		IssuerCertificatePEM: result.Material.IssuerCertificatePEM,
		PrivateKeyPEM:        result.Material.PrivateKeyPEM,
	})
	if err != nil {
		return nil, fmt.Errorf("upload certificate to qiniu: %w", err)
	}

	if err := s.qiniu.ApplyCertificate(ctx, job.QiniuDomain, certID, job.HTTPS); err != nil {
		return nil, fmt.Errorf("apply certificate to domain %q: %w", job.QiniuDomain, err)
	}

	if err := s.state.SaveMetadata(job.Name, state.JobMetadata{
		QiniuCertID:       certID,
		DeployedAt:        time.Now().UTC(),
		CertificateSHA256: certificateHash,
		NotAfter:          leaf.NotAfter,
	}); err != nil {
		return nil, fmt.Errorf("save job metadata: %w", err)
	}

	s.logger.Info("certificate deployed",
		slog.String("job", job.Name),
		slog.String("domain", job.QiniuDomain),
		slog.String("cert_id", certID),
		slog.Time("not_after", leaf.NotAfter),
	)
	return &reconcileOutcome{
		Status:  "deployed",
		Message: "已上传新证书，并完成七牛 HTTPS 配置切换。",
	}, nil
}
