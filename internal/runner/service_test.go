package runner

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/fengtu957/tls-deamon/internal/config"
)

func TestForceRenewAppliesOnlyToInitialRun(t *testing.T) {
	service := &Service{
		cfg: &config.Config{
			RenewCheckInterval: time.Hour,
			Jobs: []config.Job{
				{Name: "job-1"},
				{Name: "job-2"},
			},
		},
		logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		status:     newStatusStore([]string{"job-1", "job-2"}),
		forceRenew: true,
	}

	var calls []bool
	service.reconcileFn = func(ctx context.Context, job config.Job, forceRenew bool) (*reconcileOutcome, error) {
		calls = append(calls, forceRenew)
		return &reconcileOutcome{Status: "ok", Message: ""}, nil
	}

	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("len(calls) = %d, want 2", len(calls))
	}
	for idx, forceRenew := range calls {
		if !forceRenew {
			t.Fatalf("calls[%d] = false, want true", idx)
		}
	}

	service.forceRenew = false
	calls = calls[:0]
	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce() second error = %v", err)
	}
	for idx, forceRenew := range calls {
		if forceRenew {
			t.Fatalf("calls[%d] = true, want false", idx)
		}
	}
}
