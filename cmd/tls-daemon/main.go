package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/fengtu957/tls-deamon/internal/acme"
	"github.com/fengtu957/tls-deamon/internal/alidns"
	"github.com/fengtu957/tls-deamon/internal/config"
	"github.com/fengtu957/tls-deamon/internal/dashboard"
	"github.com/fengtu957/tls-deamon/internal/qiniu"
	"github.com/fengtu957/tls-deamon/internal/runner"
	"github.com/fengtu957/tls-deamon/internal/state"
)

func main() {
	command, configPath, forceRenew := parseFlags(os.Args[1:])

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	stateManager := state.NewManager(cfg.StateDir)
	if err := stateManager.EnsureLayout(); err != nil {
		logger.Error("prepare state directory", slog.Any("error", err))
		os.Exit(1)
	}

	aliDNSClient := alidns.NewClient(cfg.AliDNS)
	acmeManager := acme.NewManager(cfg.ACME, stateManager, acme.NewAliDNSProvider(aliDNSClient))
	qiniuClient := qiniu.NewClient(cfg.Qiniu)
	service := runner.NewService(cfg, acmeManager, qiniuClient, stateManager, logger)
	service.SetForceRenew(forceRenew)
	dashboardServer := dashboard.NewServer(cfg, service, stateManager)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch command {
	case "run-once":
		if err := service.RunOnce(ctx); err != nil {
			logger.Error("run-once finished with errors", slog.Any("error", err))
			os.Exit(1)
		}
	case "serve":
		if err := dashboardServer.Start(); err != nil {
			logger.Error("start dashboard", slog.Any("error", err), slog.String("listen_addr", cfg.Dashboard.ListenAddr))
			os.Exit(1)
		}
		defer func() { _ = dashboardServer.Shutdown() }()
		logger.Info("dashboard started",
			slog.String("listen_addr", cfg.Dashboard.ListenAddr),
		)
		if err := service.Run(ctx); err != nil {
			logger.Error("service stopped with error", slog.Any("error", err))
			os.Exit(1)
		}
	case "dashboard":
		if err := dashboardServer.Start(); err != nil {
			logger.Error("start dashboard", slog.Any("error", err), slog.String("listen_addr", cfg.Dashboard.ListenAddr))
			os.Exit(1)
		}
		defer func() { _ = dashboardServer.Shutdown() }()
		logger.Info("dashboard started",
			slog.String("listen_addr", cfg.Dashboard.ListenAddr),
		)
		<-ctx.Done()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", command)
		os.Exit(1)
	}
}

func parseFlags(args []string) (string, string, bool) {
	command := "serve"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		command = args[0]
		args = args[1:]
	}

	fs := flag.NewFlagSet(command, flag.ExitOnError)
	configPath := fs.String("config", "config.yaml", "Path to config file")
	forceRenew := fs.Bool("force-renew", false, "Force ACME certificate issuance on the next reconciliation")
	_ = fs.Parse(args)
	return command, *configPath, *forceRenew
}
