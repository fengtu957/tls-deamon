package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fengtu957/tls-deamon/internal/config"
	"github.com/fengtu957/tls-deamon/internal/runner"
	"github.com/fengtu957/tls-deamon/internal/state"
)

func TestServeHomeRendersJobDetails(t *testing.T) {
	cfg := &config.Config{
		StateDir:           t.TempDir(),
		RenewCheckInterval: 12 * time.Hour,
		RenewBefore:        30 * 24 * time.Hour,
		Dashboard: config.DashboardConfig{
			ListenAddr: "127.0.0.1:8080",
		},
		AliDNS: config.AliDNSConfig{
			ZoneName: "example.net",
			Endpoint: "https://alidns.aliyuncs.com",
		},
		Jobs: []config.Job{
			{
				Name:            "kodo-assets",
				CertificateName: "kodo-assets",
				Domains:         []string{"assets.example.com"},
				QiniuDomain:     "assets.example.com",
				RenewBefore:     10 * 24 * time.Hour,
				HTTPS: config.HTTPSConfig{
					ForceHTTPS:  true,
					HTTP2Enable: true,
					TLSVersions: []string{"tls1.2", "tls1.3"},
				},
			},
		},
	}

	stateManager := state.NewManager(cfg.StateDir)
	if err := stateManager.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout returned error: %v", err)
	}

	service := runner.NewService(cfg, nil, nil, stateManager, nil)
	server := NewServer(cfg, service, stateManager)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	recorder := httptest.NewRecorder()
	server.serveHome(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("serveHome status = %d, want %d", recorder.Code, http.StatusOK)
	}

	body := recorder.Body.String()
	for _, expected := range []string{
		"证书状态面板",
		"kodo-assets",
		"assets.example.com",
		"默认提前续签",
		"720h0m0s",
		"240h0m0s（任务覆盖）",
		"自动 TXT 验证记录",
		"_acme-challenge.assets.example.com.",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("rendered dashboard is missing %q", expected)
		}
	}
}

func TestServeAPIIncludesSummary(t *testing.T) {
	cfg := &config.Config{
		StateDir:           t.TempDir(),
		RenewCheckInterval: 12 * time.Hour,
		RenewBefore:        30 * 24 * time.Hour,
		Dashboard: config.DashboardConfig{
			ListenAddr: "127.0.0.1:8080",
		},
		AliDNS: config.AliDNSConfig{
			ZoneName: "example.net",
			Endpoint: "https://alidns.aliyuncs.com",
		},
		Jobs: []config.Job{
			{
				Name:            "kodo-assets",
				CertificateName: "kodo-assets",
				Domains:         []string{"assets.example.com"},
				QiniuDomain:     "assets.example.com",
			},
		},
	}

	stateManager := state.NewManager(cfg.StateDir)
	if err := stateManager.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout returned error: %v", err)
	}

	service := runner.NewService(cfg, nil, nil, stateManager, nil)
	server := NewServer(cfg, service, stateManager)

	request := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	recorder := httptest.NewRecorder()
	server.serveAPI(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("serveAPI status = %d, want %d", recorder.Code, http.StatusOK)
	}

	body := recorder.Body.String()
	for _, expected := range []string{
		`"total_jobs": 1`,
		`"alidns_zone": "example.net"`,
		`"default_renew_before": "720h0m0s"`,
		`"renew_before": "720h0m0s"`,
		`"renew_source": "全局默认"`,
		`"status_label": "缺失"`,
		`"_acme-challenge.assets.example.com."`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("API response is missing %q", expected)
		}
	}
}
