package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fengtu957/tls-deamon/internal/acme"
	"github.com/fengtu957/tls-deamon/internal/config"
	"github.com/fengtu957/tls-deamon/internal/runner"
	"github.com/fengtu957/tls-deamon/internal/state"
)

const (
	dashboardUserEnv       = "TLS_DAEMON_DASHBOARD_USERNAME"
	dashboardPasswordEnv   = "TLS_DAEMON_DASHBOARD_PASSWORD"
	dashboardSessionCookie = "tls_daemon_dashboard_session"
	dashboardSessionTTL    = 24 * time.Hour
)

type Server struct {
	cfg        *config.Config
	service    *runner.Service
	state      *state.Manager
	httpServer *http.Server
	auth       *dashboardAuth
}

type payload struct {
	GeneratedAt        string    `json:"generated_at"`
	Uptime             string    `json:"uptime"`
	DashboardAddr      string    `json:"dashboard_addr"`
	AliDNSZone         string    `json:"alidns_zone"`
	AliDNSEndpoint     string    `json:"alidns_endpoint"`
	RenewCheckEvery    string    `json:"renew_check_every"`
	DefaultRenewBefore string    `json:"default_renew_before"`
	RunningNow         bool      `json:"running_now"`
	LastRun            string    `json:"last_run"`
	NextRun            string    `json:"next_run"`
	LastRunError       string    `json:"last_run_error,omitempty"`
	Summary            summary   `json:"summary"`
	Jobs               []jobCard `json:"jobs"`
}

type summary struct {
	TotalJobs int `json:"total_jobs"`
	Healthy   int `json:"healthy"`
	Attention int `json:"attention"`
	Deploying int `json:"deploying"`
}

type jobCard struct {
	Name            string     `json:"name"`
	QiniuDomain     string     `json:"qiniu_domain"`
	CertificateName string     `json:"certificate_name"`
	Status          string     `json:"status"`
	StatusLabel     string     `json:"status_label"`
	StatusTone      string     `json:"status_tone"`
	Message         string     `json:"message"`
	LastRunAt       string     `json:"last_run_at"`
	LastError       string     `json:"last_error,omitempty"`
	Domains         []string   `json:"domains"`
	TXTRecords      []string   `json:"txt_records"`
	RenewBefore     string     `json:"renew_before"`
	RenewSource     string     `json:"renew_source"`
	ForceHTTPS      bool       `json:"force_https"`
	HTTP2Enable     bool       `json:"http2_enable"`
	TLSVersions     []string   `json:"tls_versions"`
	Certificate     certCard   `json:"certificate"`
	Deployment      deployCard `json:"deployment"`
}

type certCard struct {
	Present       bool     `json:"present"`
	CommonName    string   `json:"common_name,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	DNSNames      []string `json:"dns_names,omitempty"`
	ValidFrom     string   `json:"valid_from,omitempty"`
	ValidTo       string   `json:"valid_to,omitempty"`
	Remaining     string   `json:"remaining,omitempty"`
	RemainingTone string   `json:"remaining_tone,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
}

type deployCard struct {
	Present     bool   `json:"present"`
	QiniuCertID string `json:"qiniu_cert_id,omitempty"`
	DeployedAt  string `json:"deployed_at,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type dashboardAuth struct {
	username string
	password string
	sessions map[string]time.Time
	mu       sync.Mutex
}

type loginPage struct {
	Error string
	Next  string
}

func NewServer(cfg *config.Config, service *runner.Service, stateManager *state.Manager) *Server {
	return &Server{
		cfg:     cfg,
		service: service,
		state:   stateManager,
		auth:    loadDashboardAuthFromEnv(),
	}
}

func (s *Server) Start() error {
	listener, err := net.Listen("tcp", s.cfg.Dashboard.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen dashboard %q: %w", s.cfg.Dashboard.ListenAddr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serveHome)
	mux.HandleFunc("/login", s.serveLogin)
	mux.HandleFunc("/logout", s.serveLogout)
	mux.HandleFunc("/api/status", s.serveAPI)
	mux.HandleFunc("/healthz", s.serveHealth)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = s.httpServer.Serve(listener)
	}()

	return nil
}

func (s *Server) Shutdown() error {
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Close()
}

func (s *Server) serveHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}

	page, err := s.snapshot()
	if err != nil {
		http.Error(w, "dashboard snapshot failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := dashboardTemplate.Execute(w, page); err != nil {
		http.Error(w, "render dashboard failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAPIAuth(w, r) {
		return
	}

	page, err := s.snapshot()
	if err != nil {
		http.Error(w, "dashboard snapshot failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(page)
}

func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) serveLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if s.isAuthenticated(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.renderLogin(w, loginPage{Next: sanitizeNext(r.URL.Query().Get("next"))}, http.StatusOK)
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			s.renderLogin(w, loginPage{
				Error: "请求格式错误，请重试。",
				Next:  sanitizeNext(r.FormValue("next")),
			}, http.StatusBadRequest)
			return
		}
		next := sanitizeNext(r.FormValue("next"))
		if next == "" {
			next = "/"
		}
		if !s.auth.match(r.FormValue("username"), r.FormValue("password")) {
			s.renderLogin(w, loginPage{
				Error: "账号或密码错误。",
				Next:  next,
			}, http.StatusUnauthorized)
			return
		}

		token, err := s.auth.createSession()
		if err != nil {
			http.Error(w, "create session failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, s.sessionCookie(token, r.TLS != nil))
		http.Redirect(w, r, next, http.StatusSeeOther)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) serveLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if s.auth != nil {
		if cookie, err := r.Cookie(dashboardSessionCookie); err == nil {
			s.auth.deleteSession(cookie.Value)
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     dashboardSessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.auth == nil || s.isAuthenticated(r) {
		return true
	}
	loginURL := "/login?next=" + url.QueryEscape(r.URL.RequestURI())
	http.Redirect(w, r, loginURL, http.StatusSeeOther)
	return false
}

func (s *Server) requireAPIAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.auth == nil || s.isAuthenticated(r) {
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "authentication required",
		"login": "/login",
	})
	return false
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if s.auth == nil {
		return true
	}
	cookie, err := r.Cookie(dashboardSessionCookie)
	if err != nil {
		return false
	}
	return s.auth.validSession(cookie.Value)
}

func (s *Server) sessionCookie(token string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     dashboardSessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		Expires:  time.Now().Add(dashboardSessionTTL),
	}
}

func (s *Server) renderLogin(w http.ResponseWriter, page loginPage, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := loginTemplate.Execute(w, page); err != nil {
		http.Error(w, "render login failed: "+err.Error(), http.StatusInternalServerError)
	}
}

func loadDashboardAuthFromEnv() *dashboardAuth {
	username := strings.TrimSpace(os.Getenv(dashboardUserEnv))
	password := os.Getenv(dashboardPasswordEnv)
	if username == "" || password == "" {
		return nil
	}
	return &dashboardAuth{
		username: username,
		password: password,
		sessions: make(map[string]time.Time),
	}
}

func (a *dashboardAuth) match(username, password string) bool {
	return subtle.ConstantTimeCompare([]byte(username), []byte(a.username)) == 1 &&
		subtle.ConstantTimeCompare([]byte(password), []byte(a.password)) == 1
}

func (a *dashboardAuth) createSession() (string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[token] = time.Now().Add(dashboardSessionTTL)
	return token, nil
}

func (a *dashboardAuth) validSession(token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	for value, expiresAt := range a.sessions {
		if now.After(expiresAt) {
			delete(a.sessions, value)
		}
	}

	expiresAt, ok := a.sessions[token]
	if !ok {
		return false
	}
	if now.After(expiresAt) {
		delete(a.sessions, token)
		return false
	}
	return true
}

func (a *dashboardAuth) deleteSession(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, token)
}

func sanitizeNext(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return "/"
	}
	return value
}

func (s *Server) snapshot() (*payload, error) {
	runtime := s.service.Snapshot()
	now := time.Now().UTC()
	page := &payload{
		GeneratedAt:        now.Format(time.RFC3339),
		Uptime:             humanDuration(now.Sub(runtime.StartedAt)),
		DashboardAddr:      s.cfg.Dashboard.ListenAddr,
		AliDNSZone:         s.cfg.AliDNS.ZoneName,
		AliDNSEndpoint:     s.cfg.AliDNS.Endpoint,
		RenewCheckEvery:    s.cfg.RenewCheckInterval.String(),
		DefaultRenewBefore: s.cfg.RenewBefore.String(),
		RunningNow:         runtime.RunInProgress,
		LastRun:            formatTime(runtime.LastRunFinishedAt),
		NextRun:            formatTime(runtime.NextRunAt),
		LastRunError:       runtime.LastRunError,
	}

	if runtime.LastRunFinishedAt.IsZero() {
		page.LastRun = "尚无已完成的巡检"
	}
	if runtime.NextRunAt.IsZero() {
		page.NextRun = "当前轮结束后安排"
	}

	var healthy int
	var attention int
	var deploying int

	page.Jobs = make([]jobCard, 0, len(s.cfg.Jobs))
	for _, job := range s.cfg.Jobs {
		card, err := s.buildJobCard(now, job, runtime.Jobs[job.Name])
		if err != nil {
			return nil, err
		}
		switch card.StatusTone {
		case "ok":
			healthy++
		case "run":
			deploying++
		default:
			attention++
		}
		page.Jobs = append(page.Jobs, card)
	}

	sort.Slice(page.Jobs, func(i, j int) bool {
		if page.Jobs[i].StatusTone == page.Jobs[j].StatusTone {
			return page.Jobs[i].Name < page.Jobs[j].Name
		}
		return toneRank(page.Jobs[i].StatusTone) < toneRank(page.Jobs[j].StatusTone)
	})

	page.Summary = summary{
		TotalJobs: len(page.Jobs),
		Healthy:   healthy,
		Attention: attention,
		Deploying: deploying,
	}

	return page, nil
}

func (s *Server) buildJobCard(now time.Time, job config.Job, runtime runner.JobSnapshot) (jobCard, error) {
	card := jobCard{
		Name:            job.Name,
		QiniuDomain:     job.QiniuDomain,
		CertificateName: job.CertificateName,
		Domains:         append([]string(nil), job.Domains...),
		RenewBefore:     effectiveRenewBefore(s.cfg.RenewBefore, job.RenewBefore).String(),
		RenewSource:     renewBeforeSource(job.RenewBefore),
		ForceHTTPS:      job.HTTPS.ForceHTTPS,
		HTTP2Enable:     job.HTTPS.HTTP2Enable,
		TLSVersions:     append([]string(nil), job.HTTPS.TLSVersions...),
		LastRunAt:       formatTime(runtime.LastRunFinishedAt),
		LastError:       runtime.LastError,
		Message:         runtime.Message,
	}

	if card.LastRunAt == "" {
		card.LastRunAt = "尚无已完成的巡检"
	}

	txtRecords, err := expectedTXTRecords(job.Domains)
	if err != nil {
		return jobCard{}, fmt.Errorf("build TXT records for job %q: %w", job.Name, err)
	}
	card.TXTRecords = txtRecords

	card.Status, card.StatusLabel, card.StatusTone = classifyStatus(runtime.Status, runtime.LastError)
	if card.Message == "" {
		card.Message = defaultMessageForStatus(card.Status)
	}

	material, err := s.state.LoadCertificate(job.Name)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return jobCard{}, fmt.Errorf("load certificate for job %q: %w", job.Name, err)
	default:
		leaf, err := state.ParseLeafCertificate(material.CertificatePEM)
		if err != nil {
			return jobCard{}, fmt.Errorf("parse certificate for job %q: %w", job.Name, err)
		}
		fingerprint, err := state.CertificateSHA256(material.CertificatePEM)
		if err != nil {
			return jobCard{}, fmt.Errorf("hash certificate for job %q: %w", job.Name, err)
		}
		card.Certificate = certCard{
			Present:       true,
			CommonName:    leaf.Subject.CommonName,
			Issuer:        leaf.Issuer.CommonName,
			DNSNames:      append([]string(nil), leaf.DNSNames...),
			ValidFrom:     leaf.NotBefore.Format(time.RFC3339),
			ValidTo:       leaf.NotAfter.Format(time.RFC3339),
			Remaining:     humanDuration(leaf.NotAfter.Sub(now)),
			RemainingTone: remainingTone(now, leaf.NotAfter),
			Fingerprint:   shortHash(fingerprint),
		}
		if card.Certificate.CommonName == "" && len(card.Certificate.DNSNames) > 0 {
			card.Certificate.CommonName = card.Certificate.DNSNames[0]
		}
	}

	metadata, err := s.state.LoadMetadata(job.Name)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return jobCard{}, fmt.Errorf("load metadata for job %q: %w", job.Name, err)
	default:
		card.Deployment = deployCard{
			Present:     true,
			QiniuCertID: metadata.QiniuCertID,
			DeployedAt:  formatTime(metadata.DeployedAt),
			Fingerprint: shortHash(metadata.CertificateSHA256),
		}
	}

	if card.Status == "pending" && card.Certificate.Present {
		card.Status = "stored"
		card.StatusLabel = "已缓存"
		card.StatusTone = certificateTone(card.Certificate.RemainingTone)
		card.Message = "本地已经有证书文件，启动守护进程后会继续与七牛状态对齐。"
	}

	if card.Status == "current" && card.Certificate.RemainingTone == "warn" {
		card.StatusTone = "warn"
	}
	if card.Status == "current" && card.Certificate.RemainingTone == "danger" {
		card.StatusTone = "danger"
	}
	if !card.Certificate.Present && card.Status != "running" && card.Status != "failed" {
		card.StatusTone = "warn"
		card.StatusLabel = "缺失"
		card.Message = "本地还没有签发出的证书。"
	}

	return card, nil
}

func expectedTXTRecords(domains []string) ([]string, error) {
	seen := make(map[string]struct{}, len(domains))
	records := make([]string, 0, len(domains))
	for _, domain := range domains {
		record := acme.ChallengeFQDNForDomain(domain)
		key := record
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		records = append(records, record)
	}
	sort.Strings(records)
	return records, nil
}

func effectiveRenewBefore(global, job time.Duration) time.Duration {
	if job > 0 {
		return job
	}
	return global
}

func renewBeforeSource(job time.Duration) string {
	if job > 0 {
		return "任务覆盖"
	}
	return "全局默认"
}

func defaultMessageForStatus(status string) string {
	switch status {
	case "running":
		return "当前有一轮巡检正在执行。"
	case "failed":
		return "最近一次巡检失败。"
	case "current":
		return "证书与已部署状态一致。"
	case "deployed":
		return "新证书已经部署到七牛。"
	default:
		return "等待首次巡检。"
	}
}

func classifyStatus(status, lastError string) (string, string, string) {
	switch status {
	case "running":
		return status, "运行中", "run"
	case "failed":
		return status, "失败", "danger"
	case "deployed":
		return status, "已部署", "ok"
	case "current":
		return status, "正常", "ok"
	case "stored":
		return status, "已缓存", "warn"
	default:
		if lastError != "" {
			return "failed", "失败", "danger"
		}
		return "pending", "待运行", "warn"
	}
}

func certificateTone(remaining string) string {
	switch remaining {
	case "danger":
		return "danger"
	case "warn":
		return "warn"
	default:
		return "ok"
	}
}

func remainingTone(now, expiry time.Time) string {
	if expiry.IsZero() {
		return "warn"
	}
	remaining := expiry.Sub(now)
	switch {
	case remaining <= 0:
		return "danger"
	case remaining <= 7*24*time.Hour:
		return "danger"
	case remaining <= 30*24*time.Hour:
		return "warn"
	default:
		return "ok"
	}
}

func toneRank(tone string) int {
	switch tone {
	case "danger":
		return 0
	case "warn":
		return 1
	case "run":
		return 2
	default:
		return 3
	}
}

func shortHash(value string) string {
	if len(value) <= 12 {
		return value
	}
	return value[:12]
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%d天 %d小时", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%d小时 %d分", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%d分 %d秒", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%d秒", int(d.Seconds()))
	}
}

var dashboardTemplate = template.Must(template.New("dashboard").Funcs(template.FuncMap{
	"join": strings.Join,
}).Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="30">
  <title>TLS 自动续签面板</title>
  <style>
    :root {
      --bg: #f6efe2;
      --panel: rgba(255, 251, 245, 0.84);
      --panel-strong: #fff9ef;
      --line: rgba(75, 48, 21, 0.14);
      --ink: #24130a;
      --muted: #755844;
      --accent: #d95d39;
      --accent-deep: #9f2f1d;
      --ok: #1f7a51;
      --warn: #a65b00;
      --danger: #b02020;
      --run: #295ec8;
      --shadow: 0 18px 40px rgba(85, 46, 18, 0.12);
      --radius: 26px;
      --mono: "SFMono-Regular", "Menlo", "Monaco", "Consolas", monospace;
      --sans: "Avenir Next", "Segoe UI", "PingFang SC", "Hiragino Sans GB", sans-serif;
      --serif: "Iowan Old Style", "Palatino Linotype", "Book Antiqua", Georgia, serif;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      color: var(--ink);
      font-family: var(--sans);
      background:
        radial-gradient(circle at top left, rgba(235, 121, 74, 0.22), transparent 28%),
        radial-gradient(circle at 85% 0%, rgba(255, 204, 120, 0.28), transparent 32%),
        linear-gradient(180deg, #f7f0e5 0%, #f3e5d1 52%, #ead4ba 100%);
      min-height: 100vh;
    }

    body::before {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      background-image:
        linear-gradient(rgba(97, 65, 38, 0.05) 1px, transparent 1px),
        linear-gradient(90deg, rgba(97, 65, 38, 0.05) 1px, transparent 1px);
      background-size: 28px 28px;
      mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.45), transparent 72%);
    }

    .shell {
      width: min(1200px, calc(100vw - 32px));
      margin: 0 auto;
      padding: 32px 0 56px;
    }

    .hero {
      position: relative;
      overflow: hidden;
      border-radius: 32px;
      background:
        linear-gradient(135deg, rgba(255, 249, 239, 0.94), rgba(255, 241, 223, 0.78)),
        linear-gradient(135deg, #fff7ec, #eed2b4);
      border: 1px solid rgba(116, 73, 33, 0.12);
      box-shadow: var(--shadow);
      padding: 28px;
      animation: rise 520ms ease both;
    }

    .hero::after {
      content: "";
      position: absolute;
      right: -60px;
      top: -50px;
      width: 240px;
      height: 240px;
      border-radius: 50%;
      background: radial-gradient(circle, rgba(222, 102, 54, 0.18), rgba(222, 102, 54, 0));
    }

    h1 {
      margin: 0 0 8px;
      font-family: var(--serif);
      font-size: clamp(2.3rem, 5vw, 4.2rem);
      line-height: 0.94;
      letter-spacing: -0.04em;
    }

    .lede {
      max-width: 720px;
      margin: 0;
      color: var(--muted);
      font-size: 1rem;
      line-height: 1.65;
    }

    .hero-grid, .summary-grid, .job-grid {
      display: grid;
      gap: 18px;
    }

    .hero-grid {
      margin-top: 24px;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    }

    .stat, .job, .note {
      background: var(--panel);
      backdrop-filter: blur(10px);
      border: 1px solid var(--line);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
    }

    .stat {
      padding: 18px;
    }

    .eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      padding: 8px 12px;
      border-radius: 999px;
      background: rgba(217, 93, 57, 0.12);
      color: var(--accent-deep);
      font-size: 0.76rem;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      font-weight: 700;
    }

    .label {
      color: var(--muted);
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }

    .value {
      margin-top: 8px;
      font-size: 1.25rem;
      font-weight: 700;
      line-height: 1.2;
    }

    .summary-grid {
      margin-top: 22px;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    }

    .summary-card {
      padding: 18px;
      border-radius: 24px;
      border: 1px solid var(--line);
      background: rgba(255, 249, 242, 0.86);
    }

    .summary-card strong {
      display: block;
      font-size: 2rem;
      margin-top: 8px;
      font-family: var(--serif);
    }

    .section-head {
      display: flex;
      align-items: end;
      justify-content: space-between;
      gap: 16px;
      margin: 28px 0 14px;
    }

    .section-head h2 {
      margin: 0;
      font-family: var(--serif);
      font-size: clamp(1.5rem, 2vw, 2rem);
      letter-spacing: -0.03em;
    }

    .section-head p {
      margin: 0;
      color: var(--muted);
    }

    .job-grid {
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    }

    .job {
      position: relative;
      overflow: hidden;
      padding: 22px;
      animation: rise 620ms ease both;
    }

    .job:nth-child(2) { animation-delay: 60ms; }
    .job:nth-child(3) { animation-delay: 120ms; }
    .job:nth-child(4) { animation-delay: 180ms; }

    .job::before {
      content: "";
      position: absolute;
      inset: 0;
      background: linear-gradient(180deg, rgba(255,255,255,0.16), transparent 35%);
      pointer-events: none;
    }

    .job-top {
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: start;
    }

    .job-title {
      margin: 0;
      font-size: 1.5rem;
      font-family: var(--serif);
      letter-spacing: -0.03em;
    }

    .job-domain {
      margin-top: 6px;
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.9rem;
      word-break: break-all;
    }

    .badge {
      flex: none;
      border-radius: 999px;
      padding: 8px 12px;
      font-size: 0.76rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      font-weight: 700;
      border: 1px solid currentColor;
      background: rgba(255,255,255,0.6);
    }

    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .danger { color: var(--danger); }
    .run { color: var(--run); }

    .job-message {
      margin: 16px 0 0;
      line-height: 1.6;
      color: #442b1c;
    }

    .job-meta {
      display: grid;
      gap: 14px;
      margin-top: 18px;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .slot {
      padding: 14px;
      border-radius: 18px;
      background: rgba(255, 253, 249, 0.82);
      border: 1px solid rgba(93, 55, 25, 0.1);
      min-height: 132px;
    }

    .slot h3 {
      margin: 0 0 10px;
      font-size: 0.85rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--muted);
    }

    .kv {
      margin: 0;
      display: grid;
      gap: 8px;
    }

    .kv div {
      display: grid;
      gap: 4px;
    }

    .kv dt {
      font-size: 0.78rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }

    .kv dd {
      margin: 0;
      font-weight: 600;
      word-break: break-word;
    }

    .mono {
      font-family: var(--mono);
      font-size: 0.86rem;
    }

    .list {
      margin: 0;
      padding-left: 18px;
      line-height: 1.7;
    }

    .records {
      margin-top: 18px;
      border-radius: 20px;
      background: rgba(42, 22, 11, 0.92);
      color: #ffe6ca;
      padding: 16px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,0.06);
    }

    .records h3 {
      margin: 0 0 10px;
      color: #ffd4ad;
      font-size: 0.82rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }

    pre {
      margin: 0;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: var(--mono);
      line-height: 1.7;
      font-size: 0.85rem;
    }

    .note {
      margin-top: 24px;
      padding: 20px 22px;
      line-height: 1.7;
    }

    .note strong {
      display: block;
      margin-bottom: 6px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      font-size: 0.8rem;
      color: var(--accent-deep);
    }

    .logout {
      appearance: none;
      border: 1px solid rgba(116, 73, 33, 0.16);
      background: rgba(255, 251, 245, 0.9);
      color: var(--ink);
      border-radius: 999px;
      padding: 10px 16px;
      font: inherit;
      font-weight: 700;
      cursor: pointer;
    }

    @keyframes rise {
      from {
        opacity: 0;
        transform: translateY(14px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (max-width: 780px) {
      .shell {
        width: min(100vw - 18px, 1200px);
        padding-top: 18px;
      }
      .hero, .job {
        padding: 18px;
      }
      .job-meta {
        grid-template-columns: 1fr;
      }
      .section-head {
        align-items: start;
        flex-direction: column;
      }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <span class="eyebrow">TLS 自动续签 / 七牛 Kodo</span>
      <h1>证书状态面板</h1>
      <p class="lede">这个页面汇总了阿里云 DNS 自动写入的 ACME TXT 验证记录、本地证书状态，以及每个任务最近一次同步到七牛的结果。页面每 30 秒自动刷新一次。</p>

      <div class="hero-grid">
        <article class="stat">
          <div class="label">面板地址</div>
          <div class="value mono">{{.DashboardAddr}}</div>
        </article>
        <article class="stat">
          <div class="label">阿里云托管域</div>
          <div class="value mono">{{.AliDNSZone}}</div>
        </article>
        <article class="stat">
          <div class="label">巡检周期</div>
          <div class="value">{{.RenewCheckEvery}}</div>
        </article>
        <article class="stat">
          <div class="label">默认提前续签</div>
          <div class="value">{{.DefaultRenewBefore}}</div>
        </article>
      </div>

      <div class="summary-grid">
        <article class="summary-card">
          <span class="label">任务数</span>
          <strong>{{.Summary.TotalJobs}}</strong>
        </article>
        <article class="summary-card">
          <span class="label">正常</span>
          <strong>{{.Summary.Healthy}}</strong>
        </article>
        <article class="summary-card">
          <span class="label">需关注</span>
          <strong>{{.Summary.Attention}}</strong>
        </article>
        <article class="summary-card">
          <span class="label">运行中</span>
          <strong>{{if .RunningNow}}是{{else}}{{.Summary.Deploying}}{{end}}</strong>
        </article>
      </div>

      <div class="hero-grid" style="margin-top:18px;">
        <article class="stat">
          <div class="label">生成时间</div>
          <div class="value mono">{{.GeneratedAt}}</div>
        </article>
        <article class="stat">
          <div class="label">运行时长</div>
          <div class="value">{{.Uptime}}</div>
        </article>
        <article class="stat">
          <div class="label">上次巡检</div>
          <div class="value mono">{{.LastRun}}</div>
        </article>
        <article class="stat">
          <div class="label">下次巡检</div>
          <div class="value mono">{{.NextRun}}</div>
        </article>
      </div>
      <form action="/logout" method="post" style="margin-top:18px;">
        <button class="logout" type="submit">退出登录</button>
      </form>
      {{if .LastRunError}}
      <div class="note" style="margin-top:18px;">
        <strong>上次巡检错误</strong>
        <span class="mono">{{.LastRunError}}</span>
      </div>
      {{end}}
    </section>

    <div class="section-head">
      <div>
        <h2>任务概览</h2>
        <p>每张卡片都汇总了运行状态、本地证书材料，以及程序会自动写入的 ACME TXT 验证记录。</p>
      </div>
      <p class="mono">JSON 接口: /api/status</p>
    </div>

    <section class="job-grid">
      {{range .Jobs}}
      <article class="job">
        <div class="job-top">
          <div>
            <h3 class="job-title">{{.Name}}</h3>
            <div class="job-domain">{{.QiniuDomain}}</div>
          </div>
          <span class="badge {{.StatusTone}}">{{.StatusLabel}}</span>
        </div>

        <p class="job-message">{{.Message}}</p>
        {{if .LastError}}
        <p class="job-message mono danger">{{.LastError}}</p>
        {{end}}

        <div class="job-meta">
          <section class="slot">
            <h3>证书</h3>
            {{if .Certificate.Present}}
            <dl class="kv">
              <div><dt>通用名</dt><dd>{{.Certificate.CommonName}}</dd></div>
              <div><dt>签发者</dt><dd>{{.Certificate.Issuer}}</dd></div>
              <div><dt>到期时间</dt><dd class="mono">{{.Certificate.ValidTo}}</dd></div>
              <div><dt>剩余时间</dt><dd class="{{.Certificate.RemainingTone}}">{{.Certificate.Remaining}}</dd></div>
              <div><dt>指纹</dt><dd class="mono">{{.Certificate.Fingerprint}}</dd></div>
            </dl>
            {{else}}
            <p>本地还没有证书文件。</p>
            {{end}}
          </section>

          <section class="slot">
            <h3>部署</h3>
            <dl class="kv">
              <div><dt>证书名称</dt><dd>{{.CertificateName}}</dd></div>
              <div><dt>上次巡检</dt><dd class="mono">{{.LastRunAt}}</dd></div>
              <div><dt>提前续签</dt><dd>{{.RenewBefore}}（{{.RenewSource}}）</dd></div>
              <div><dt>强制 HTTPS</dt><dd>{{if .ForceHTTPS}}开启{{else}}关闭{{end}}</dd></div>
              <div><dt>HTTP/2</dt><dd>{{if .HTTP2Enable}}开启{{else}}关闭{{end}}</dd></div>
              {{if .Deployment.Present}}
              <div><dt>七牛证书 ID</dt><dd class="mono">{{.Deployment.QiniuCertID}}</dd></div>
              <div><dt>部署时间</dt><dd class="mono">{{.Deployment.DeployedAt}}</dd></div>
              <div><dt>部署指纹</dt><dd class="mono">{{.Deployment.Fingerprint}}</dd></div>
              {{end}}
            </dl>
          </section>

          <section class="slot">
            <h3>域名</h3>
            <ul class="list">
              {{range .Domains}}<li class="mono">{{.}}</li>{{end}}
            </ul>
          </section>

          <section class="slot">
            <h3>TLS 配置</h3>
            {{if .TLSVersions}}
            <ul class="list">
              {{range .TLSVersions}}<li class="mono">{{.}}</li>{{end}}
            </ul>
            {{else}}
            <p>使用七牛默认 TLS 版本配置。</p>
            {{end}}
          </section>
        </div>

        <section class="records">
          <h3>自动 TXT 验证记录</h3>
          <pre>{{range .TXTRecords}}{{.}}
{{end}}</pre>
        </section>
      </article>
      {{end}}
    </section>

    <section class="note">
      <strong>运维提示</strong>
      只要业务域名本身托管在阿里云 DNS，程序就会直接在对应的 ACME TXT 记录下自动写入和清理 challenge。面板本身是只读的，建议仅本机访问或放在受保护的反向代理后面。
    </section>
  </main>
</body>
</html>`))

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>登录 TLS 面板</title>
  <style>
    :root {
      --bg: #181818;
      --panel: rgba(32, 27, 23, 0.92);
      --line: rgba(240, 218, 194, 0.12);
      --ink: #f6eadf;
      --muted: #c5a88f;
      --accent: #ff8a3d;
      --danger: #ff7b72;
      --shadow: 0 30px 70px rgba(0, 0, 0, 0.34);
      --sans: "Avenir Next", "Segoe UI", "PingFang SC", "Hiragino Sans GB", sans-serif;
      --serif: "Iowan Old Style", "Palatino Linotype", "Book Antiqua", Georgia, serif;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      color: var(--ink);
      font-family: var(--sans);
      background:
        radial-gradient(circle at top, rgba(255, 138, 61, 0.18), transparent 30%),
        linear-gradient(180deg, #1a1512, #0f0e0d);
    }

    .panel {
      width: min(460px, 100%);
      padding: 30px;
      border-radius: 28px;
      border: 1px solid var(--line);
      background: var(--panel);
      box-shadow: var(--shadow);
    }

    .eyebrow {
      display: inline-block;
      padding: 7px 11px;
      border-radius: 999px;
      background: rgba(255, 138, 61, 0.12);
      color: var(--accent);
      font-size: 0.76rem;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
    }

    h1 {
      margin: 16px 0 10px;
      font-family: var(--serif);
      font-size: clamp(2rem, 7vw, 3.2rem);
      line-height: 0.95;
      letter-spacing: -0.04em;
    }

    p {
      margin: 0;
      line-height: 1.65;
      color: var(--muted);
    }

    form {
      margin-top: 24px;
      display: grid;
      gap: 14px;
    }

    label {
      display: grid;
      gap: 7px;
      font-size: 0.92rem;
      color: var(--muted);
    }

    input {
      width: 100%;
      border: 1px solid rgba(255, 234, 223, 0.12);
      border-radius: 16px;
      background: rgba(255, 250, 245, 0.06);
      color: var(--ink);
      padding: 14px 16px;
      font: inherit;
    }

    input:focus {
      outline: 2px solid rgba(255, 138, 61, 0.4);
      outline-offset: 0;
      border-color: rgba(255, 138, 61, 0.4);
    }

    button {
      appearance: none;
      border: 0;
      border-radius: 999px;
      padding: 14px 18px;
      font: inherit;
      font-weight: 700;
      color: #1b130d;
      background: linear-gradient(135deg, #ffba7b, #ff8a3d);
      cursor: pointer;
    }

    .error {
      margin-top: 16px;
      padding: 12px 14px;
      border-radius: 16px;
      border: 1px solid rgba(255, 123, 114, 0.2);
      background: rgba(255, 123, 114, 0.08);
      color: var(--danger);
    }
  </style>
</head>
<body>
  <main class="panel">
    <span class="eyebrow">Protected Dashboard</span>
    <h1>登录</h1>
    <p>这个 TLS 面板已启用访问控制。输入环境变量中配置的账号和密码后才能查看运行状态。</p>
    {{if .Error}}<div class="error">{{.Error}}</div>{{end}}
    <form method="post" action="/login">
      <input type="hidden" name="next" value="{{.Next}}">
      <label>账号
        <input type="text" name="username" autocomplete="username" required>
      </label>
      <label>密码
        <input type="password" name="password" autocomplete="current-password" required>
      </label>
      <button type="submit">进入面板</button>
    </form>
  </main>
</body>
</html>`))
