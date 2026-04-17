package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultStateDir            = "./state"
	defaultRenewCheckInterval  = 12 * time.Hour
	defaultRenewBefore         = 30 * 24 * time.Hour
	defaultDashboardListenAddr = "127.0.0.1:8080"
	defaultACMEEnvironment     = "staging"
	letsEncryptStagingURL      = "https://acme-staging-v02.api.letsencrypt.org/directory"
	letsEncryptProductionURL   = "https://acme-v02.api.letsencrypt.org/directory"
	defaultPropagationWait     = 10 * time.Second
	defaultAliDNSEndpoint      = "https://alidns.aliyuncs.com"
	defaultAliDNSLine          = "default"
	defaultAliDNSTTL           = 600
	defaultQiniuCertAPIBase    = "https://fusion.qiniuapi.com"
	defaultQiniuDomainAPIBase  = "https://api.qiniu.com"
	defaultHTTPTimeout         = 30 * time.Second
)

type Config struct {
	StateDir           string          `yaml:"state_dir"`
	RenewCheckInterval time.Duration   `yaml:"renew_check_interval"`
	RenewBefore        time.Duration   `yaml:"renew_before"`
	Dashboard          DashboardConfig `yaml:"dashboard"`
	ACME               ACMEConfig      `yaml:"acme"`
	AliDNS             AliDNSConfig    `yaml:"alidns"`
	Qiniu              QiniuConfig     `yaml:"qiniu"`
	Jobs               []Job           `yaml:"jobs"`
}

type DashboardConfig struct {
	ListenAddr string `yaml:"listen_addr"`
}

type ACMEConfig struct {
	Email              string        `yaml:"email"`
	Environment        string        `yaml:"environment"`
	DirectoryURL       string        `yaml:"directory_url"`
	PropagationWait    time.Duration `yaml:"propagation_wait"`
	CertificateKeyType string        `yaml:"certificate_key_type"`
}

type AliDNSConfig struct {
	AccessKey string        `yaml:"access_key"`
	SecretKey string        `yaml:"secret_key"`
	Endpoint  string        `yaml:"endpoint"`
	ZoneName  string        `yaml:"zone_name"`
	Line      string        `yaml:"line"`
	TTL       int           `yaml:"ttl"`
	Timeout   time.Duration `yaml:"timeout"`
}

type QiniuConfig struct {
	AccessKey     string        `yaml:"access_key"`
	SecretKey     string        `yaml:"secret_key"`
	CertAPIBase   string        `yaml:"cert_api_base"`
	DomainAPIBase string        `yaml:"domain_api_base"`
	Timeout       time.Duration `yaml:"timeout"`
}

type Job struct {
	Name            string        `yaml:"name"`
	CertificateName string        `yaml:"certificate_name"`
	Domains         []string      `yaml:"domains"`
	QiniuDomain     string        `yaml:"qiniu_domain"`
	RenewBefore     time.Duration `yaml:"renew_before"`
	HTTPS           HTTPSConfig   `yaml:"https"`
}

type HTTPSConfig struct {
	ForceHTTPS  bool     `yaml:"force_https"`
	HTTP2Enable bool     `yaml:"http2_enable"`
	TLSVersions []string `yaml:"tls_versions"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}

	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.StateDir == "" {
		c.StateDir = defaultStateDir
	}
	if c.RenewCheckInterval <= 0 {
		c.RenewCheckInterval = defaultRenewCheckInterval
	}
	if c.RenewBefore <= 0 {
		c.RenewBefore = defaultRenewBefore
	}
	if c.Dashboard.ListenAddr == "" {
		c.Dashboard.ListenAddr = defaultDashboardListenAddr
	}
	c.ACME.Environment = normalizeACMEEnvironment(c.ACME.Environment)
	if c.ACME.Environment == "" {
		c.ACME.Environment = defaultACMEEnvironment
	}
	if c.ACME.DirectoryURL == "" {
		switch c.ACME.Environment {
		case "production":
			c.ACME.DirectoryURL = letsEncryptProductionURL
		case "staging":
			c.ACME.DirectoryURL = letsEncryptStagingURL
		}
	}
	if c.ACME.PropagationWait <= 0 {
		c.ACME.PropagationWait = defaultPropagationWait
	}
	if c.AliDNS.Endpoint == "" {
		c.AliDNS.Endpoint = defaultAliDNSEndpoint
	}
	if c.AliDNS.Line == "" {
		c.AliDNS.Line = defaultAliDNSLine
	}
	if c.AliDNS.TTL <= 0 {
		c.AliDNS.TTL = defaultAliDNSTTL
	}
	if c.AliDNS.Timeout <= 0 {
		c.AliDNS.Timeout = defaultHTTPTimeout
	}
	if c.Qiniu.CertAPIBase == "" {
		c.Qiniu.CertAPIBase = defaultQiniuCertAPIBase
	}
	if c.Qiniu.DomainAPIBase == "" {
		c.Qiniu.DomainAPIBase = defaultQiniuDomainAPIBase
	}
	if c.Qiniu.Timeout <= 0 {
		c.Qiniu.Timeout = defaultHTTPTimeout
	}
}

func (c *Config) validate() error {
	var validationErrs []error

	if c.ACME.Email == "" {
		validationErrs = append(validationErrs, errors.New("acme.email is required"))
	}
	if c.ACME.Environment != "staging" && c.ACME.Environment != "production" {
		if c.ACME.DirectoryURL == "" {
			validationErrs = append(validationErrs, fmt.Errorf("acme.environment %q is invalid; use staging or production", c.ACME.Environment))
		}
	}
	if c.AliDNS.AccessKey == "" {
		validationErrs = append(validationErrs, errors.New("alidns.access_key is required"))
	}
	if c.AliDNS.SecretKey == "" {
		validationErrs = append(validationErrs, errors.New("alidns.secret_key is required"))
	}
	if c.AliDNS.ZoneName == "" {
		validationErrs = append(validationErrs, errors.New("alidns.zone_name is required"))
	} else {
		c.AliDNS.ZoneName = normalizeHostname(c.AliDNS.ZoneName)
	}
	if c.Qiniu.AccessKey == "" {
		validationErrs = append(validationErrs, errors.New("qiniu.access_key is required"))
	}
	if c.Qiniu.SecretKey == "" {
		validationErrs = append(validationErrs, errors.New("qiniu.secret_key is required"))
	}
	if len(c.Jobs) == 0 {
		validationErrs = append(validationErrs, errors.New("at least one job is required"))
	}

	seen := make(map[string]struct{}, len(c.Jobs))
	for i := range c.Jobs {
		job := &c.Jobs[i]
		job.Name = strings.TrimSpace(job.Name)
		job.CertificateName = strings.TrimSpace(job.CertificateName)
		job.QiniuDomain = normalizeHostname(job.QiniuDomain)
		for idx, domain := range job.Domains {
			job.Domains[idx] = normalizeDomainSpec(domain)
		}
		for idx, version := range job.HTTPS.TLSVersions {
			job.HTTPS.TLSVersions[idx] = normalizeTLSPVersion(version)
		}

		if job.Name == "" {
			validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].name is required", i))
		}
		if _, exists := seen[job.Name]; exists {
			validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].name %q is duplicated", i, job.Name))
		}
		seen[job.Name] = struct{}{}

		if job.CertificateName == "" {
			job.CertificateName = job.Name
		}
		if len(job.Domains) == 0 {
			validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].domains is required", i))
		}
		if job.QiniuDomain == "" {
			validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].qiniu_domain is required", i))
		}

		if job.QiniuDomain != "" && len(job.Domains) > 0 && !jobCoversDomain(job.Domains, job.QiniuDomain) {
			validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].domains does not cover qiniu_domain %q", i, job.QiniuDomain))
		}

		for _, domain := range job.Domains {
			challengeName := challengeRecordFQDN(domain)
			if c.AliDNS.ZoneName != "" && !fqdnWithinZone(challengeName, c.AliDNS.ZoneName) {
				validationErrs = append(validationErrs, fmt.Errorf("jobs[%d].domains entry %q is outside alidns.zone_name %q for direct TXT validation", i, domain, c.AliDNS.ZoneName))
			}
		}
	}

	return errors.Join(validationErrs...)
}

func normalizeFQDN(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	value = strings.TrimSuffix(value, ".")
	return value + "."
}

func normalizeHostname(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	return strings.TrimSuffix(value, ".")
}

func normalizeDomainSpec(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	return strings.TrimSuffix(value, ".")
}

func normalizeACMEEnvironment(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	switch value {
	case "", "staging", "stage", "test", "testing":
		if value == "" {
			return ""
		}
		return "staging"
	case "production", "prod", "live":
		return "production"
	default:
		return value
	}
}

func normalizeTLSPVersion(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	switch value {
	case "tls1", "tls1.0", "tlsv1", "tlsv1.0":
		return "TLSv1.0"
	case "tls1.1", "tlsv1.1":
		return "TLSv1.1"
	case "tls1.2", "tlsv1.2":
		return "TLSv1.2"
	case "tls1.3", "tlsv1.3":
		return "TLSv1.3"
	default:
		return strings.TrimSpace(value)
	}
}

func challengeRecordFQDN(domain string) string {
	domain = normalizeDomainSpec(domain)
	domain = strings.TrimPrefix(domain, "*.")
	return normalizeFQDN("_acme-challenge." + domain)
}

func jobCoversDomain(patterns []string, host string) bool {
	for _, pattern := range patterns {
		if domainPatternCovers(pattern, host) {
			return true
		}
	}
	return false
}

func domainPatternCovers(pattern string, host string) bool {
	pattern = normalizeDomainSpec(pattern)
	host = normalizeHostname(host)
	if pattern == host {
		return true
	}

	if !strings.HasPrefix(pattern, "*.") {
		return false
	}

	suffix := strings.TrimPrefix(pattern, "*.")
	if !strings.HasSuffix(host, "."+suffix) {
		return false
	}

	label := strings.TrimSuffix(host, "."+suffix)
	return label != "" && !strings.Contains(label, ".")
}

func fqdnWithinZone(name string, zone string) bool {
	name = normalizeFQDN(name)
	zone = normalizeFQDN(zone)
	name = strings.TrimSuffix(name, ".")
	zone = strings.TrimSuffix(zone, ".")
	return name == zone || strings.HasSuffix(name, "."+zone)
}
