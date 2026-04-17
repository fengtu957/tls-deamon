package config

import "testing"

func TestDomainPatternCovers(t *testing.T) {
	tests := []struct {
		pattern string
		host    string
		want    bool
	}{
		{pattern: "assets.example.com", host: "assets.example.com", want: true},
		{pattern: "*.example.com", host: "assets.example.com", want: true},
		{pattern: "*.example.com", host: "deep.assets.example.com", want: false},
		{pattern: "*.example.com", host: "example.com", want: false},
	}

	for _, tt := range tests {
		if got := domainPatternCovers(tt.pattern, tt.host); got != tt.want {
			t.Fatalf("domainPatternCovers(%q, %q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
		}
	}
}

func TestFQDNWithinZone(t *testing.T) {
	if !fqdnWithinZone("acme.example.net.", "example.net") {
		t.Fatalf("expected subdomain to be inside zone")
	}
	if fqdnWithinZone("acme.example.org.", "example.net") {
		t.Fatalf("unexpected zone match")
	}
}

func TestChallengeRecordFQDN(t *testing.T) {
	if got := challengeRecordFQDN("assets.example.com"); got != "_acme-challenge.assets.example.com." {
		t.Fatalf("unexpected challenge FQDN: %s", got)
	}
	if got := challengeRecordFQDN("*.example.com"); got != "_acme-challenge.example.com." {
		t.Fatalf("unexpected wildcard challenge FQDN: %s", got)
	}
}

func TestNormalizeACMEEnvironment(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "", want: ""},
		{input: "staging", want: "staging"},
		{input: "test", want: "staging"},
		{input: "prod", want: "production"},
		{input: "production", want: "production"},
	}

	for _, tt := range tests {
		if got := normalizeACMEEnvironment(tt.input); got != tt.want {
			t.Fatalf("normalizeACMEEnvironment(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestNormalizeTLSPVersion(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "tls1.2", want: "TLSv1.2"},
		{input: "TLSv1.3", want: "TLSv1.3"},
		{input: " tls1.0 ", want: "TLSv1.0"},
		{input: "custom", want: "custom"},
	}

	for _, tt := range tests {
		if got := normalizeTLSPVersion(tt.input); got != tt.want {
			t.Fatalf("normalizeTLSPVersion(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
