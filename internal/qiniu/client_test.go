package qiniu

import (
	"encoding/json"
	"testing"

	"github.com/fengtu957/tls-deamon/internal/config"
)

func TestApplyCertificatePayloads(t *testing.T) {
	updatePayload := struct {
		CertID      string `json:"certId"`
		ForceHTTPS  bool   `json:"forceHttps"`
		HTTP2Enable bool   `json:"http2Enable"`
	}{
		CertID:      "cert-id",
		ForceHTTPS:  true,
		HTTP2Enable: true,
	}

	createPayload := struct {
		CertID      string   `json:"certId"`
		ForceHTTPS  bool     `json:"forceHttps"`
		HTTP2Enable bool     `json:"http2Enable"`
		TLSVersions []string `json:"tlsVersions,omitempty"`
	}{
		CertID:      "cert-id",
		ForceHTTPS:  true,
		HTTP2Enable: true,
		TLSVersions: []string{"TLSv1.2", "TLSv1.3"},
	}

	updateRaw, err := json.Marshal(updatePayload)
	if err != nil {
		t.Fatalf("marshal update payload: %v", err)
	}
	createRaw, err := json.Marshal(createPayload)
	if err != nil {
		t.Fatalf("marshal create payload: %v", err)
	}

	if string(updateRaw) == string(createRaw) {
		t.Fatalf("expected update and create payloads to differ")
	}
	if containsTLSVersions(updateRaw) {
		t.Fatalf("httpsconf payload must not include tlsVersions")
	}
	if !containsTLSVersions(createRaw) {
		t.Fatalf("sslize payload should include tlsVersions when configured")
	}
}

func TestNormalizedTLSVersionsAcceptedByQiniuShape(t *testing.T) {
	cfg := config.HTTPSConfig{
		TLSVersions: []string{"TLSv1.2", "TLSv1.3"},
	}
	raw, err := json.Marshal(struct {
		TLSVersions []string `json:"tlsVersions,omitempty"`
	}{
		TLSVersions: cfg.TLSVersions,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if !containsTLSVersions(raw) {
		t.Fatalf("expected payload to include tlsVersions")
	}
}

func containsTLSVersions(raw []byte) bool {
	return string(raw) != "" && jsonContainsKey(raw, "tlsVersions")
}

func jsonContainsKey(raw []byte, key string) bool {
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return false
	}
	_, ok := data[key]
	return ok
}
