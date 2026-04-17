package qiniu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/qiniu/go-sdk/v7/auth"

	"github.com/fengtu957/tls-deamon/internal/config"
)

type Client struct {
	credentials   *auth.Credentials
	certAPIBase   string
	domainAPIBase string
	httpClient    *http.Client
}

type UploadRequest struct {
	Name                 string
	CommonName           string
	CertificatePEM       []byte
	IssuerCertificatePEM []byte
	PrivateKeyPEM        []byte
}

type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("qiniu API error: status=%d body=%s", e.StatusCode, e.Body)
}

func NewClient(cfg config.QiniuConfig) *Client {
	return &Client{
		credentials:   auth.New(cfg.AccessKey, cfg.SecretKey),
		certAPIBase:   strings.TrimRight(cfg.CertAPIBase, "/"),
		domainAPIBase: strings.TrimRight(cfg.DomainAPIBase, "/"),
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
		},
	}
}

func (c *Client) UploadCertificate(ctx context.Context, request UploadRequest) (string, error) {
	chain := append([]byte{}, request.CertificatePEM...)
	if len(request.IssuerCertificatePEM) > 0 {
		chain = append(chain, '\n')
		chain = append(chain, request.IssuerCertificatePEM...)
	}

	payload := struct {
		Name       string `json:"name"`
		CommonName string `json:"common_name,omitempty"`
		PRI        string `json:"pri"`
		CA         string `json:"ca"`
	}{
		Name:       request.Name,
		CommonName: request.CommonName,
		PRI:        string(request.PrivateKeyPEM),
		CA:         string(chain),
	}

	var response struct {
		CertID    string `json:"certID"`
		CertIDAlt string `json:"certId"`
	}
	if err := c.doJSON(ctx, http.MethodPost, c.certAPIBase, "/sslcert", payload, &response); err != nil {
		return "", err
	}

	if response.CertID != "" {
		return response.CertID, nil
	}
	if response.CertIDAlt != "" {
		return response.CertIDAlt, nil
	}
	return "", fmt.Errorf("qiniu upload certificate: missing cert ID in response")
}

func (c *Client) ApplyCertificate(ctx context.Context, domain, certID string, https config.HTTPSConfig) error {
	updatePayload := struct {
		CertID      string `json:"certId"`
		ForceHTTPS  bool   `json:"forceHttps"`
		HTTP2Enable bool   `json:"http2Enable"`
	}{
		CertID:      certID,
		ForceHTTPS:  https.ForceHTTPS,
		HTTP2Enable: https.HTTP2Enable,
	}

	path := "/domain/" + domain + "/httpsconf"
	if err := c.doJSON(ctx, http.MethodPut, c.domainAPIBase, path, updatePayload, nil); err == nil {
		return nil
	} else {
		apiErr, ok := err.(*APIError)
		if !ok || apiErr.StatusCode < 400 || apiErr.StatusCode >= 500 {
			return err
		}
	}

	createPayload := struct {
		CertID      string   `json:"certId"`
		ForceHTTPS  bool     `json:"forceHttps"`
		HTTP2Enable bool     `json:"http2Enable"`
		TLSVersions []string `json:"tlsVersions,omitempty"`
	}{
		CertID:      certID,
		ForceHTTPS:  https.ForceHTTPS,
		HTTP2Enable: https.HTTP2Enable,
		TLSVersions: https.TLSVersions,
	}

	return c.doJSON(ctx, http.MethodPut, c.domainAPIBase, "/domain/"+domain+"/sslize", createPayload, nil)
}

func (c *Client) doJSON(ctx context.Context, method, baseURL, path string, payload any, output any) error {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal qiniu request: %w", err)
		}
	}

	reader := bytes.NewReader(body)
	request, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("build qiniu request: %w", err)
	}
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("X-Qiniu-Date", time.Now().UTC().Format("20060102T150405Z"))

	if err := c.credentials.AddToken(auth.TokenQiniu, request); err != nil {
		return fmt.Errorf("sign qiniu request: %w", err)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("call qiniu API: %w", err)
	}
	defer response.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read qiniu response: %w", err)
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return &APIError{
			StatusCode: response.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}

	if output == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, output); err != nil {
		return fmt.Errorf("decode qiniu response: %w", err)
	}
	return nil
}
