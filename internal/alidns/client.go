package alidns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fengtu957/tls-deamon/internal/config"
)

const version = "2015-01-09"

type Client struct {
	accessKey string
	secretKey string
	endpoint  string
	zoneName  string
	line      string
	ttl       int
	http      *http.Client
}

type Record struct {
	RecordID string `json:"RecordId"`
	RR       string `json:"RR"`
	Type     string `json:"Type"`
	Value    string `json:"Value"`
	Line     string `json:"Line"`
}

type apiError struct {
	Code      string `json:"Code"`
	Message   string `json:"Message"`
	RequestID string `json:"RequestId"`
}

func (e *apiError) Error() string {
	if e.RequestID == "" {
		return fmt.Sprintf("alidns API error: %s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("alidns API error: %s: %s (request_id=%s)", e.Code, e.Message, e.RequestID)
}

func NewClient(cfg config.AliDNSConfig) *Client {
	return &Client{
		accessKey: cfg.AccessKey,
		secretKey: cfg.SecretKey,
		endpoint:  strings.TrimRight(cfg.Endpoint, "/"),
		zoneName:  normalizeHostname(cfg.ZoneName),
		line:      cfg.Line,
		ttl:       cfg.TTL,
		http: &http.Client{
			Timeout: cfg.Timeout,
		},
	}
}

func (c *Client) EnsureTXT(ctx context.Context, fqdn string, value string) (string, error) {
	records, err := c.DescribeTXTRecords(ctx, fqdn)
	if err != nil {
		return "", err
	}
	for _, record := range records {
		if record.Value == value && strings.EqualFold(record.Line, c.line) {
			return record.RecordID, nil
		}
	}

	rr, err := c.relativeRR(fqdn)
	if err != nil {
		return "", err
	}

	var response struct {
		RecordID string `json:"RecordId"`
	}
	if err := c.call(ctx, map[string]string{
		"Action":     "AddDomainRecord",
		"DomainName": c.zoneName,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      value,
		"Line":       c.line,
		"TTL":        strconv.Itoa(c.ttl),
	}, &response); err != nil {
		return "", err
	}
	if response.RecordID == "" {
		return "", fmt.Errorf("alidns AddDomainRecord returned empty record id")
	}
	return response.RecordID, nil
}

func (c *Client) DeleteTXT(ctx context.Context, fqdn string, value string, recordID string) error {
	if recordID != "" {
		return c.deleteRecord(ctx, recordID)
	}

	records, err := c.DescribeTXTRecords(ctx, fqdn)
	if err != nil {
		return err
	}
	for _, record := range records {
		if record.Value != value {
			continue
		}
		if err := c.deleteRecord(ctx, record.RecordID); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) DescribeTXTRecords(ctx context.Context, fqdn string) ([]Record, error) {
	subdomain := normalizeHostname(fqdn)
	var records []Record
	pageNumber := 1

	for {
		var response struct {
			PageNumber    int `json:"PageNumber"`
			PageSize      int `json:"PageSize"`
			TotalCount    int `json:"TotalCount"`
			DomainRecords struct {
				Record []Record `json:"Record"`
			} `json:"DomainRecords"`
		}
		if err := c.call(ctx, map[string]string{
			"Action":     "DescribeSubDomainRecords",
			"SubDomain":  subdomain,
			"Type":       "TXT",
			"PageNumber": strconv.Itoa(pageNumber),
			"PageSize":   "500",
			"Lang":       "en",
		}, &response); err != nil {
			return nil, err
		}

		records = append(records, response.DomainRecords.Record...)
		if response.PageNumber*response.PageSize >= response.TotalCount || len(response.DomainRecords.Record) == 0 {
			break
		}
		pageNumber++
	}

	return records, nil
}

func (c *Client) deleteRecord(ctx context.Context, recordID string) error {
	return c.call(ctx, map[string]string{
		"Action":   "DeleteDomainRecord",
		"RecordId": recordID,
	}, nil)
}

func (c *Client) call(ctx context.Context, params map[string]string, out any) error {
	params = cloneParams(params)
	params["AccessKeyId"] = c.accessKey
	params["Format"] = "JSON"
	params["SignatureMethod"] = "HMAC-SHA1"
	params["SignatureNonce"] = randomNonce()
	params["SignatureVersion"] = "1.0"
	params["Timestamp"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	params["Version"] = version

	params["Signature"] = sign(params, c.secretKey)

	endpoint, err := url.Parse(c.endpoint)
	if err != nil {
		return fmt.Errorf("parse alidns endpoint: %w", err)
	}
	query := endpoint.Query()
	for key, value := range params {
		query.Set(key, value)
	}
	endpoint.RawQuery = query.Encode()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("build alidns request: %w", err)
	}

	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("call alidns: %w", err)
	}
	defer response.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read alidns response: %w", err)
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("alidns HTTP error: status=%d body=%s", response.StatusCode, strings.TrimSpace(string(raw)))
	}

	var apiErr apiError
	if err := json.Unmarshal(raw, &apiErr); err == nil && apiErr.Code != "" {
		return &apiErr
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode alidns response: %w", err)
	}
	return nil
}

func (c *Client) relativeRR(fqdn string) (string, error) {
	host := normalizeHostname(fqdn)
	zone := c.zoneName
	if host == zone {
		return "@", nil
	}
	suffix := "." + zone
	if !strings.HasSuffix(host, suffix) {
		return "", fmt.Errorf("name %q is outside alidns zone %q", host, zone)
	}
	rr := strings.TrimSuffix(host, suffix)
	if rr == "" {
		return "@", nil
	}
	return rr, nil
}

func cloneParams(source map[string]string) map[string]string {
	target := make(map[string]string, len(source))
	for key, value := range source {
		target[key] = value
	}
	return target
}

func sign(params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		if key == "Signature" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, percentEncode(key)+"="+percentEncode(params[key]))
	}
	canonicalized := strings.Join(parts, "&")
	stringToSign := "GET&%2F&" + percentEncode(canonicalized)

	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func percentEncode(value string) string {
	escaped := url.QueryEscape(value)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "*", "%2A")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func randomNonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return hex.EncodeToString(buf)
}

func normalizeHostname(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	return strings.TrimSuffix(value, ".")
}
