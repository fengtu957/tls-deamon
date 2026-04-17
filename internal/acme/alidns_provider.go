package acme

import (
	"context"
	"sync"

	"github.com/go-acme/lego/v4/challenge/dns01"

	"github.com/fengtu957/tls-deamon/internal/alidns"
)

type AliDNSProvider struct {
	client *alidns.Client

	mu      sync.Mutex
	records map[string]presentedRecord
}

type presentedRecord struct {
	recordID string
	refs     int
}

func NewAliDNSProvider(client *alidns.Client) *AliDNSProvider {
	return &AliDNSProvider{
		client:  client,
		records: make(map[string]presentedRecord),
	}
}

func (p *AliDNSProvider) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	target := normalizeName(info.FQDN)

	recordKey := target + "|" + info.Value

	p.mu.Lock()
	record, exists := p.records[recordKey]
	if exists {
		record.refs++
		p.records[recordKey] = record
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()

	recordID, err := p.client.EnsureTXT(context.Background(), target, info.Value)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.records[recordKey] = presentedRecord{recordID: recordID, refs: 1}
	p.mu.Unlock()
	return nil
}

func (p *AliDNSProvider) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	target := normalizeName(info.FQDN)

	recordKey := target + "|" + info.Value

	p.mu.Lock()
	record, exists := p.records[recordKey]
	if exists && record.refs > 1 {
		record.refs--
		p.records[recordKey] = record
		p.mu.Unlock()
		return nil
	}
	if exists {
		delete(p.records, recordKey)
	}
	p.mu.Unlock()

	recordID := ""
	if exists {
		recordID = record.recordID
	}
	return p.client.DeleteTXT(context.Background(), target, info.Value, recordID)
}
