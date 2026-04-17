package acme

import (
	"strings"

	mdns "github.com/miekg/dns"
)

func ChallengeFQDNForDomain(domain string) string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.TrimPrefix(domain, "*.")
	return mdns.Fqdn("_acme-challenge." + domain)
}

func normalizeName(name string) string {
	return mdns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
}
