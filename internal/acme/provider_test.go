package acme

import "testing"

func TestChallengeFQDNForDomain(t *testing.T) {
	if got := ChallengeFQDNForDomain("assets.example.com"); got != "_acme-challenge.assets.example.com." {
		t.Fatalf("unexpected challenge FQDN: %s", got)
	}
}

func TestChallengeFQDNForWildcard(t *testing.T) {
	got := ChallengeFQDNForDomain("*.example.com")
	if got != "_acme-challenge.example.com." {
		t.Fatalf("unexpected challenge FQDN: %s", got)
	}
}
