package alidns

import "testing"

func TestRelativeRR(t *testing.T) {
	client := &Client{zoneName: "example.net"}

	tests := []struct {
		name string
		fqdn string
		want string
	}{
		{name: "zone apex", fqdn: "example.net.", want: "@"},
		{name: "delegated challenge", fqdn: "_acme-challenge.assets.example.com.acme.example.net.", want: "_acme-challenge.assets.example.com.acme"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := client.relativeRR(tt.fqdn)
			if err != nil {
				t.Fatalf("relativeRR returned error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("relativeRR(%q) = %q, want %q", tt.fqdn, got, tt.want)
			}
		})
	}
}

func TestPercentEncode(t *testing.T) {
	got := percentEncode("abc ~*+")
	want := "abc%20~%2A%2B"
	if got != want {
		t.Fatalf("percentEncode returned %q, want %q", got, want)
	}
}
