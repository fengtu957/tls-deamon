package main

import "testing"

func TestParseFlagsDefaults(t *testing.T) {
	command, configPath, forceRenew := parseFlags(nil)
	if command != "serve" {
		t.Fatalf("command = %q, want %q", command, "serve")
	}
	if configPath != "config.yaml" {
		t.Fatalf("configPath = %q, want %q", configPath, "config.yaml")
	}
	if forceRenew {
		t.Fatal("forceRenew = true, want false")
	}
}

func TestParseFlagsForceRenew(t *testing.T) {
	command, configPath, forceRenew := parseFlags([]string{"run-once", "-config", "custom.yaml", "-force-renew"})
	if command != "run-once" {
		t.Fatalf("command = %q, want %q", command, "run-once")
	}
	if configPath != "custom.yaml" {
		t.Fatalf("configPath = %q, want %q", configPath, "custom.yaml")
	}
	if !forceRenew {
		t.Fatal("forceRenew = false, want true")
	}
}
