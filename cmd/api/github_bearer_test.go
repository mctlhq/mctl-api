package main

import (
	"testing"

	"github.com/mctlhq/mctl-api/internal/auth"
)

func TestConfigValidate_GitHubBearerMode(t *testing.T) {
	for raw, want := range map[string]auth.GitHubBearerMode{
		"":           auth.GitHubBearerDenyAdmin,
		"deny-admin": auth.GitHubBearerDenyAdmin,
		"observe":    auth.GitHubBearerObserve,
		"deny":       auth.GitHubBearerDeny,
	} {
		t.Setenv("GITHUB_BEARER_MODE", raw)
		cfg := loadConfig()
		cfg.CommerceDisabled = true
		if err := cfg.validate(); err != nil {
			t.Errorf("GITHUB_BEARER_MODE=%q: validate() = %v", raw, err)
		}
		if got := cfg.githubBearerMode(); got != want {
			t.Errorf("GITHUB_BEARER_MODE=%q: mode %q, want %q", raw, got, want)
		}
	}
	cfg := config{GitHubBearerModeRaw: "allow", CommerceDisabled: true}
	if err := cfg.validate(); err == nil {
		t.Error("an unknown GITHUB_BEARER_MODE must refuse boot")
	}
}
