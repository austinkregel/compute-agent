package app

import (
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
)

// mustNewAgent is New for a test whose config New must accept.
func mustNewAgent(t *testing.T, cfg *config.Config, log *logging.Logger) *Agent {
	t.Helper()
	agent, err := New(cfg, "", log)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return agent
}
