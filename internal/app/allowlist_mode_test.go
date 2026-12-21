package app

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
	"github.com/austinkregel/compute-agent/pkg/transport"
)

func TestCombineAllowlist_MergeDefault(t *testing.T) {
	// Empty mode is treated as merge: local floor + CP additions.
	mode, got := mustCombine(t, "", []string{"git", "ls"}, []string{"curl"})
	if mode != config.AllowlistModeMerge {
		t.Errorf("mode = %q, want merge", mode)
	}
	want := []string{"git", "ls", "curl"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merge = %v, want %v", got, want)
	}
}

func TestCombineAllowlist_MergeExplicit(t *testing.T) {
	mode, got := mustCombine(t, config.AllowlistModeMerge, []string{"git"}, []string{"curl"})
	if mode != config.AllowlistModeMerge {
		t.Errorf("mode = %q, want merge", mode)
	}
	if !reflect.DeepEqual(got, []string{"git", "curl"}) {
		t.Errorf("merge = %v", got)
	}
}

func TestCombineAllowlist_CPAuthoritative_Replaces(t *testing.T) {
	// cp-authoritative drops the local list entirely — letting the CP tighten an
	// over-permissive local config.
	mode, got := mustCombine(t, config.AllowlistModeCPAuthoritative, []string{"git", "rm -rf /"}, []string{"curl"})
	if mode != config.AllowlistModeCPAuthoritative {
		t.Errorf("mode = %q, want cp-authoritative", mode)
	}
	if !reflect.DeepEqual(got, []string{"curl"}) {
		t.Errorf("cp-authoritative = %v, want [curl] (local dropped)", got)
	}
}

func TestCombineAllowlist_CPAuthoritative_EmptyCP(t *testing.T) {
	// An empty CP list under cp-authoritative yields an empty effective list,
	// which the runner treats as permitting nothing.
	_, got := mustCombine(t, config.AllowlistModeCPAuthoritative, []string{"git"}, nil)
	if len(got) != 0 {
		t.Errorf("cp-authoritative with empty CP = %v, want empty", got)
	}
}

func mustCombine(t *testing.T, mode string, local, cp []string) (string, []string) {
	t.Helper()
	resolved, got, err := combineAllowlist(mode, local, cp)
	if err != nil {
		t.Fatalf("combineAllowlist(%q): %v", mode, err)
	}
	return resolved, got
}

// A mode other than merge, empty or cp-authoritative was read as merge. Now it
// is an error naming the key: in combineAllowlist, in New (so the agent does
// not start), and in a push, which leaves the current allowlist as it is.
func TestCombineAllowlist_RefusesAnUnknownMode(t *testing.T) {
	for _, mode := range []string{"authoritative", "Merge", " merge", "union"} {
		resolved, got, err := combineAllowlist(mode, []string{"git"}, []string{"curl"})
		if err == nil || !strings.Contains(err.Error(), "admin.allowlistMode") {
			t.Fatalf("combineAllowlist(%q) error = %v, want one naming admin.allowlistMode", mode, err)
		}
		if resolved != "" || got != nil {
			t.Fatalf("combineAllowlist(%q) = %q, %v along with the error", mode, resolved, got)
		}
	}
}

func TestNew_RefusesAnUnknownAllowlistMode(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Admin.AllowlistMode = "authoritative"
	log, _ := logging.New(logging.Options{Level: "error"})
	if agent, err := New(cfg, "", log); err == nil || agent != nil || !strings.Contains(err.Error(), "admin.allowlistMode") {
		t.Fatalf("New = %v, %v; want an error naming admin.allowlistMode", agent, err)
	}
}

func TestHandleExecAllowlist_UnknownModeAppliesNothing(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	log, _ := logging.New(logging.Options{Level: "error"})
	agent, err := New(cfg, "", log)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.AllowlistMode = "authoritative"
	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"true"}})
	// Judged by the allowlist's verdict, not by running the command, so the
	// test holds wherever echo and true exist or not.
	const blocked = "command blocked by allowlist"
	if res := agent.admin.Exec(context.Background(), "true", "", time.Second); !strings.Contains(res.Stderr, blocked) {
		t.Fatalf("true was let through (code %d, stderr %q) after a push under an unknown mode", res.Summary.Code, res.Stderr)
	}
	if res := agent.admin.Exec(context.Background(), "echo hi", "", time.Second); strings.Contains(res.Stderr, blocked) {
		t.Fatalf("echo is blocked (stderr %q) after a refused push", res.Stderr)
	}
}
