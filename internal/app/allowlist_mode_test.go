package app

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/admin"
	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/sysalerts"
	"github.com/austinkregel/compute-agent/pkg/telemetry"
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

// allowlistAgent is an agent with alerts on whose stats samples are recorded,
// logging to a file, with "echo" as its local allowlist.
func allowlistAgent(t *testing.T, mode string) (*Agent, *recordingEmitter, string) {
	t.Helper()
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.AllowlistMode = mode
	// The default is on for Linux only; these tests are about where it is on.
	cfg.Alerts.Enabled = true
	log, logPath := fileLogger(t)
	agent := mustNewAgent(t, cfg, log)
	rec := &recordingEmitter{}
	var err error
	if agent.telemetry, err = telemetry.NewPublisher(cfg, log, rec); err != nil {
		t.Fatal(err)
	}
	return agent, rec, logPath
}

// allowlistAlerts returns the config alerts in the agent's next stats sample.
func allowlistAlerts(t *testing.T, agent *Agent, rec *recordingEmitter) []sysalerts.Alert {
	t.Helper()
	agent.telemetry.EmitNow()
	raw, err := json.Marshal(rec.last())
	if err != nil {
		t.Fatal(err)
	}
	var stats struct {
		Data struct {
			Alerts *sysalerts.AlertSnapshot `json:"alerts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &stats); err != nil {
		t.Fatal(err)
	}
	var found []sysalerts.Alert
	if stats.Data.Alerts != nil {
		for _, a := range stats.Data.Alerts.Alerts {
			if a.Category == sysalerts.CategoryConfig {
				found = append(found, a)
			}
		}
	}
	return found
}

func blockedByAllowlist(agent *Agent, command string) bool {
	res := agent.admin.Exec(context.Background(), command, "", time.Second)
	return strings.Contains(res.Stderr, "command blocked by allowlist")
}

// A pushed entry the agent cannot read was dropped and the rest applied. Now
// the push is not applied at all: the allowlist in force stays, the reason is
// logged at error level and raised as a config alert, which stays until a
// later push is applied.
func TestHandleExecAllowlist_UnreadableEntryAppliesNothingAndRaisesAnAlert(t *testing.T) {
	agent, rec, logPath := allowlistAgent(t, config.AllowlistModeMerge)

	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"true"}})
	if blockedByAllowlist(agent, "true") {
		t.Fatal("a readable push was not applied")
	}
	if alerts := allowlistAlerts(t, agent, rec); len(alerts) != 0 {
		t.Fatalf("alerts after an applied push: %+v", alerts)
	}

	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"uptime", `echo "x`}})
	if !blockedByAllowlist(agent, "uptime") || blockedByAllowlist(agent, "true") || blockedByAllowlist(agent, "echo hi") {
		t.Fatal("the allowlist in force changed on a rejected push")
	}
	const problem = `its entry 1 "echo \"x" cannot be read as a command: unclosed quote`
	alerts := allowlistAlerts(t, agent, rec)
	if len(alerts) != 1 {
		t.Fatalf("config alerts = %+v, want one", alerts)
	}
	want := "The command allowlist the control plane pushed was not applied: " + problem + ". The allowlist in force is unchanged."
	if a := alerts[0]; a.Severity != "error" || a.Source != sysalerts.SourceAgent || a.Message != want {
		t.Errorf("alert = %+v, want an error from the agent saying %q", a, want)
	}
	agent.log.Sync()
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Level string `json:"level"`
		Msg   string `json:"msg"`
		Error string `json:"error"`
	}
	for _, line := range strings.Split(strings.TrimSpace(string(logged)), "\n") {
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v\n%s", err, line)
		}
		if entry.Level == "ERROR" {
			break
		}
	}
	if entry.Level != "ERROR" || entry.Msg != "exec allowlist push not applied; the allowlist in force is unchanged" || entry.Error != problem {
		t.Errorf("log = %s, want an ERROR entry naming %q", logged, problem)
	}

	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"uptime"}})
	if blockedByAllowlist(agent, "uptime") {
		t.Fatal("a readable push after a rejected one was not applied")
	}
	if alerts := allowlistAlerts(t, agent, rec); len(alerts) != 0 {
		t.Fatalf("the alert outlived the push that was applied after it: %+v", alerts)
	}
}

// The unknown-mode branch applies nothing, and now raises the same alert.
func TestHandleExecAllowlist_UnknownModeRaisesAnAlert(t *testing.T) {
	agent, rec, _ := allowlistAgent(t, config.AllowlistModeMerge)
	agent.cfg.Admin.AllowlistMode = "authoritative"
	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"true"}})
	if !blockedByAllowlist(agent, "true") {
		t.Fatal("a push under an unknown mode was applied")
	}
	alerts := allowlistAlerts(t, agent, rec)
	want := `The command allowlist the control plane pushed was not applied: admin.allowlistMode: "authoritative" is not one of ["" "merge" "cp-authoritative"]. The allowlist in force is unchanged.`
	if len(alerts) != 1 || alerts[0].Message != want {
		t.Fatalf("config alerts = %+v, want one saying %q", alerts, want)
	}
}

// A second rejected push replaces the first one's alert rather than adding to it.
func TestHandleExecAllowlist_OneAlertForTheLatestRejectedPush(t *testing.T) {
	agent, rec, _ := allowlistAgent(t, config.AllowlistModeCPAuthoritative)
	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{`echo "x`}})
	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"uptime", `""`}})
	alerts := allowlistAlerts(t, agent, rec)
	// Under cp-authoritative the list is the control plane's alone, so the
	// index is the control plane's own.
	if len(alerts) != 1 || !strings.Contains(alerts[0].Message, `its entry 1 "\"\"" names no command`) {
		t.Fatalf("config alerts = %+v, want one for the second push", alerts)
	}
}

// With alerts off the rejected push is still not applied, and not reported as
// an alert.
func TestHandleExecAllowlist_RejectedPushFollowsAlertsEnabled(t *testing.T) {
	agent, rec, _ := allowlistAgent(t, config.AllowlistModeMerge)
	cfg := *agent.cfg
	cfg.Alerts.Enabled = false
	var err error
	if agent.telemetry, err = telemetry.NewPublisher(&cfg, agent.log, rec); err != nil {
		t.Fatal(err)
	}
	agent.handleExecAllowlist(transport.ExecAllowlist{Commands: []string{"true", `echo "x`}})
	if !blockedByAllowlist(agent, "true") {
		t.Fatal("the rejected push was applied")
	}
	if alerts := allowlistAlerts(t, agent, rec); len(alerts) != 0 {
		t.Fatalf("config alerts with alerts off: %+v", alerts)
	}
}

// In merge mode the list given to the runner holds the local entries first;
// an entry is named by the list it came from.
func TestAllowlistEntryProblem_NamesTheListTheEntryCameFrom(t *testing.T) {
	for _, tc := range []struct {
		index, local int
		want         string
	}{
		{0, 2, `admin.allowedCommands[0] "x" names no command`},
		{2, 2, `its entry 0 "x" names no command`},
		{3, 0, `its entry 3 "x" names no command`},
	} {
		err := &admin.AllowlistEntryError{Index: tc.index, Entry: "x", Reason: "names no command"}
		if got := allowlistEntryProblem(err, tc.local); got != tc.want {
			t.Errorf("index %d, %d local: %q, want %q", tc.index, tc.local, got, tc.want)
		}
	}
}
