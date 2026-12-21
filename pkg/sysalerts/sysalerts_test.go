package sysalerts

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// mockLogger implements the Logger interface for testing.
type mockLogger struct{}

func (mockLogger) Debug(string, ...any) {}
func (mockLogger) Info(string, ...any)  {}
func (mockLogger) Warn(string, ...any)  {}
func (mockLogger) Error(string, ...any) {}

func TestClassifyMessage(t *testing.T) {
	tests := []struct {
		name             string
		message          string
		expectedCategory string
		expectedSeverity string
		shouldMatch      bool
	}{
		// Kernel panics
		{
			name:             "kernel panic",
			message:          "Kernel panic - not syncing: Fatal exception",
			expectedCategory: "kernel_panic",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "kernel oops",
			message:          "Oops: 0000 [#1] SMP NOPTI",
			expectedCategory: "kernel_panic",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "kernel bug",
			message:          "BUG: unable to handle kernel NULL pointer dereference",
			expectedCategory: "kernel_panic",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},

		// OOM
		{
			name:             "oom kill",
			message:          "oom-kill: Killed process 1234 (java) total-vm:8388608kB",
			expectedCategory: "oom",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "out of memory",
			message:          "Out of memory: Kill process 1234 (mysqld) score 900",
			expectedCategory: "oom",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "killed process",
			message:          "Killed process 9876 (node) due to OOM",
			expectedCategory: "oom",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},

		// Memory errors
		{
			name:             "page allocation failure",
			message:          "nginx: page allocation failure: order:0",
			expectedCategory: "memory",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "slub error",
			message:          "SLUB: allocation failed: GFP_KERNEL",
			expectedCategory: "memory",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},

		// Hardware errors
		{
			name:             "machine check exception",
			message:          "Machine Check Exception: Hardware error detected",
			expectedCategory: "hardware",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "mce error",
			message:          "MCE: CPU 0: error detected",
			expectedCategory: "hardware",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "acpi error",
			message:          "ACPI Error: Method parse/execution failed",
			expectedCategory: "hardware",
			expectedSeverity: "error",
			shouldMatch:      true,
		},

		// Segfaults
		{
			name:             "segfault",
			message:          "nginx[1234]: segfault at 0000000000000000 ip 00007f8a",
			expectedCategory: "segfault",
			expectedSeverity: "error",
			shouldMatch:      true,
		},
		{
			name:             "general protection fault",
			message:          "general protection fault: 0000 [#1] SMP PTI",
			expectedCategory: "segfault",
			expectedSeverity: "error",
			shouldMatch:      true,
		},

		// Disk I/O
		{
			name:             "io error",
			message:          "Buffer I/O error on dev sda1, logical block 12345",
			expectedCategory: "disk_io",
			expectedSeverity: "error",
			shouldMatch:      true,
		},
		{
			name:             "ata error",
			message:          "ata1.00: error: { UNC }",
			expectedCategory: "disk_io",
			expectedSeverity: "error",
			shouldMatch:      true,
		},
		{
			name:             "ext4 error",
			message:          "EXT4-fs error (device sda1): ext4_find_entry",
			expectedCategory: "disk_io",
			expectedSeverity: "error",
			shouldMatch:      true,
		},

		// Driver/firmware
		{
			name:             "firmware failed",
			message:          "failed to load firmware iwlwifi-8000C-36.ucode",
			expectedCategory: "driver",
			expectedSeverity: "warning",
			shouldMatch:      true,
		},
		{
			name:             "module failed",
			message:          "module nvidia failed to initialize",
			expectedCategory: "driver",
			expectedSeverity: "warning",
			shouldMatch:      true,
		},

		// Thermal
		{
			name:             "temperature above threshold",
			message:          "CPU0: Core temperature above threshold, cpu clock throttled",
			expectedCategory: "thermal",
			expectedSeverity: "warning",
			shouldMatch:      true,
		},
		{
			name:             "thermal zone critical",
			message:          "thermal zone acpitz0 reached critical temperature",
			expectedCategory: "thermal",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},

		// Watchdog
		{
			name:             "soft lockup",
			message:          "watchdog: BUG: soft lockup - CPU#0 stuck for 22s!",
			expectedCategory: "watchdog",
			expectedSeverity: "error",
			shouldMatch:      true,
		},
		{
			name:             "hard lockup",
			message:          "NMI watchdog: hard lockup detected on CPU#1",
			expectedCategory: "watchdog",
			expectedSeverity: "critical",
			shouldMatch:      true,
		},
		{
			name:             "rcu stall",
			message:          "rcu_sched self-detected stall on CPU 0",
			expectedCategory: "watchdog",
			expectedSeverity: "error",
			shouldMatch:      true,
		},

		// Network
		{
			name:             "link down",
			message:          "eth0: Link is down",
			expectedCategory: "network",
			expectedSeverity: "warning",
			shouldMatch:      true,
		},

		// No match
		{
			name:             "normal message",
			message:          "Starting Apache web server...",
			expectedCategory: "",
			expectedSeverity: "",
			shouldMatch:      false,
		},
		{
			name:             "empty message",
			message:          "",
			expectedCategory: "",
			expectedSeverity: "",
			shouldMatch:      false,
		},
		{
			name:             "unrelated log",
			message:          "User admin logged in from 192.168.1.1",
			expectedCategory: "",
			expectedSeverity: "",
			shouldMatch:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			match := classifyMessage(tc.message)
			if tc.shouldMatch {
				if match == nil {
					t.Errorf("expected match for %q but got nil", tc.message)
					return
				}
				if match.category != tc.expectedCategory {
					t.Errorf("expected category %q but got %q", tc.expectedCategory, match.category)
				}
				if match.severity != tc.expectedSeverity {
					t.Errorf("expected severity %q but got %q", tc.expectedSeverity, match.severity)
				}
			} else {
				if match != nil {
					t.Errorf("expected no match for %q but got category=%q severity=%q",
						tc.message, match.category, match.severity)
				}
			}
		})
	}
}

func TestCategoryAllowed(t *testing.T) {
	tests := []struct {
		name       string
		category   string
		allowed    []string
		wantResult bool
	}{
		{
			name:       "empty allowed list allows all",
			category:   "kernel_panic",
			allowed:    nil,
			wantResult: true,
		},
		{
			name:       "category in list",
			category:   "oom",
			allowed:    []string{"kernel_panic", "oom", "memory"},
			wantResult: true,
		},
		{
			name:       "category not in list",
			category:   "network",
			allowed:    []string{"kernel_panic", "oom"},
			wantResult: false,
		},
		{
			name:       "case insensitive match",
			category:   "KERNEL_PANIC",
			allowed:    []string{"kernel_panic"},
			wantResult: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := categoryAllowed(tc.category, tc.allowed)
			if result != tc.wantResult {
				t.Errorf("categoryAllowed(%q, %v) = %v, want %v",
					tc.category, tc.allowed, result, tc.wantResult)
			}
		})
	}
}

func TestMonitorSnapshot(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAlerts = 10
	cfg.LookbackHours = 1
	cfg.MaxMessageLen = 100

	m := mustMonitor(t, cfg)

	// Initial snapshot should be empty
	snap := m.Snapshot()
	if snap == nil {
		t.Fatal("expected non-nil snapshot")
	}
	if len(snap.Alerts) != 0 {
		t.Errorf("expected 0 alerts, got %d", len(snap.Alerts))
	}
	if snap.HasCritical {
		t.Error("expected HasCritical to be false")
	}
}

func TestMonitorDeduplication(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LookbackHours = 1

	m := mustMonitor(t, cfg)

	// Simulate processing duplicate entries. Anchor to a minute boundary so the
	// three timestamps can't straddle one: the dedup ID truncates to the minute
	// (see entryToAlert), so a `time.Now()` landing in the last ~2s of a minute
	// would otherwise split these across two IDs and flake the count.
	now := time.Now().Truncate(time.Minute)
	entries := []logEntry{
		{timestamp: now, message: "kernel panic - test", source: "test"},
		{timestamp: now.Add(time.Second), message: "kernel panic - test", source: "test"},
		{timestamp: now.Add(2 * time.Second), message: "kernel panic - test", source: "test"},
	}

	m.processEntries(entries, now)

	snap := m.Snapshot()
	if snap == nil {
		t.Fatal("expected non-nil snapshot")
	}

	// Should deduplicate to 1 alert with count 3
	if len(snap.Alerts) != 1 {
		t.Errorf("expected 1 alert after dedup, got %d", len(snap.Alerts))
	}
	if len(snap.Alerts) > 0 && snap.Alerts[0].Count != 3 {
		t.Errorf("expected count 3, got %d", snap.Alerts[0].Count)
	}
}

func TestMonitorMaxAlerts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAlerts = 5
	cfg.LookbackHours = 1

	m := mustMonitor(t, cfg)

	// Add more alerts than the limit
	now := time.Now()
	entries := []logEntry{}
	for i := 0; i < 10; i++ {
		// Each message is unique to avoid deduplication
		entries = append(entries, logEntry{
			timestamp: now.Add(time.Duration(i) * time.Minute),
			message:   "I/O error on device " + string(rune('a'+i)),
			source:    "test",
		})
	}

	m.processEntries(entries, now)

	snap := m.Snapshot()
	if len(snap.Alerts) != 5 {
		t.Errorf("expected 5 alerts (max limit), got %d", len(snap.Alerts))
	}
}

func TestMonitorMessageTruncation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAlerts = 10
	cfg.LookbackHours = 1
	cfg.MaxMessageLen = 50

	m := mustMonitor(t, cfg)

	// Create a long message
	longMsg := "kernel panic - " + string(make([]byte, 100)) // Will exceed 50 chars
	for i := range longMsg[15:] {
		longMsg = longMsg[:15] + string(rune('a'+i%26)) + longMsg[16:]
	}
	longMsg = "kernel panic - " + "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"

	entries := []logEntry{{
		timestamp: time.Now(),
		message:   longMsg,
		source:    "test",
	}}

	m.processEntries(entries, time.Now())

	snap := m.Snapshot()
	if len(snap.Alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(snap.Alerts))
	}

	if len(snap.Alerts[0].Message) > 50 {
		t.Errorf("message not truncated: len=%d", len(snap.Alerts[0].Message))
	}
}

func TestAllCategories(t *testing.T) {
	cats := AllCategories()
	if len(cats) == 0 {
		t.Error("expected non-empty list of categories")
	}

	// Check for expected categories
	expected := map[string]bool{
		"kernel_panic": false,
		"oom":          false,
		"memory":       false,
		"hardware":     false,
		"segfault":     false,
		"disk_io":      false,
		"driver":       false,
		"thermal":      false,
		"watchdog":     false,
		"network":      false,
		"config":       false,
	}

	for _, c := range cats {
		if _, ok := expected[c]; ok {
			expected[c] = true
		}
	}

	for cat, found := range expected {
		if !found {
			t.Errorf("expected category %q not found in AllCategories()", cat)
		}
	}
}

// A condition the agent raised stays in every snapshot: scans that fill the
// MaxAlerts window with newer alerts do not push it out.
func TestCondition_SurvivesMaxAlertsTrim(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAlerts = 3
	cfg.LookbackHours = 1
	m := mustMonitor(t, cfg)
	cond := m.SetCondition("error", CategoryConfig, "Config at /x could not be migrated: the file is read-only.")

	for round := 0; round < 3; round++ {
		now := time.Now().Add(time.Duration(round+1) * time.Hour)
		var entries []logEntry
		for i := 0; i < 5; i++ {
			entries = append(entries, logEntry{
				timestamp: now.Add(time.Duration(i) * time.Minute),
				message:   "I/O error on device " + string(rune('a'+i)),
				source:    "test",
			})
		}
		m.processEntries(entries, now)

		snap := m.Snapshot()
		if !containsAlert(snap.Alerts, cond) {
			t.Fatalf("round %d: condition missing from snapshot %+v", round, snap.Alerts)
		}
		if snap.TotalCount != 3+1 {
			t.Errorf("round %d: TotalCount = %d, want 4 (3 scanned + the condition)", round, snap.TotalCount)
		}
	}
}

// A condition obeys the same settings as scanned alerts: with monitoring
// disabled it is absent, and so it is when the category list leaves out its
// category. An empty list allows every category, as it does for scanning.
func TestCondition_ObeysEnabledAndCategories(t *testing.T) {
	const msg = "Config at /x could not be migrated: the file is read-only."
	for _, tc := range []struct {
		name       string
		enabled    bool
		categories []string
		want       bool
	}{
		{"disabled", false, nil, false},
		{"disabled, category listed", false, []string{"config"}, false},
		{"category excluded", true, []string{"oom", "kernel_panic"}, false},
		{"all categories", true, nil, true},
		{"category listed", true, []string{"oom", "config"}, true},
		{"category listed in other case", true, []string{"CONFIG"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Enabled = tc.enabled
			cfg.Categories = tc.categories
			m := mustMonitor(t, cfg)
			cond := m.SetCondition("error", CategoryConfig, msg)
			for i := 0; i < 3; i++ {
				snap := m.Snapshot()
				if got := containsAlert(snap.Alerts, cond); got != tc.want {
					t.Fatalf("snapshot %d: condition present = %v, want %v (%+v)", i, got, tc.want, snap.Alerts)
				}
				if !tc.want && snap.TotalCount != 0 {
					t.Errorf("snapshot %d: TotalCount = %d, want 0", i, snap.TotalCount)
				}
			}
		})
	}
}

func TestSetCondition_Fields(t *testing.T) {
	m := mustMonitor(t, DefaultConfig())
	a := m.SetCondition("error", CategoryConfig, "msg")
	if a.Severity != "error" || a.Category != "config" || a.Source != "agent" || a.Count != 1 || a.Message != "msg" {
		t.Errorf("unexpected alert %+v", a)
	}
	if len(a.ID) != 16 {
		t.Errorf("ID %q is not 16 hex characters", a.ID)
	}
	if _, err := time.Parse(time.RFC3339, a.Timestamp); err != nil {
		t.Errorf("ts %q: %v", a.Timestamp, err)
	}
	// Raising the same condition again keeps the first one.
	if again := m.SetCondition("error", CategoryConfig, "msg"); again != a {
		t.Errorf("second SetCondition = %+v, want %+v", again, a)
	}
	if n := len(m.Snapshot().Alerts); n != 1 {
		t.Errorf("expected 1 alert, got %d", n)
	}
	m.ClearCondition(a.ID)
	if n := len(m.Snapshot().Alerts); n != 0 {
		t.Errorf("expected no alerts after ClearCondition, got %d", n)
	}
}

func TestSetCondition_CutsLongMessageOnCharacterBoundary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxMessageLen = 20
	m := mustMonitor(t, cfg)
	a := m.SetCondition("error", CategoryConfig, strings.Repeat("é", 30))
	if len(a.Message) > 20 {
		t.Errorf("message is %d bytes, want at most 20", len(a.Message))
	}
	if !utf8.ValidString(a.Message) || !strings.HasSuffix(a.Message, "...") {
		t.Errorf("message %q is not valid UTF-8 ending in ...", a.Message)
	}
}

func containsAlert(alerts []Alert, want Alert) bool {
	for _, a := range alerts {
		if a == want {
			return true
		}
	}
	return false
}

func mustMonitor(t *testing.T, cfg MonitorConfig) *Monitor {
	t.Helper()
	m, err := NewMonitor(cfg, mockLogger{})
	if err != nil {
		t.Fatalf("NewMonitor: %v", err)
	}
	return m
}

// Each limit is required. A value the monitor cannot use was replaced by a
// default before; now it is refused, naming its setting.
func TestNewMonitor_RefusesUnusableLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*MonitorConfig)
		want   string
	}{
		{"zero max alerts", func(c *MonitorConfig) { c.MaxAlerts = 0 }, "alerts.maxAlerts must be greater than 0, got 0"},
		{"negative max alerts", func(c *MonitorConfig) { c.MaxAlerts = -1 }, "alerts.maxAlerts must be greater than 0, got -1"},
		{"zero lookback", func(c *MonitorConfig) { c.LookbackHours = 0 }, "alerts.lookbackHours must be greater than 0, got 0"},
		{"zero message length", func(c *MonitorConfig) { c.MaxMessageLen = 0 }, "MaxMessageLen must be at least 4, got 0"},
		// Too short to hold "...": cutting a message to it panicked.
		{"message length under the marker", func(c *MonitorConfig) { c.MaxMessageLen = 2 }, "MaxMessageLen must be at least 4, got 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			m, err := NewMonitor(cfg, mockLogger{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewMonitor error = %v, want one containing %q", err, tc.want)
			}
			if m != nil {
				t.Fatal("NewMonitor returned a monitor along with the error")
			}
		})
	}
}

// The shortest length allowed still cuts a long message without panicking.
func TestNewMonitor_ShortestMessageLength(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxMessageLen = 4
	m := mustMonitor(t, cfg)
	if a := m.SetCondition("error", CategoryConfig, "a long message"); a.Message != "a..." {
		t.Fatalf("message = %q, want %q", a.Message, "a...")
	}
	m.processEntries([]logEntry{{timestamp: time.Now(), message: "kernel panic - long", source: "test"}}, time.Now())
	for _, a := range m.Snapshot().Alerts {
		if len(a.Message) > 4 {
			t.Errorf("message %q is longer than 4 bytes", a.Message)
		}
	}
}

// KnownCategory reads a name as an alerts.categories entry is matched: any
// case, nothing trimmed.
func TestKnownCategory(t *testing.T) {
	for _, name := range AllCategories() {
		if !KnownCategory(name) || !KnownCategory(strings.ToUpper(name)) {
			t.Errorf("KnownCategory(%q) or its upper case = false", name)
		}
	}
	for _, name := range []string{"", "oops", " oom", "oom ", "kernel-panic"} {
		if KnownCategory(name) {
			t.Errorf("KnownCategory(%q) = true", name)
		}
	}
}
