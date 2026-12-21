// Package sysalerts monitors system logs for critical OS-level warnings and errors.
// It reads from /dev/kmsg (Linux) or falls back to journalctl, detecting kernel panics,
// segfaults, OOM events, hardware errors, and other critical system issues.
package sysalerts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// Alert represents a single detected OS-level warning or error.
type Alert struct {
	ID        string `json:"id"`        // Hash for deduplication
	Timestamp string `json:"ts"`        // RFC3339 timestamp
	Severity  string `json:"severity"`  // critical, error, warning
	Category  string `json:"category"`  // one of AllCategories()
	Message   string `json:"message"`   // Truncated log line (max 500 chars)
	Source    string `json:"source"`    // kmsg, journald, dmesg, or SourceAgent
	Count     int    `json:"count"`     // Occurrences if deduplicated
}

// SourceAgent is the Source of an alert the agent raised about itself, as
// opposed to one read from a system log.
const SourceAgent = "agent"

// CategoryConfig is the category of an alert about the agent's own config file.
const CategoryConfig = "config"

// AlertSnapshot contains recent alerts for transmission to the server.
type AlertSnapshot struct {
	Alerts       []Alert `json:"alerts"`       // Recent alerts (newest first)
	Since        string  `json:"since"`        // Scan window start (RFC3339)
	TotalCount   int     `json:"totalCount"`   // Total alerts in window
	HasCritical  bool    `json:"hasCritical"`  // True if any critical alerts present
	LastScanTime string  `json:"lastScanTime"` // When alerts were last collected
}

// MonitorConfig configures the alert monitor behavior.
type MonitorConfig struct {
	Enabled       bool   // Whether monitoring is enabled
	ScanInterval  int    // Scan interval in seconds; required (DefaultConfig: 300)
	MaxAlerts     int    // Maximum alerts to keep; required (DefaultConfig: 50)
	LookbackHours int    // How far back to scan on startup; required (DefaultConfig: 24)
	MaxMessageLen int    // Maximum message length before truncation; at least 4 (DefaultConfig: 500)
	Categories    []string // Filter to specific categories (empty = all)
}

// Monitor collects and caches OS-level alerts from system logs.
type Monitor struct {
	cfg MonitorConfig
	log Logger

	mu           sync.RWMutex
	alerts       []Alert
	alertsByID   map[string]*Alert
	lastScanTime time.Time
	scanSince    time.Time

	// conditions are alerts the agent raised about itself (see SetCondition).
	// They are kept apart from the scanned alerts so that the MaxAlerts trim
	// cannot drop them.
	conditions map[string]Alert
}

// Logger is a minimal logging interface for the monitor.
type Logger interface {
	Debug(msg string, keysAndValues ...any)
	Info(msg string, keysAndValues ...any)
	Warn(msg string, keysAndValues ...any)
	Error(msg string, keysAndValues ...any)
}

// noopLogger discards all log messages.
type noopLogger struct{}

func (noopLogger) Debug(string, ...any) {}
func (noopLogger) Info(string, ...any)  {}
func (noopLogger) Warn(string, ...any)  {}
func (noopLogger) Error(string, ...any) {}

// DefaultConfig returns sensible defaults for the monitor.
func DefaultConfig() MonitorConfig {
	return MonitorConfig{
		Enabled:       true,
		ScanInterval:  300, // 5 minutes
		MaxAlerts:     50,
		LookbackHours: 24,
		MaxMessageLen: 500,
		Categories:    nil, // all categories
	}
}

// minMessageLen is the shortest MaxMessageLen that can hold a cut message:
// one character and the "..." marking the cut.
const minMessageLen = 4

// NewMonitor creates a new alert monitor with the given configuration. Every
// limit is required: a value it cannot use is refused, naming its setting,
// rather than replaced by a default.
func NewMonitor(cfg MonitorConfig, log Logger) (*Monitor, error) {
	if log == nil {
		log = noopLogger{}
	}
	for _, f := range []struct {
		key   string
		value int
	}{
		{"alerts.scanIntervalSec", cfg.ScanInterval},
		{"alerts.maxAlerts", cfg.MaxAlerts},
		{"alerts.lookbackHours", cfg.LookbackHours},
	} {
		if f.value <= 0 {
			return nil, fmt.Errorf("%s must be greater than 0, got %d", f.key, f.value)
		}
	}
	if cfg.MaxMessageLen < minMessageLen {
		return nil, fmt.Errorf("sysalerts MaxMessageLen must be at least %d, got %d", minMessageLen, cfg.MaxMessageLen)
	}

	m := &Monitor{
		cfg:        cfg,
		log:        log,
		alerts:     make([]Alert, 0),
		alertsByID: make(map[string]*Alert),
		conditions: make(map[string]Alert),
		scanSince:  time.Now().Add(-time.Duration(cfg.LookbackHours) * time.Hour),
	}
	return m, nil
}

// Snapshot returns the current alert snapshot for transmission: the scanned
// alerts plus the conditions set with SetCondition that the settings allow,
// newest first. With monitoring disabled it holds no alerts at all.
// This is safe to call concurrently.
func (m *Monitor) Snapshot() *AlertSnapshot {
	if m == nil {
		return nil
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	alerts := make([]Alert, 0, len(m.conditions)+len(m.alerts))
	if m.cfg.Enabled {
		for _, c := range m.conditions {
			if categoryAllowed(c.Category, m.cfg.Categories) {
				alerts = append(alerts, c)
			}
		}
	}
	alerts = append(alerts, m.alerts...)
	sort.SliceStable(alerts, func(i, j int) bool {
		if alerts[i].Timestamp != alerts[j].Timestamp {
			return alerts[i].Timestamp > alerts[j].Timestamp
		}
		return alerts[i].ID < alerts[j].ID
	})

	hasCritical := false
	for _, a := range alerts {
		if a.Severity == "critical" {
			hasCritical = true
			break
		}
	}

	return &AlertSnapshot{
		Alerts:       alerts,
		Since:        m.scanSince.UTC().Format(time.RFC3339),
		TotalCount:   len(alerts),
		HasCritical:  hasCritical,
		LastScanTime: m.lastScanTime.UTC().Format(time.RFC3339),
	}
}

// SetCondition raises an alert for a condition the agent found in itself,
// such as a config file it could not rewrite. The alert's source is
// SourceAgent; its message is cut to MaxMessageLen. It obeys the same settings
// as the scanned alerts: it is in a Snapshot only while monitoring is enabled
// and its category is allowed (an empty category list allows all). While
// allowed, it stays in every Snapshot until ClearCondition is called with the
// returned alert's ID; the MaxAlerts trim does not drop it. Setting the same
// severity, category and message again keeps the first alert, and its time.
func (m *Monitor) SetCondition(severity, category, message string) Alert {
	msg := message
	if len(msg) > m.cfg.MaxMessageLen {
		msg = truncateUTF8(msg, m.cfg.MaxMessageLen-3) + "..."
	}
	hash := sha256.Sum256([]byte(SourceAgent + "|" + severity + "|" + category + "|" + msg))
	id := hex.EncodeToString(hash[:8])

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.conditions[id]; ok {
		return existing
	}
	a := Alert{
		ID:        id,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Severity:  severity,
		Category:  category,
		Message:   msg,
		Source:    SourceAgent,
		Count:     1,
	}
	m.conditions[id] = a
	return a
}

// ClearCondition removes a condition raised with SetCondition.
func (m *Monitor) ClearCondition(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.conditions, id)
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Scan collects new alerts from system logs. Call this periodically.
func (m *Monitor) Scan() {
	if m == nil || !m.cfg.Enabled {
		return
	}

	now := time.Now()
	entries := collectAlerts(m.scanSince, m.cfg.Categories, m.log)
	m.processEntries(entries, now)
	m.lastScanTime = now
}

// processEntries adds new log entries, deduplicating and enforcing limits.
func (m *Monitor) processEntries(entries []logEntry, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, entry := range entries {
		alert := m.entryToAlert(entry, now)
		if alert == nil {
			continue
		}

		// Check if we already have this alert (dedupe by ID)
		if existing, ok := m.alertsByID[alert.ID]; ok {
			existing.Count++
			// Update timestamp to most recent occurrence
			existing.Timestamp = alert.Timestamp
			continue
		}

		// Add new alert
		m.alerts = append(m.alerts, *alert)
		m.alertsByID[alert.ID] = &m.alerts[len(m.alerts)-1]
	}

	// Sort by timestamp (newest first) and enforce limit
	sort.Slice(m.alerts, func(i, j int) bool {
		return m.alerts[i].Timestamp > m.alerts[j].Timestamp
	})

	if len(m.alerts) > m.cfg.MaxAlerts {
		// Remove oldest alerts
		for _, a := range m.alerts[m.cfg.MaxAlerts:] {
			delete(m.alertsByID, a.ID)
		}
		m.alerts = m.alerts[:m.cfg.MaxAlerts]
	}

	// Update alertsByID pointers after sort
	m.alertsByID = make(map[string]*Alert)
	for i := range m.alerts {
		m.alertsByID[m.alerts[i].ID] = &m.alerts[i]
	}
}

// entryToAlert converts a log entry to an Alert, returning nil if it doesn't match.
func (m *Monitor) entryToAlert(entry logEntry, now time.Time) *Alert {
	match := classifyMessage(entry.message)
	if match == nil {
		return nil
	}

	// Truncate message if needed
	msg := entry.message
	if len(msg) > m.cfg.MaxMessageLen {
		msg = msg[:m.cfg.MaxMessageLen-3] + "..."
	}

	// Generate dedup ID from category + truncated message hash
	// Round timestamp to minute for grouping similar alerts
	truncatedTs := entry.timestamp.Truncate(time.Minute).UTC().Format(time.RFC3339)
	idInput := match.category + "|" + truncatedTs + "|" + msg
	hash := sha256.Sum256([]byte(idInput))
	id := hex.EncodeToString(hash[:8]) // 16-char hex ID

	return &Alert{
		ID:        id,
		Timestamp: entry.timestamp.UTC().Format(time.RFC3339),
		Severity:  match.severity,
		Category:  match.category,
		Message:   msg,
		Source:    entry.source,
		Count:     1,
	}
}

// logEntry represents a parsed log line from the system.
type logEntry struct {
	timestamp time.Time
	message   string
	source    string // "kmsg", "journald", "dmesg"
	level     int    // kernel log level (0-7)
}
