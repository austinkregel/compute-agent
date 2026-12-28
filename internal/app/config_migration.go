package app

import (
	"fmt"
	"strings"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/sysalerts"
)

// LogConfigMigration logs what config.LoadAndMigrate did to the config file:
// the keys it removed, added and changed, by name. Values are never logged —
// the file holds the auth token.
func LogConfigMigration(log *logging.Logger, m config.Migration) {
	if !m.Needed() {
		return
	}
	keys := []any{"path", m.Path, "removed", m.Removed, "added", m.Added, "changed", m.Changed}
	if m.Err != nil {
		log.Error("config file could not be migrated; running on the migrated config in memory",
			append(keys, "error", m.Err.Error())...)
		return
	}
	log.Info("config file migrated", keys...)
}

// RaiseConfigMigrationAlert puts an alert on the machine's Overview when the
// config file needed migrating but could not be rewritten. Like every alert it
// is reported only while alerts.enabled is on and alerts.categories allows the
// config category; then it is in every stats sample until the agent restarts,
// when the file is checked again.
func (a *Agent) RaiseConfigMigrationAlert(m config.Migration) {
	if m.Err == nil {
		return
	}
	a.telemetry.SetAlertCondition("error", sysalerts.CategoryConfig,
		configMigrationAlertMessage(m, sysalerts.DefaultConfig().MaxMessageLen))
}

// configMigrationAlertMessage describes a failed migration within maxLen bytes,
// listing key names only. When the names do not all fit, each list keeps as
// many as it can and says how many it left out.
func configMigrationAlertMessage(m config.Migration, maxLen int) string {
	head := fmt.Sprintf("Config at %s could not be migrated: %v.", m.Path, m.Err)
	lists := []struct {
		label string
		names []string
	}{
		{"Removed", m.Removed},
		{"Missing", m.Added},
		{"Changed", m.Changed},
	}
	render := func(limit int) string {
		var b strings.Builder
		b.WriteString(head)
		for _, l := range lists {
			if len(l.names) == 0 {
				continue
			}
			shown := l.names
			if len(shown) > limit {
				shown = shown[:limit]
			}
			fmt.Fprintf(&b, " %s: ", l.label)
			b.WriteString(strings.Join(shown, ", "))
			if left := len(l.names) - len(shown); left > 0 {
				if len(shown) > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%d more", left)
			}
			b.WriteString(".")
		}
		return b.String()
	}
	longest := max(len(m.Removed), len(m.Added), len(m.Changed))
	for limit := longest; limit >= 0; limit-- {
		if msg := render(limit); len(msg) <= maxLen {
			return msg
		}
	}
	// The path and reason alone are too long; Monitor.SetCondition cuts it.
	return render(0)
}
