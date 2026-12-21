package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/austinkregel/compute-agent/pkg/fileops"
)

// Migration is what LoadAndMigrate found in the config file and did about it.
// It names keys by dot-path (e.g. "docker.enabled") and never holds a value.
type Migration struct {
	// Path is the config file as LoadAndMigrate was given it.
	Path string
	// Removed are the keys in the file that the agent does not read. The
	// migrated file leaves them out.
	Removed []string
	// Added are the keys the file lacks. The migrated file has their defaults.
	Added []string
	// Changed are keys in both whose value the agent reads differently from
	// how the file spells it. The migrated file spells it the agent's way.
	Changed []string
	// Rewritten reports that the file now holds the migrated config.
	Rewritten bool
	// Err is why the file needed migrating but could not be rewritten. The
	// config LoadAndMigrate returned is the migrated one all the same.
	Err error
}

// Needed reports whether the file differs from the migrated config.
func (m Migration) Needed() bool {
	return len(m.Removed)+len(m.Added)+len(m.Changed) > 0
}

// LoadAndMigrate loads the config file as Load does, then brings the file up to
// date: when it differs in meaning from its values merged over the defaults —
// keys the agent no longer reads, keys it lacks — it is replaced by that merge.
// Formatting alone never causes a rewrite. It is PlanMigration followed by
// MigrationPlan.Apply.
//
// What is written is the merge taken before environment overrides and
// applyPostMerge, so neither an override (AUTH_TOKEN, say) nor a derived value
// ever reaches the file. The file is rewritten only once the config has loaded
// and validated. The replacement is atomic and keeps the file's owner,
// permissions and access control list, except for a file that is itself a
// mount point, which is written in place (see fileops.Replace).
//
// A failed rewrite is not an error: the returned config is complete, and
// Migration.Err says why the file could not be changed. The error return is
// for the same failures PlanMigration reports.
func LoadAndMigrate(path string) (*Config, Migration, error) {
	plan, err := PlanMigration(path)
	if err != nil {
		return nil, Migration{}, err
	}
	return plan.Config, plan.Apply(), nil
}

// MigrationPlan is a loaded config and what migrating its file would change,
// worked out without writing anything. It never holds the file's contents
// where a log line could reach them: only Apply uses them.
type MigrationPlan struct {
	// Config is the config a start runs on.
	Config *Config
	// Migration names the keys a migration would remove, add and change.
	// Rewritten is false and Err nil until Apply.
	Migration Migration

	// version is fileops.Version of the file the plan was made from.
	version string
	// migrated is what the file would hold after migration.
	migrated []byte
}

// PlanMigration does everything LoadAndMigrate does except write: it reads,
// merges, applies the environment and validates as Load does, and diffs the
// file against its migrated form. It accepts and refuses exactly the files
// LoadAndMigrate does, with the same errors, because LoadAndMigrate is this
// followed by Apply. --check-config uses it, so it must never write.
func PlanMigration(path string) (*MigrationPlan, error) {
	cfg, file, err := load(path)
	if err != nil {
		return nil, err
	}
	m := Migration{Path: path}
	if err := diffConfig(file.raw, file.migrated, &m); err != nil {
		return nil, err
	}
	return &MigrationPlan{Config: cfg, Migration: m, version: file.version, migrated: file.migrated}, nil
}

// Apply rewrites the file when the plan needs it, unless the file changed
// since it was read, and returns the plan's Migration with Rewritten or Err
// set accordingly. A plan that needs nothing writes nothing.
func (p *MigrationPlan) Apply() Migration {
	m := p.Migration
	if !m.Needed() {
		return m
	}
	m.Err = rewrite(m.Path, p.version, p.migrated)
	m.Rewritten = m.Err == nil
	return m
}

// loadedFile is what load read, for PlanMigration.
type loadedFile struct {
	raw []byte
	// version is fileops.Version of the file that raw was read from.
	version string
	// migrated is the file's values merged over the defaults, before
	// environment overrides and applyPostMerge, as the file would hold them.
	migrated []byte
}

// encodeConfig renders cfg the way a migrated file holds it: two-space indent,
// a trailing newline, and no HTML escaping.
func encodeConfig(cfg Config) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// rewrite replaces the file at path, which must still be at version, by data,
// or writes data in place where the file is a mount point.
func rewrite(path, version string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	// Replacing a file needs only rights to its directory, and root may write
	// to anything. A file without write permission is left alone either way,
	// whether it would be replaced or written in place.
	if info.Mode().Perm()&0o200 == 0 {
		return errors.New("the file is read-only")
	}
	_, err = fileops.Replace(path, version, data)
	return err
}

// diffConfig compares the file with the migrated config, both parsed as
// generic JSON, and records the differing keys in m.
func diffConfig(raw, migrated []byte, m *Migration) error {
	var file, merged any
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if err := json.Unmarshal(migrated, &merged); err != nil {
		return fmt.Errorf("parse migrated config: %w", err)
	}
	fileObj, _ := file.(map[string]any)
	if fileObj == nil {
		// A file holding null loads as the defaults alone.
		fileObj = map[string]any{}
	}
	mergedObj, ok := merged.(map[string]any)
	if !ok {
		return errors.New("migrated config is not a JSON object")
	}
	diffObjects(fileObj, mergedObj, reflect.TypeOf(Config{}), "", m)
	sort.Strings(m.Removed)
	sort.Strings(m.Added)
	sort.Strings(m.Changed)
	return nil
}

func diffObjects(file, merged map[string]any, t reflect.Type, prefix string, m *Migration) {
	for key, fileVal := range file {
		path := joinPath(prefix, key)
		mergedVal, inMerged := merged[key]
		childType, known := jsonChild(t, key)
		if !inMerged {
			if known {
				// An omitempty field holding its empty value: it reads back
				// the same whether or not the file spells it out.
				continue
			}
			m.Removed = append(m.Removed, path)
			m.Removed = appendDescendants(m.Removed, path, fileVal)
			continue
		}
		mergedChild, mergedIsObj := mergedVal.(map[string]any)
		fileChild, fileIsObj := fileVal.(map[string]any)
		switch {
		case mergedIsObj && (fileIsObj || fileVal == nil):
			if fileChild == nil {
				// null where an object goes loads as the defaults.
				fileChild = map[string]any{}
			}
			diffObjects(fileChild, mergedChild, childType, path, m)
		case !reflect.DeepEqual(fileVal, mergedVal):
			m.Changed = append(m.Changed, path)
		}
	}
	for key, mergedVal := range merged {
		if _, ok := file[key]; ok {
			continue
		}
		path := joinPath(prefix, key)
		m.Added = append(m.Added, path)
		m.Added = appendDescendants(m.Added, path, mergedVal)
	}
}

// jsonChild returns the type a JSON key of a value of type t decodes into, and
// whether t has that key. Struct fields match their JSON name exactly; a map
// has every key.
func jsonChild(t reflect.Type, key string) (reflect.Type, bool) {
	if t == nil {
		return nil, false
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Map:
		return t.Elem(), true
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if name == "" {
				name = f.Name
			}
			if name == key {
				return f.Type, true
			}
		}
	}
	return nil, false
}

func appendDescendants(paths []string, prefix string, v any) []string {
	obj, ok := v.(map[string]any)
	if !ok {
		return paths
	}
	for key, child := range obj {
		path := joinPath(prefix, key)
		paths = append(paths, path)
		paths = appendDescendants(paths, path, child)
	}
	return paths
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// rejectNulls refuses a null for any key whose field cannot hold one. JSON
// null leaves such a field as it was, so the default would stand in for a
// value the file seems to set. A null list or map is left alone: it reads as
// empty, not as the default.
func rejectNulls(raw []byte) error {
	var file any
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	obj, ok := file.(map[string]any)
	if !ok {
		return nil
	}
	return rejectNullsIn(obj, reflect.TypeOf(Config{}), "")
}

func rejectNullsIn(obj map[string]any, t reflect.Type, prefix string) error {
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		childType, known := jsonChild(t, key)
		if !known {
			continue
		}
		path := joinPath(prefix, key)
		switch v := obj[key].(type) {
		case nil:
			if k := childType.Kind(); k != reflect.Slice && k != reflect.Map {
				return fmt.Errorf("%s is null; remove the key to use its default, or give it a value", path)
			}
		case map[string]any:
			if err := rejectNullsIn(v, childType, path); err != nil {
				return err
			}
		}
	}
	return nil
}
