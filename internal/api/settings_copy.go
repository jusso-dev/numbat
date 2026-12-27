package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
)

// settingsSections names each part of a settings copy, in the order people see them.
var settingsSections = []struct{ key, label string }{
	{"maintenance_windows", "Maintenance windows"},
	{"heal_policies", "Saved fixes"},
	{"scan_schedules", "Scan schedules"},
	{"alert_channels", "Alert channels"},
	{"psa_configs", "Ticketing systems"},
	{"vuln_exceptions", "Accepted risks"},
	{"attack_path_policy", "Attack path settings"},
	{"attack_path_profiles", "Attack path scans"},
	{"attack_path_suppressions", "Accepted attack paths"},
	{"attack_path_assignments", "Attack path owners"},
}

// settingsCopy gathers what people have set up. Secrets are left out.
func (s *Server) settingsCopy(ctx context.Context) (map[string]any, error) {
	st := s.deps.Store
	windows, err1 := st.ListMaintenanceWindows(ctx)
	policies, err2 := st.ListHealPolicies(ctx)
	schedules, err3 := st.ListScanSchedules(ctx)
	psa, err4 := st.ListPSAConfigs(ctx)
	channels, err5 := st.ListAlertChannels(ctx)
	exceptions, err6 := st.ListVulnExceptions(ctx)
	profiles, err7 := st.ListAttackPathProfiles(ctx)
	suppressions, err8 := st.ListAttackPathSuppressions(ctx)
	assignments, err9 := st.ListAttackPathAssignments(ctx)
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8, err9); err != nil {
		return nil, err
	}
	return map[string]any{
		"maintenance_windows":      windows,
		"heal_policies":            policies,
		"scan_schedules":           schedules,
		"psa_configs":              psaViews(psa),
		"alert_channels":           channelViews(channels),
		"vuln_exceptions":          exceptions,
		"attack_path_policy":       s.loadAttackPathPolicy(ctx),
		"attack_path_profiles":     profiles,
		"attack_path_suppressions": suppressions,
		"attack_path_assignments":  assignments,
	}, nil
}

func (s *Server) handleExportSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	settings, err := s.settingsCopy(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the settings could not be read")
		return
	}
	p, _ := auth.PrincipalFromContext(ctx)
	settings["schema_version"] = "2"
	settings["exported_at"] = time.Now().UTC().Format(time.RFC3339)
	settings["exported_by"] = p.Email
	settings["organisation_name"], _, _ = s.deps.Store.GetSetting(ctx, "organisation_name")
	settings["deployment_region"], _, _ = s.deps.Store.GetSetting(ctx, "deployment_region")
	settings["signing_public_key_b64"] = s.deps.Heal.SigningPublicKeyBase64()
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the settings could not be written")
		return
	}
	s.sendExport(w, r, "numbat-settings-"+time.Now().UTC().Format("2006-01-02")+".json", "application/json; charset=utf-8", "tenant.settings.exported", map[string]any{}, raw)
}

type settingsChange struct {
	Section string `json:"section"`
	Added   int    `json:"added"`   // here now, not in the copy
	Removed int    `json:"removed"` // in the copy, not here now
	Changed int    `json:"changed"`
}

// handleCompareSettings lists what has changed since a settings copy was made. It changes nothing.
func (s *Server) handleCompareSettings(w http.ResponseWriter, r *http.Request) {
	var earlier map[string]any
	if err := decodeJSON(r, &earlier); err != nil || earlier["exported_at"] == nil || earlier["maintenance_windows"] == nil && earlier["heal_policies"] == nil {
		writeError(w, http.StatusBadRequest, "that is not a copy of Numbat's settings")
		return
	}
	current, err := s.settingsCopy(r.Context())
	if err == nil {
		// The copy has been through JSON, so the current settings have to be as well before they can be compared.
		var raw []byte
		if raw, err = json.Marshal(current); err == nil {
			current = nil
			err = json.Unmarshal(raw, &current)
		}
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the settings could not be read")
		return
	}
	changes := []settingsChange{}
	for _, section := range settingsSections {
		c := compareSettings(earlier[section.key], current[section.key])
		c.Section = section.label
		if c.Added+c.Removed+c.Changed > 0 {
			changes = append(changes, c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"exported_at": earlier["exported_at"], "exported_by": earlier["exported_by"], "changes": changes})
}

func compareSettings(earlier, now any) settingsChange {
	before, after := settingsByID(earlier), settingsByID(now)
	var c settingsChange
	for id, item := range after {
		if old, ok := before[id]; !ok {
			c.Added++
		} else if !reflect.DeepEqual(old, item) {
			c.Changed++
		}
	}
	for id := range before {
		if _, ok := after[id]; !ok {
			c.Removed++
		}
	}
	return c
}

// settingsByID indexes a section by the ID of each item, without what Numbat itself updates as it runs.
func settingsByID(section any) map[string]map[string]any {
	out := map[string]map[string]any{}
	add := func(id string, item map[string]any) {
		clean := map[string]any{}
		for k, v := range item {
			switch k {
			case "last_run_at", "next_run_at", "last_status", "last_error", "last_tested_at", "overdue", "expired":
			default:
				clean[k] = v
			}
		}
		out[id] = clean
	}
	switch v := section.(type) {
	case map[string]any:
		add("only", v)
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				id, _ := m["id"].(string)
				if id == "" {
					id, _ = m["path_id"].(string)
				}
				add(id, m)
			}
		}
	}
	return out
}

// handleCheckFile says whether Numbat made a file with this checksum, so a report can be confirmed long after it was
// handed over.
func (s *Server) handleCheckFile(w http.ResponseWriter, r *http.Request) {
	sum := strings.ToLower(r.PathValue("sha256"))
	if raw, err := hex.DecodeString(sum); err != nil || len(raw) != sha256.Size {
		writeError(w, http.StatusBadRequest, "that is not a SHA-256 checksum")
		return
	}
	entries, _, err := s.deps.Audit.List(r.Context(), audit.Filter{ResourceType: "report", Search: sum, Limit: 1})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the audit log could not be read")
		return
	}
	if len(entries) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"known": false})
		return
	}
	e := entries[0]
	writeJSON(w, http.StatusOK, map[string]any{"known": true, "filename": e.ResourceID, "made_at": e.Timestamp, "made_by": e.ActorEmail})
}
