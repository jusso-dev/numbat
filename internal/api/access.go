package api

import (
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/store"
)

func (s *Server) recordAccess(r *http.Request, action, resourceType, id string, details map[string]any) {
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role), Action: action, ResourceType: resourceType,
		ResourceID: id, Outcome: "success", IPAddress: clientIP(r), Details: details,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.deps.Auth.OpenSessions(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sessions could not be read")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions, "current": p.SessionID})
}

// handleEndSession signs out one browser, or with ?everywhere=true every browser that person is using.
func (s *Server) handleEndSession(w http.ResponseWriter, r *http.Request) {
	ended, err := s.deps.Store.EndSession(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the session could not be ended")
		return
	}
	if ended == nil {
		writeError(w, http.StatusNotFound, "that session has already ended")
		return
	}
	count := int64(1)
	if r.URL.Query().Get("everywhere") == "true" {
		more, err := s.deps.Store.EndSessionsOf(r.Context(), ended.PrincipalID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "only one session could be ended")
			return
		}
		count += more
	}
	s.recordAccess(r, "auth.session_ended", "session", ended.PrincipalID, map[string]any{"email": ended.Email, "sessions": count})
	writeJSON(w, http.StatusOK, map[string]any{"ended": count})
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.deps.Store.ListAPITokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "API tokens could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

const maxAPITokenDays = 365

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string    `json:"name"`
		Role auth.Role `json:"role"`
		Days int       `json:"days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid API token request")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	switch {
	case body.Name == "" || len(body.Name) > 80:
		writeError(w, http.StatusBadRequest, "give the token a name of up to 80 characters, such as where it will be used")
		return
	case !slices.Contains(auth.TokenRoles, body.Role):
		writeError(w, http.StatusBadRequest, "an API token can be a collector, viewer or analyst. Changing endpoints needs a person")
		return
	case body.Days < 1 || body.Days > maxAPITokenDays:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a token can last from 1 to %d days", maxAPITokenDays))
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	t, secret, err := s.deps.Store.CreateAPIToken(r.Context(), body.Name, string(body.Role), p.Email, time.Duration(body.Days)*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the token could not be created")
		return
	}
	s.recordAccess(r, "auth.api_token_created", "api_token", t.ID, map[string]any{"name": t.Name, "role": t.Role, "expires_at": t.ExpiresAt})
	writeJSON(w, http.StatusCreated, struct {
		Token  *store.APIToken `json:"token"`
		Secret string          `json:"secret"`
	}{t, secret})
}

func (s *Server) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	t, err := s.deps.Store.RevokeAPIToken(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the token could not be revoked")
		return
	}
	if t == nil {
		writeError(w, http.StatusNotFound, "that token has already been revoked")
		return
	}
	s.recordAccess(r, "auth.api_token_revoked", "api_token", t.ID, map[string]any{"name": t.Name, "role": t.Role})
	writeJSON(w, http.StatusOK, map[string]any{"revoked": t.ID})
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	list := []store.Backup{}
	if s.deps.BackupDir != "" {
		found, err := store.ListBackups(s.deps.BackupDir)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "backups could not be listed")
			return
		}
		list = append(list, found...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": list, "folder": s.deps.BackupDir, "keep": s.deps.BackupKeep})
}

func (s *Server) handleMakeBackup(w http.ResponseWriter, r *http.Request) {
	if s.deps.BackupDir == "" {
		writeError(w, http.StatusConflict, "the sample estate is not backed up")
		return
	}
	b, err := s.deps.Store.Backup(r.Context(), s.deps.BackupDir, s.deps.BackupKeep, time.Now())
	if err != nil {
		log.Printf("backup: %v", err)
		writeError(w, http.StatusInternalServerError, "the backup failed: "+err.Error())
		return
	}
	s.recordAccess(r, "tenant.database.backed_up", "database_backup", filepath.Base(b.Path), map[string]any{"size_kib": b.SizeKiB})
	writeJSON(w, http.StatusCreated, map[string]any{"backup": b})
}
