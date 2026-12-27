package api

import (
	"errors"
	"net/http"

	"github.com/jusso-dev/numbat/internal/cloud"
)

func (s *Server) handleGetCloud(w http.ResponseWriter, r *http.Request) {
	services := []cloud.Service{}
	if s.deps.Cloud != nil {
		var err error
		if services, err = s.deps.Cloud.Services(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, "the cloud services could not be listed")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": services})
}

// handleSyncCloud reads the connected services again. That can take a minute, and nothing in them is changed.
func (s *Server) handleSyncCloud(w http.ResponseWriter, r *http.Request) {
	err := cloud.ErrNotConnected
	if s.deps.Cloud != nil {
		err = s.deps.Cloud.Sync(r.Context())
	}
	switch {
	case errors.Is(err, cloud.ErrNotConnected):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.recordAccess(r, "cloud.read_failed", "cloud", "", map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "the cloud services could not be read, so you still see what was found before: "+err.Error())
		return
	}
	s.recordAccess(r, "cloud.read", "cloud", "", map[string]any{})
	s.handleGetCloud(w, r)
}
