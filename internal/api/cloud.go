package api

import (
	"errors"
	"net/http"

	"github.com/jusso-dev/numbat/internal/cloud"
)

// onlyPartly reports whether every service was read, although some of it was not.
func onlyPartly(err error) bool {
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range many.Unwrap() {
			if !errors.Is(e, cloud.ErrPartly) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, cloud.ErrPartly)
}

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
	if err != nil && onlyPartly(err) {
		err = nil // the page says which parts
	}
	switch {
	case errors.Is(err, cloud.ErrNotConnected):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.recordAccess(r, "cloud.read_failed", "cloud", "", map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "not every cloud service could be read. "+err.Error())
		return
	}
	s.recordAccess(r, "cloud.read", "cloud", "", map[string]any{})
	s.handleGetCloud(w, r)
}
