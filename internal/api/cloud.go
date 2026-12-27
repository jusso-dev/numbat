package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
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
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
		connected := []cloud.Service{}
		if s.deps.Cloud != nil {
			var err error
			if connected, err = s.deps.Cloud.Connected(r.Context()); err != nil {
				writeError(w, http.StatusInternalServerError, "the cloud services could not be exported")
				return
			}
		}
		raw, err := compliance.RenderCloudCSV(connected)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the cloud services could not be exported")
			return
		}
		s.recordAccess(r, "cloud.export_csv", "cloud", "", map[string]any{"services": len(connected)})
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-cloud-settings.csv"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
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
