package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
)

// checksumHeader carries the SHA-256 of an exported file, which is also in the audit log.
const checksumHeader = "X-Numbat-SHA256"

// sendExport records the file's checksum in the audit log and then sends it, so that a copy handed over later can be
// checked against the log. Nothing is sent if it cannot be recorded.
func (s *Server) sendExport(w http.ResponseWriter, r *http.Request, filename, contentType, action string, details map[string]any, raw []byte) {
	p, _ := auth.PrincipalFromContext(r.Context())
	sum := sha256.Sum256(raw)
	checksum := hex.EncodeToString(sum[:])
	details["sha256"] = checksum
	details["bytes"] = len(raw)
	if _, err := s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       action,
		ResourceType: "report",
		ResourceID:   filename,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      details,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "the export could not be recorded in the audit log, so it was not sent")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set(checksumHeader, checksum)
	_, _ = w.Write(raw)
}

// reportOptions reads what the report should include. With nothing sent, it includes everything.
func reportOptions(r *http.Request) (compliance.ReportOptions, error) {
	opts := compliance.ReportOptions{
		Audience:            "technical",
		IncludeAttackPaths:  true,
		IncludeDeviceMatrix: true,
		IncludeVulnQueue:    true,
		IncludeM365:         true,
		IncludeCloud:        true,
		IncludeAuditProof:   true,
	}
	if err := decodeJSON(r, &opts); err != nil && !errors.Is(err, io.EOF) {
		return opts, errors.New("the report options are not valid JSON")
	}
	if opts.Audience != "board" && opts.Audience != "technical" {
		return opts, errors.New("audience must be board or technical")
	}
	return opts, nil
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	formats := map[string]struct {
		contentType string
		render      func(*compliance.ReportBundle) ([]byte, error)
	}{
		"html": {"text/html; charset=utf-8", compliance.RenderReportHTML},
		"csv":  {"text/csv; charset=utf-8", compliance.RenderReportCSV},
		"json": {"application/json; charset=utf-8", compliance.RenderReportJSON},
	}
	format := r.URL.Query().Get("format")
	f, ok := formats[format]
	if !ok {
		writeError(w, http.StatusBadRequest, "format must be html, csv or json")
		return
	}
	opts, err := reportOptions(r)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	bundle, err := s.deps.Compliance.BuildReport(r.Context(), p.Email, opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the report could not be made: "+err.Error())
		return
	}
	raw, err := f.render(bundle)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the report could not be made: "+err.Error())
		return
	}
	s.sendExport(w, r, "numbat-report."+format, f.contentType, "report.exported", map[string]any{"format": format, "audience": opts.Audience}, raw)
}

func (s *Server) handleEvidencePack(w http.ResponseWriter, r *http.Request) {
	opts, err := reportOptions(r)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	raw, err := s.deps.Compliance.BuildEvidencePack(r.Context(), p.Email, opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the evidence pack could not be made: "+err.Error())
		return
	}
	s.sendExport(w, r, "numbat-evidence-pack.zip", "application/zip", "report.evidence_pack.exported", map[string]any{"audience": opts.Audience}, raw)
}
