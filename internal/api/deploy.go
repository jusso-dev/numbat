package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/jusso-dev/numbat/internal/agent"
	"github.com/jusso-dev/numbat/internal/intune"
)

// hostedChecksums returns the SHA-256 of each agent this server hosts, by download name.
func (s *Server) hostedChecksums() map[string]string {
	out := map[string]string{}
	for name, meta := range allowedAgentDownloadFiles {
		if meta.OS == "all" {
			continue
		}
		if sum := s.computeHostedBinarySHA256(name); sum != "" {
			out[name] = sum
		}
	}
	return out
}

// handleAgentPackage makes the scripts that install the agent, to read on screen or as a ZIP.
func (s *Server) handleAgentPackage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServerURL      string `json:"server_url"`
		EnrolmentToken string `json:"enrolment_token"`
		Ring           string `json:"ring"`
		AllowAutoHeal  bool   `json:"allow_auto_heal"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "the request is not valid JSON")
		return
	}
	pkg := intune.Package{
		ServerURL:      body.ServerURL,
		EnrolmentToken: strings.TrimSpace(body.EnrolmentToken),
		Ring:           body.Ring,
		AllowAutoHeal:  body.AllowAutoHeal,
		AgentVersion:   agent.AgentVersion,
		Checksums:      s.hostedChecksums(),
		AllowInsecure:  s.deps.Auth.LocalDemoEnabled(),
	}
	if r.URL.Query().Get("format") != "zip" {
		files, err := pkg.Files()
		if err != nil {
			writeRefusal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"files": files})
		return
	}
	var windowsAgent []byte
	if pkg.Checksums[intune.WindowsAgent] != "" {
		var err error
		if windowsAgent, err = os.ReadFile(filepath.Join(s.deps.DownloadsDir, intune.WindowsAgent)); err != nil {
			writeError(w, http.StatusInternalServerError, "the Windows agent could not be read")
			return
		}
	}
	raw, err := pkg.Zip(windowsAgent)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s.sendExport(w, r, "numbat-agent.zip", "application/zip", "agent.package.downloaded",
		map[string]any{"ring": pkg.Ring, "allow_auto_heal": pkg.AllowAutoHeal, "server_url": pkg.ServerURL}, raw)
}
