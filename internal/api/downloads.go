package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type agentBinaryMeta struct {
	OS   string
	Arch string
}

var allowedAgentDownloadFiles = map[string]agentBinaryMeta{
	"numbat-agent-windows-amd64.exe": {OS: "windows", Arch: "amd64"},
	"numbat-agent-linux-amd64":       {OS: "linux", Arch: "amd64"},
	"numbat-agent-linux-arm64":       {OS: "linux", Arch: "arm64"},
	"numbat-agent-darwin-arm64":      {OS: "darwin", Arch: "arm64"},
	"numbat-agent-darwin-amd64":      {OS: "darwin", Arch: "amd64"},
	"SHA256SUMS.txt":                 {OS: "all", Arch: "checksums"},
}

// handleDownloadAgentBinary serves compiled numbat-agent binaries and SHA256SUMS.txt from the
// sovereign server's configured DownloadsDir so Intune Win32, macOS, and Linux scripts pull binaries
// exclusively inside the customer tenancy with zero external CDN dependencies.
func (s *Server) handleDownloadAgentBinary(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	if _, ok := allowedAgentDownloadFiles[filename]; !ok {
		http.NotFound(w, r)
		return
	}
	if strings.TrimSpace(s.deps.DownloadsDir) == "" {
		http.NotFound(w, r)
		return
	}

	fullPath := filepath.Join(s.deps.DownloadsDir, filename)
	f, err := os.Open(fullPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash agent artefact")
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to seek agent artefact")
		return
	}

	sumHex := hex.EncodeToString(h.Sum(nil))
	if filename == "SHA256SUMS.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Numbat-SHA256", sumHex)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, filename, info.ModTime(), f)
}

// handleListIntuneBinaries lists compiled numbat-agent artefacts hosted locally on this sovereign server
// together with their computed SHA-256 digests for Intune Win32 / macOS / Linux installer pinning.
func (s *Server) handleListIntuneBinaries(w http.ResponseWriter, r *http.Request) {
	type binaryEntry struct {
		Filename     string `json:"filename"`
		OS           string `json:"os"`
		Arch         string `json:"arch"`
		SizeBytes    int64  `json:"size_bytes"`
		SHA256       string `json:"sha256"`
		DownloadPath string `json:"download_path"`
	}

	names := make([]string, 0, len(allowedAgentDownloadFiles))
	for name := range allowedAgentDownloadFiles {
		if name == "SHA256SUMS.txt" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	items := make([]binaryEntry, 0, len(names))
	dir := strings.TrimSpace(s.deps.DownloadsDir)
	if dir != "" {
		for _, name := range names {
			fullPath := filepath.Join(dir, name)
			f, err := os.Open(fullPath)
			if err != nil {
				continue
			}
			info, statErr := f.Stat()
			if statErr != nil || info.IsDir() {
				_ = f.Close()
				continue
			}
			h := sha256.New()
			_, copyErr := io.Copy(h, f)
			_ = f.Close()
			if copyErr != nil {
				continue
			}
			meta := allowedAgentDownloadFiles[name]
			items = append(items, binaryEntry{
				Filename:     name,
				OS:           meta.OS,
				Arch:         meta.Arch,
				SizeBytes:    info.Size(),
				SHA256:       hex.EncodeToString(h.Sum(nil)),
				DownloadPath: "/downloads/" + name,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"downloads_dir_configured": dir != "",
		"binaries":                 items,
	})
}

func (s *Server) computeHostedBinarySHA256(filename string) string {
	dir := strings.TrimSpace(s.deps.DownloadsDir)
	if dir == "" {
		return ""
	}
	if _, ok := allowedAgentDownloadFiles[filename]; !ok {
		return ""
	}
	f, err := os.Open(filepath.Join(dir, filename))
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
