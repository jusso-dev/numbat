package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/store"
)

const minAttestationStatement = 20

func (s *Server) handleListAttestations(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Store.ListAttestations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "attestations could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attestations": list})
}

// handleCreateAttestations records one statement against one or more controls, with an expiry so that
// nobody is relying on something last checked years ago.
func (s *Server) handleCreateAttestations(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Controls    []string `json:"controls"`
		Outcome     string   `json:"outcome"`
		Statement   string   `json:"statement"`
		EvidenceRef string   `json:"evidence_ref"`
		ValidDays   int      `json:"valid_days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attestation payload")
		return
	}
	known := compliance.EssentialEightControls()
	controls := make([]string, 0, len(body.Controls))
	for _, c := range body.Controls {
		c = strings.ToUpper(strings.TrimSpace(c))
		if _, ok := known[c]; !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not an Essential Eight requirement", c))
			return
		}
		if !slices.Contains(controls, c) {
			controls = append(controls, c)
		}
	}
	statement := strings.TrimSpace(body.Statement)
	maxDays := int(compliance.MaxAttestationAge / (24 * time.Hour))
	if body.ValidDays == 0 {
		body.ValidDays = maxDays
	}
	switch {
	case len(controls) == 0:
		writeError(w, http.StatusBadRequest, "choose at least one requirement")
		return
	case !slices.Contains([]string{store.AttestedMet, store.AttestedNotMet, store.AttestedNotApplicable}, body.Outcome):
		writeError(w, http.StatusBadRequest, "outcome must be met, not_met or not_applicable")
		return
	case len(statement) < minAttestationStatement:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("say how you know, in at least %d characters", minAttestationStatement))
		return
	case body.ValidDays < 1 || body.ValidDays > maxDays:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("an attestation can last between 1 and %d days", maxDays))
		return
	}

	p, _ := auth.PrincipalFromContext(r.Context())
	now := time.Now().UTC()
	list := make([]store.Attestation, 0, len(controls))
	for _, c := range controls {
		list = append(list, store.Attestation{
			Control: c, Outcome: body.Outcome, Statement: statement, EvidenceRef: strings.TrimSpace(body.EvidenceRef),
			AttestedBy: p.Email, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, body.ValidDays),
		})
	}
	if err := s.deps.Store.SaveAttestations(r.Context(), list); err != nil {
		writeError(w, http.StatusInternalServerError, "attestations could not be saved")
		return
	}
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role),
		Action: "compliance.attested", ResourceType: "compliance_control", ResourceID: strings.Join(controls, ","),
		Outcome: "success", IPAddress: clientIP(r),
		Details: map[string]any{"outcome": body.Outcome, "statement": statement, "evidence_ref": body.EvidenceRef, "valid_days": body.ValidDays},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"attestations": list})
}
