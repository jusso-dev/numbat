package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/store"
)

func (s *Server) writeEssentials(w http.ResponseWriter, r *http.Request, status int, posture *compliance.PostureSummary, err error) {
	var view *compliance.EssentialsView
	if err == nil {
		view, err = s.deps.Compliance.Essentials(r.Context(), posture)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ASD Essentials could not be worked out")
		return
	}
	writeJSON(w, status, view)
}

func (s *Server) handleGetEssentials(w http.ResponseWriter, r *http.Request) {
	posture, err := s.posture(r.Context())
	s.writeEssentials(w, r, http.StatusOK, posture, err)
}

// handleRateEssentials records an assessor's decision about one action in one domain. ASD wants each domain assessed
// by itself, so there is no way to rate them all at once.
func (s *Server) handleRateEssentials(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action      string   `json:"action"`
		Domain      string   `json:"domain"`
		Rating      string   `json:"rating"`
		Statements  []string `json:"statements"`
		Reason      string   `json:"reason"`
		EvidenceRef string   `json:"evidence_ref"`
		ValidDays   int      `json:"valid_days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rating")
		return
	}
	fw := essentials.Current()
	action, ok := fw.Action(body.Action)
	reason := strings.TrimSpace(body.Reason)
	maxDays := int(compliance.MaxAttestationAge / (24 * time.Hour))
	if body.ValidDays == 0 {
		body.ValidDays = maxDays
	}
	switch {
	case !ok:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not an action in ASD Essentials", body.Action))
		return
	case !slices.Contains(action.Domains, body.Domain):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ASD does not apply %s to the domain %q", action.ID, body.Domain))
		return
	case !slices.Contains([]string{store.RatedNotAssessed, store.RatedNotEffective, store.RatedPartiallyEffective, store.RatedFullyEffective}, body.Rating):
		writeError(w, http.StatusBadRequest, "rating must be not_effective, partially_effective, fully_effective or not_assessed")
		return
	case len(reason) < minAttestationStatement:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("say how you know, in at least %d characters", minAttestationStatement))
		return
	case body.ValidDays < 1 || body.ValidDays > maxDays:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a rating can last between 1 and %d days", maxDays))
		return
	}
	// Kept in ASD's order, and each only once.
	var isTrue []string
	for _, st := range action.Statements() {
		if slices.Contains(body.Statements, st.ID) {
			isTrue = append(isTrue, st.ID)
		}
	}
	for _, id := range body.Statements {
		if !slices.Contains(isTrue, id) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%s has no statement %q", action.ID, id))
			return
		}
	}

	p, _ := auth.PrincipalFromContext(r.Context())
	now := time.Now().UTC()
	rating := store.EssentialsRating{
		Action: action.ID, Domain: body.Domain, Rating: body.Rating, Statements: isTrue, Reason: reason, EvidenceRef: strings.TrimSpace(body.EvidenceRef),
		Version: fw.Version, AssessedBy: p.Email, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, body.ValidDays),
	}
	if err := s.deps.Store.SaveEssentialsRatings(r.Context(), rating); err != nil {
		writeError(w, http.StatusInternalServerError, "the rating could not be saved")
		return
	}
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role),
		Action: "compliance.essentials.rated", ResourceType: "asd_essentials_action", ResourceID: action.ID + "/" + body.Domain,
		Outcome: "success", IPAddress: clientIP(r),
		Details: map[string]any{
			"rating": body.Rating, "statements": isTrue, "rating_from_statements": action.FromStatements(isTrue),
			"reason": reason, "evidence_ref": rating.EvidenceRef, "valid_days": body.ValidDays, "framework_version": fw.Version,
		},
	})
	// A rating changes nothing that Numbat checks, and working all of that out again takes seconds on a large estate.
	posture, err := s.recentPosture.last(r.Context(), s, s.deps.Compliance.Evaluate)
	s.writeEssentials(w, r, http.StatusCreated, posture, err)
}

func (s *Server) complianceCSV(ctx context.Context, posture *compliance.PostureSummary, framework, status string) ([]byte, string, error) {
	if !strings.EqualFold(framework, "asd-essentials") {
		return compliance.RenderFrameworkCSV(posture, framework, status)
	}
	view, err := s.deps.Compliance.Essentials(ctx, posture)
	if err != nil {
		return nil, "", err
	}
	data, err := compliance.RenderEssentialsCSV(view, posture.OrganisationName)
	return data, "asd-essentials", err
}
