package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Ratings of an action under ASD Essentials. "Not assessed" is neutral, and never the same as "not effective".
const (
	RatedNotAssessed        = "not_assessed"
	RatedNotEffective       = "not_effective"
	RatedPartiallyEffective = "partially_effective"
	RatedFullyEffective     = "fully_effective"
)

// EssentialsRating is what an assessor decided about one action in one domain.
type EssentialsRating struct {
	ID          string    `json:"id"`
	Action      string    `json:"action"`
	Domain      string    `json:"domain"`
	Rating      string    `json:"rating"`
	Statements  []string  `json:"statements"` // ASD's indicators that the assessor found to be true, such as FE-1
	Reason      string    `json:"reason"`
	EvidenceRef string    `json:"evidence_ref,omitempty"`
	Version     string    `json:"version"` // the release of the framework that it was assessed against
	AssessedBy  string    `json:"assessed_by"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Lapsed reports whether the rating is past its review date.
func (r EssentialsRating) Lapsed(now time.Time) bool { return !r.ExpiresAt.After(now) }

// SaveEssentialsRatings adds ratings. The earlier ones are kept as history.
func (s *Store) SaveEssentialsRatings(ctx context.Context, list ...EssentialsRating) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, r := range list {
		if r.ID == "" {
			r.ID = uuid.NewString()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO essentials_ratings (id, action, domain, rating, statements, reason, evidence_ref, version, assessed_by, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, r.ID, r.Action, r.Domain, r.Rating, strings.Join(r.Statements, " "), r.Reason, r.EvidenceRef, r.Version, r.AssessedBy,
			r.CreatedAt.UTC().Format(time.RFC3339Nano), r.ExpiresAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListEssentialsRatings returns every rating ever given, newest first.
func (s *Store) ListEssentialsRatings(ctx context.Context) ([]EssentialsRating, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, action, domain, rating, statements, reason, evidence_ref, version, assessed_by, created_at, expires_at
		FROM essentials_ratings ORDER BY rowid DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EssentialsRating{}
	for rows.Next() {
		var r EssentialsRating
		var statements, created, expires string
		if err := rows.Scan(&r.ID, &r.Action, &r.Domain, &r.Rating, &statements, &r.Reason, &r.EvidenceRef, &r.Version, &r.AssessedBy, &created, &expires); err != nil {
			return nil, err
		}
		r.Statements = strings.Fields(statements)
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		r.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
		out = append(out, r)
	}
	return out, rows.Err()
}
