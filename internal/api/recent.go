package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/vuln"
)

// recent keeps the last result of something slow to work out from the whole estate. Several pages need the
// same results, and on a large estate each takes seconds.
//
// A result is reused if nothing in the database has changed. Agents report all the time, so it is also
// reused for a short while after they do. It is never reused after a person changes something, because they
// would be looking for the effect.
type recent[T any] struct {
	mu       sync.Mutex // also makes simultaneous requests share one calculation
	value    T
	at       time.Time
	revision int64
	edits    int64
}

func (r *recent[T]) get(ctx context.Context, s *Server, work func(context.Context) (T, error)) (T, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	edits := s.edits.Load()
	revision, err := s.deps.Store.Revision(ctx)
	if err != nil {
		return r.value, err
	}
	if !r.at.IsZero() {
		unchanged := revision == r.revision
		recentEnough := time.Since(r.at) < s.deps.ReuseFor && edits == r.edits && ctx.Value(changing{}) == nil
		if unchanged || recentEnough {
			return r.value, nil
		}
	}
	value, err := work(ctx)
	if err != nil {
		return value, err
	}
	r.value, r.at, r.revision, r.edits = value, time.Now(), revision, edits
	return value, nil
}

// last is what was worked out in the past few minutes, for a request that changes nothing it depends on.
func (r *recent[T]) last(ctx context.Context, s *Server, work func(context.Context) (T, error)) (T, error) {
	r.mu.Lock()
	value, fresh := r.value, !r.at.IsZero() && time.Since(r.at) < 5*time.Minute
	r.mu.Unlock()
	if fresh {
		return value, nil
	}
	return r.get(ctx, s, work)
}

// changing marks a request that can change something, so it has to see its own effects.
type changing struct{}

// trackEdits notices when a person or a pipeline changes something.
func (s *Server) trackEdits(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		defer s.edits.Add(1)
		next(w, r.WithContext(context.WithValue(r.Context(), changing{}, true)))
	}
}

// posture, health, updates and analysis return shared results. Callers must not change them.
func (s *Server) posture(ctx context.Context) (*compliance.PostureSummary, error) {
	return s.recentPosture.get(ctx, s, s.deps.Compliance.Evaluate)
}

func (s *Server) updates(ctx context.Context) ([]vuln.Update, error) {
	return s.recentUpdates.get(ctx, s, s.deps.Vuln.Updates)
}

func (s *Server) health(ctx context.Context) (*vuln.EstateHealth, error) {
	return s.recentHealth.get(ctx, s, s.deps.Vuln.ComputeEstateHealth)
}

func (s *Server) analysis(ctx context.Context) (*attackpath.AnalysisResult, error) {
	return s.recentAnalysis.get(ctx, s, s.computeAttackPathAnalysis)
}
