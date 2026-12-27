package store

import (
	"context"
	"slices"
	"sync"
)

// memo keeps one large list for as long as nothing in the database changes. Working out a page can need the
// same list several times, and reading 100,000 rows takes about a second.
type memo[T any] struct {
	mu       sync.Mutex
	revision int64
	loaded   bool
	list     []T
}

// get returns a copy of the list, so callers can sort and filter it. What its items point to is shared, and
// must not be changed.
func (m *memo[T]) get(ctx context.Context, s *Store, load func() ([]T, error)) ([]T, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	revision, err := s.Revision(ctx)
	if err != nil {
		return nil, err
	}
	if !m.loaded || m.revision != revision {
		list, err := load()
		if err != nil {
			return nil, err
		}
		m.list, m.revision, m.loaded = list, revision, true
	}
	return slices.Clone(m.list), nil
}
