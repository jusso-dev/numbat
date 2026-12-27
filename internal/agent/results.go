package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// ResultBox keeps the outcome of each fix on disk until the server has it. Without it, a server that is restarting when
// a fix finishes would never hear about it, would count the endpoint as failed, and could run the fix again.
type ResultBox struct {
	mu      sync.Mutex
	path    string
	waiting []protocol.TaskResultRequest
}

// OpenResultBox loads what an earlier run could not deliver.
func OpenResultBox(path string) *ResultBox {
	b := &ResultBox{path: path}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &b.waiting)
	}
	return b
}

// Add saves an outcome before anything tries to send it.
func (b *ResultBox) Add(res protocol.TaskResultRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting = append(b.waiting, res)
	return b.save()
}

// Send delivers what is waiting, oldest first. It drops one that the server refuses, because sending it again would not
// change the answer. One that gets another answer is kept for later, without holding up the rest. If nothing answers, it
// stops.
func (b *ResultBox) Send(ctx context.Context, report func(context.Context, protocol.TaskResultRequest) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var problems error
	for i := 0; i < len(b.waiting); {
		if err := report(ctx, b.waiting[i]); err != nil {
			problems = errors.Join(problems, err)
			var answer *StatusError
			if !errors.As(err, &answer) || answer.Code >= 500 {
				return problems
			}
			if !answer.Final() {
				i++
				continue
			}
		}
		b.waiting = slices.Delete(b.waiting, i, i+1)
		if err := b.save(); err != nil {
			return errors.Join(problems, err)
		}
	}
	return problems
}

func (b *ResultBox) save() error {
	raw, err := json.Marshal(b.waiting)
	if err != nil {
		return err
	}
	return writeFileAtomic(b.path, raw, 0o600)
}

// StatusError is an answer from the server other than success.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return e.Message }

// Final reports whether asking again would get the same answer. A sign-in problem can be put right on the server.
func (e *StatusError) Final() bool {
	switch e.Code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusGone, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// maxFixesPerCheckIn stops one check-in from going on for ever. The rest wait for the next one.
const maxFixesPerCheckIn = 20

// RunFixes collects and runs fixes one at a time, until there are none left or something goes wrong. The server decides
// again before each one, so a rollout that has been stopped or a window that has closed ends this too. It returns how
// many were run.
func RunFixes(ctx context.Context, c *Client, exec *Executor, box *ResultBox) (int, error) {
	ran := 0
	for ran < maxFixesPerCheckIn && ctx.Err() == nil {
		tasks, err := c.PollTasks(ctx)
		if err != nil || len(tasks) == 0 {
			return ran, err
		}
		for i := range tasks {
			began := time.Now()
			res := exec.Execute(ctx, &tasks[i])
			ran++
			hung := time.Since(began) >= exec.limit()
			saved := box.Add(res)
			if err := box.Send(ctx, c.ReportTaskResult); err != nil {
				return ran, errors.Join(saved, err)
			}
			if hung {
				return ran, nil // whatever is in the way of this one is likely to be in the way of the next
			}
		}
	}
	return ran, ctx.Err()
}
