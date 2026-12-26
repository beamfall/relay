package relay

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Add and Release run off the admission path. Their first caller owns a
// short collection window, so no independent goroutine can outlive the store.
// A Reserve never waits for the window: it seals the batch and dispatches
// immediately, after any previously queued byte deltas. Lease refreshes use
// a separate round trip with their own, potentially earlier, fence deadline.
const (
	fairUsePipelineDelay = 250 * time.Microsecond
	fairUsePipelineLimit = 64
)

type fairUsePipeline struct {
	pipe     redis.Pipeliner
	deadline time.Time
	done     chan struct{}
	err      error
}

func (s *redisFairUseStore) pipeline(ctx context.Context, immediate bool, queue func(redis.Pipeliner) redis.Cmder) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.pipelineMu.Lock()
	group := s.pending
	leader := group == nil
	if leader {
		group = &fairUsePipeline{pipe: s.client.Pipeline(), done: make(chan struct{})}
		s.pending = group
	}
	if deadline, ok := ctx.Deadline(); ok && (group.deadline.IsZero() || deadline.Before(group.deadline)) {
		group.deadline = deadline
	}
	cmd := queue(group.pipe)
	send := immediate || group.pipe.Len() >= fairUsePipelineLimit
	if !send && leader {
		s.pipelineMu.Unlock()
		select {
		case <-time.After(fairUsePipelineDelay):
		case <-group.done:
		case <-ctx.Done():
		}
		s.pipelineMu.Lock()
		send = s.pending == group
	}
	if send {
		s.pending = nil
	}
	s.pipelineMu.Unlock()
	if send {
		if !group.deadline.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, group.deadline)
			defer cancel()
		}
		_, group.err = group.pipe.Exec(ctx)
		close(group.done)
	} else {
		<-group.done
	}
	// Exec reports the first failed command even when others succeeded.
	// Prefer this caller's own response, but reject a transport failure
	// that left a command without a reply.
	if err := cmd.Err(); err != nil {
		return err
	}
	var serverErr redis.Error
	if group.err != nil && !errors.As(group.err, &serverErr) {
		return group.err
	}
	return nil
}

func (s *redisFairUseStore) runScript(ctx context.Context, script *redis.Script, keys []string, args ...any) *redis.Cmd {
	var cmd *redis.Cmd
	err := s.pipeline(ctx, script == redisReserveScript, func(pipe redis.Pipeliner) redis.Cmder {
		cmd = script.EvalSha(ctx, pipe, keys, args...)
		return cmd
	})
	// Script.Run cannot see NOSCRIPT until after the pipeline has executed.
	if redis.HasErrorPrefix(err, "NOSCRIPT") {
		return script.Eval(ctx, s.client, keys, args...)
	}
	if err != nil {
		cmd = redis.NewCmd(ctx)
		cmd.SetErr(err)
	}
	return cmd
}
