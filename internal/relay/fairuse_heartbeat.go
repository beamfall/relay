package relay

import (
	"context"
	"time"
)

// One worker owns refreshes for all active leases on a tunnel. Membership,
// confirmation times and the outstanding request are protected by reservationsMu.
// Never hold that lock during Redis I/O or stream closure.
type tunnelHeartbeat struct {
	usage           *tunnelUsage
	members         map[*fairUseReservation]struct{}
	stop            context.CancelFunc
	done            chan struct{}
	wake            chan struct{}
	requestDeadline time.Time
	cancelRequest   context.CancelFunc
}

func (r *fairUseReservation) fenceAt() time.Time {
	p := r.usage.parent
	return r.confirmed.Add(p.leaseTTL - p.fenceMargin)
}

func (r *fairUseReservation) start(closeFence func()) {
	r.startOnce.Do(func() {
		u := r.usage
		p := u.parent
		p.mu.Lock()
		if p.closed || r.released.Load() {
			p.mu.Unlock()
			r.release()
			return
		}
		p.reservationsMu.Lock()
		defer p.mu.Unlock()
		defer p.reservationsMu.Unlock()
		if u.heartbeat == nil {
			ctx, stop := context.WithCancel(p.ctx)
			g := &tunnelHeartbeat{usage: u, members: make(map[*fairUseReservation]struct{}), stop: stop, done: make(chan struct{}), wake: make(chan struct{}, 1)}
			u.heartbeat = g
			p.reservationWorkWG.Add(1)
			go g.run(ctx)
		}
		g := u.heartbeat
		r.workerDone = g.done
		r.closeFence = closeFence
		g.members[r] = struct{}{}
		// Opening a stream can take longer than later reservations. Do not
		// let an outstanding refresh postpone the older stream's fence.
		if r.fenceAt().Before(g.requestDeadline) {
			g.cancelRequest()
		}
		select {
		case g.wake <- struct{}{}:
		default:
		}
	})
}

func (r *fairUseReservation) leaveHeartbeatLocked() {
	g := r.usage.heartbeat
	if g == nil {
		return
	}
	delete(g.members, r)
	if len(g.members) == 0 {
		g.stop()
		r.usage.heartbeat = nil
	}
}

// A carrier FIN can stall on its session write. Never let that wait
// postpone other streams' deadlines or renewals. Only a fenced stream
// needs a cleanup goroutine, joined before its reservation is released.
func (r *fairUseReservation) fenceLocked() {
	r.leaveHeartbeatLocked()
	if r.closeFence == nil {
		return
	}
	r.fenceDone = make(chan struct{})
	go func() {
		defer close(r.fenceDone)
		r.closeFence()
	}()
}

func (g *tunnelHeartbeat) run(ctx context.Context) {
	p := g.usage.parent
	defer p.reservationWorkWG.Done()
	defer close(g.done)
	ticker := time.NewTicker(p.heartbeatInterval)
	defer ticker.Stop()
	for {
		p.reservationsMu.Lock()
		var earliest time.Time
		for r := range g.members {
			if at := r.fenceAt(); earliest.IsZero() || at.Before(earliest) {
				earliest = at
			}
		}
		p.reservationsMu.Unlock()
		if earliest.IsZero() {
			return
		}
		timer := time.NewTimer(time.Until(earliest))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-g.wake:
			timer.Stop()
		case <-timer.C:
			g.expire()
		case <-ticker.C:
			timer.Stop()
			g.refresh(ctx)
		}
	}
}

func (g *tunnelHeartbeat) expire() {
	p := g.usage.parent
	p.reservationsMu.Lock()
	now := time.Now()
	for r := range g.members {
		if !now.Before(r.fenceAt()) {
			p.reservations[r] = false
			r.fenceLocked()
		}
	}
	p.reservationsMu.Unlock()
}

type leaseRefreshStore interface {
	refreshLeases(context.Context, string, []string, time.Duration) (time.Time, []bool, error)
}

func (g *tunnelHeartbeat) refresh(ctx context.Context) {
	p := g.usage.parent
	p.reservationsMu.Lock()
	if len(g.members) == 0 {
		p.reservationsMu.Unlock()
		return
	}
	reservations := make([]*fairUseReservation, 0, len(g.members))
	ids := make([]string, 0, len(g.members))
	started := time.Now()
	deadline := started.Add(2 * time.Second)
	for r := range g.members {
		reservations = append(reservations, r)
		ids = append(ids, r.id)
		if at := r.fenceAt(); at.Before(deadline) {
			deadline = at
		}
	}
	if !deadline.After(started) {
		p.reservationsMu.Unlock()
		g.expire()
		return
	}
	request, cancel := context.WithDeadline(ctx, deadline)
	g.requestDeadline, g.cancelRequest = deadline, cancel
	p.reservationsMu.Unlock()

	found, err := g.refreshStore(request, ids)
	cancel()
	p.reservationsMu.Lock()
	g.requestDeadline, g.cancelRequest = time.Time{}, nil
	now := time.Now()
	for i, r := range reservations {
		if _, active := g.members[r]; !active {
			continue
		}
		fence := !now.Before(r.fenceAt()) || (err == nil && !found[i])
		confirmed := err == nil && !fence
		p.reservations[r] = confirmed
		if confirmed {
			r.confirmed = started
		}
		if fence {
			r.fenceLocked()
		}
	}
	p.reservationsMu.Unlock()
}

func (g *tunnelHeartbeat) refreshStore(ctx context.Context, ids []string) ([]bool, error) {
	u := g.usage
	p := u.parent
	if store, ok := p.store.(leaseRefreshStore); ok {
		_, found, err := store.refreshLeases(ctx, u.id, ids, p.leaseTTL)
		return found, err
	}
	found := make([]bool, len(ids))
	for i, id := range ids {
		_, ok, err := p.store.Refresh(ctx, u.id, id, p.leaseTTL)
		if err != nil {
			return nil, err
		}
		found[i] = ok
	}
	return found, nil
}
