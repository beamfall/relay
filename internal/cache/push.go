package cache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

const (
	// MaxSegmentBytes bounds a single cached media segment in RAM during push
	// and pull so one oversized segment cannot buffer up to TenantCapBytes (25 GiB).
	MaxSegmentBytes int64 = 64 * 1024 * 1024

	rejectedPushDrainTimeout  = 5 * time.Second
	defaultCarrierMaxStreams  = 64
	defaultFrameReadTimeout   = 5 * time.Second
	defaultStreamIOTimeout    = 30 * time.Second
	defaultMaxGovernorBuckets = 4096
	defaultGovernorBucketTTL  = 10 * time.Minute
)

type PushRequest struct {
	SegmentSetID string
	Segment      string
	ContentType  string
	ExpiresAt    time.Time
	Body         []byte
}

type PullRequest struct {
	CarrierID    string
	SegmentSetID string
	Segment      string
}

type PullFetcher func(context.Context, PullRequest) (Entry, bool, error)

type PushAck struct {
	Status string
	Error  string
	Quota  QuotaState
}

type PushGovernor struct {
	rate  int64
	burst int64
	slots chan struct{}

	mu         sync.Mutex
	buckets    map[string]*pushBucket
	maxBuckets int
	bucketTTL  time.Duration
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
}

type pushBucket struct {
	turn   chan struct{}
	tokens float64
	last   time.Time
	// Protected by PushGovernor.mu, including while queued for a turn.
	users int
	seen  time.Time
}

func NewPushGovernor(rateBytesPerSecond, burstBytes int64, globalConcurrent int) *PushGovernor {
	if burstBytes <= 0 {
		burstBytes = rateBytesPerSecond
	}
	var slots chan struct{}
	if globalConcurrent > 0 {
		slots = make(chan struct{}, globalConcurrent)
	}
	return &PushGovernor{
		rate:       rateBytesPerSecond,
		burst:      burstBytes,
		slots:      slots,
		buckets:    make(map[string]*pushBucket),
		maxBuckets: defaultMaxGovernorBuckets,
		bucketTTL:  defaultGovernorBucketTTL,
		now:        time.Now,
		sleep:      sleepContext,
	}
}

func (g *PushGovernor) Wait(ctx context.Context, tenant string, bytes int64) error {
	if g == nil || bytes <= 0 || g.rate <= 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b := g.pinBucket(tenant)
	if b == nil {
		return errors.New("cache push governor at tenant capacity")
	}
	defer g.unpinBucket(b)
	if err := g.acquire(ctx); err != nil {
		return err
	}
	defer g.release()
	// Serialize reservations for one tenant, but let queued streams leave
	// independently when their own budgets expire.
	select {
	case b.turn <- struct{}{}:
		defer func() { <-b.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := g.now()
	if b.last.IsZero() {
		b.last = now
		b.tokens = float64(g.burst)
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens = min(float64(g.burst), b.tokens+elapsed*float64(g.rate))
	b.last = now
	if b.tokens >= float64(bytes) {
		b.tokens -= float64(bytes)
		return nil
	}
	missing := float64(bytes) - b.tokens
	wait := time.Duration(missing / float64(g.rate) * float64(time.Second))
	if err := g.sleep(ctx, wait); err != nil {
		return err
	}
	// A canceled wait must not leave future token debt.
	b.tokens = 0
	b.last = now.Add(wait)
	return nil
}

func (g *PushGovernor) acquire(ctx context.Context) error {
	if g.slots == nil {
		return nil
	}
	select {
	case g.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *PushGovernor) release() {
	if g.slots != nil {
		<-g.slots
	}
}

func (g *PushGovernor) unpinBucket(b *pushBucket) {
	g.mu.Lock()
	b.users--
	b.seen = g.now()
	g.mu.Unlock()
}

// Discarding a partially refilled bucket would grant a new burst on re-entry.
// With no users, the governor lock also excludes writes to tokens and last.
func (g *PushGovernor) evictable(b *pushBucket, now time.Time) bool {
	return b.users == 0 && (b.last.IsZero() || b.tokens+now.Sub(b.last).Seconds()*float64(g.rate) >= float64(g.burst))
}

func (g *PushGovernor) pinBucket(tenant string) *pushBucket {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if b := g.buckets[tenant]; b != nil {
		b.users++
		return b
	}
	ttl := g.bucketTTL
	if ttl <= 0 {
		ttl = defaultGovernorBucketTTL
	}
	for k, existing := range g.buckets {
		if now.Sub(existing.seen) > ttl && g.evictable(existing, now) {
			delete(g.buckets, k)
		}
	}
	maxB := g.maxBuckets
	if maxB <= 0 {
		maxB = defaultMaxGovernorBuckets
	}
	for len(g.buckets) >= maxB {
		var oldestKey string
		var oldest *pushBucket
		for k, existing := range g.buckets {
			if g.evictable(existing, now) && (oldest == nil || existing.seen.Before(oldest.seen)) {
				oldestKey = k
				oldest = existing
			}
		}
		if oldest == nil {
			return nil
		}
		delete(g.buckets, oldestKey)
	}
	b := &pushBucket{users: 1, seen: now, turn: make(chan struct{}, 1)}
	g.buckets[tenant] = b
	return b
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type CarrierHandler struct {
	Store            *Store
	Governor         *PushGovernor
	Pull             PullFetcher
	MaxStreams       int
	FrameReadTimeout time.Duration
	StreamIOTimeout  time.Duration

	// One budget for all carrier generations, including callbacks that are
	// still unwinding after a disconnect.
	initSlots sync.Once
	slots     chan struct{}
}

func (h *CarrierHandler) maxStreams() int {
	if h.MaxStreams > 0 {
		return h.MaxStreams
	}
	return defaultCarrierMaxStreams
}

func (h *CarrierHandler) frameReadTimeout() time.Duration {
	if h.FrameReadTimeout > 0 {
		return h.FrameReadTimeout
	}
	return defaultFrameReadTimeout
}

func (h *CarrierHandler) streamIOTimeout() time.Duration {
	if h.StreamIOTimeout > 0 {
		return h.StreamIOTimeout
	}
	return defaultStreamIOTimeout
}

// Serve owns one cache session. Reuse the handler across reconnects.
func (h *CarrierHandler) Serve(ctx context.Context, session protocol.Session) error {
	if h.Store == nil && h.Pull == nil {
		return errors.New("cache store is required")
	}
	h.initSlots.Do(func() { h.slots = make(chan struct{}, h.maxStreams()) })
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Interrupt Accept on parent cancellation. CloseChan also wakes the
	// admission wait when every slot is occupied by a callback.
	stop := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stop()
	for {
		select {
		case h.slots <- struct{}{}:
		case <-session.CloseChan():
			return nil
		case <-ctx.Done():
			return nil
		}
		conn, err := session.Accept()
		if err != nil {
			<-h.slots
			if session.IsClosed() || ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer func() { <-h.slots }()
			h.handle(ctx, conn)
		}()
	}
}

func (h *CarrierHandler) handle(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { abortStream(conn) })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(h.frameReadTimeout()))
	frame, err := protocol.ReadFrame(conn)
	if err != nil {
		abortStream(conn)
		return
	}
	// A push waits for its rate budget as long as the session lives: a segment
	// above the burst can need more than one stream budget.
	var admitErr error
	if frame.Type == protocol.FrameCachePush {
		if admitErr = h.admitPush(ctx, frame.CachePush); ctx.Err() != nil {
			abortStream(conn)
			return
		}
	}
	// Include inventory and early rejection writes in the stream budget.
	ctx, cancel := context.WithTimeout(ctx, h.streamIOTimeout())
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	switch frame.Type {
	case protocol.FrameCachePush:
		err = h.handlePush(ctx, conn, frame.CachePush, admitErr)
	case protocol.FrameCacheInventoryRequest:
		err = h.handleInventory(conn, frame.CacheInventoryRequest)
	case protocol.FrameCachePullRequest:
		err = h.handlePull(ctx, conn, frame.CachePullRequest)
	default:
		abortStream(conn)
		return
	}
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		abortStream(conn)
	} else {
		protocol.FinishStream(conn)
	}
}

func (h *CarrierHandler) maxPushBytes() int64 {
	return min(h.Store.TenantCapBytes, MaxSegmentBytes)
}

func (h *CarrierHandler) admitPush(ctx context.Context, push *protocol.CachePush) error {
	if h.Store == nil || push == nil || push.Bytes > h.maxPushBytes() {
		return nil // handlePush rejects these without spending the budget
	}
	return h.Governor.Wait(ctx, push.SegmentSetID, push.Bytes)
}

func (h *CarrierHandler) handlePush(ctx context.Context, rw io.ReadWriter, push *protocol.CachePush, admitErr error) error {
	if push == nil {
		return writeCacheAck(rw, PushAck{Status: "rejected", Error: "invalid_push"})
	}
	if h.Store == nil {
		return rejectPush(ctx, rw, push.Bytes, PushAck{Status: "rejected", Error: "cache_error"})
	}
	if push.Bytes < 0 || push.Bytes > h.maxPushBytes() {
		ack := h.ack(push.SegmentSetID, "rejected", ErrQuotaExceeded.Error())
		return rejectPush(ctx, rw, push.Bytes, ack)
	}
	if admitErr != nil {
		return rejectPush(ctx, rw, push.Bytes, PushAck{Status: "rejected", Error: "rate_limited"})
	}
	body := &io.LimitedReader{R: rw, N: push.Bytes}
	err := h.Store.PutStream(
		push.SegmentSetID, push.Segment, push.ContentType, push.ExpiresAt,
		push.Bytes, body,
	)
	if errors.Is(err, errShortPushBody) {
		return writeCacheAck(rw, PushAck{Status: "rejected", Error: "invalid_push"})
	}
	if errors.Is(err, ErrQuotaExceeded) {
		return rejectPush(ctx, rw, body.N, h.ack(push.SegmentSetID, "rejected", ErrQuotaExceeded.Error()))
	}
	if err != nil {
		return rejectPush(ctx, rw, body.N, PushAck{Status: "rejected", Error: "cache_error"})
	}
	return writeCacheAck(rw, h.ack(push.SegmentSetID, "stored", ""))
}

// rejectPush drains what the peer is still sending before it replies. Closing
// with the body unread fails the peer's write, or leaves it blocked on a shut
// window, before it reads the reply. A body that does not arrive in time still
// gets the reply.
func rejectPush(ctx context.Context, rw io.ReadWriter, unread int64, ack PushAck) error {
	if d, ok := rw.(interface{ SetReadDeadline(time.Time) error }); ok && unread > 0 {
		wait := rejectedPushDrainTimeout
		if end, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(end)/2) // leave time for the reply
		}
		_ = d.SetReadDeadline(time.Now().Add(wait))
		_, _ = io.CopyN(io.Discard, rw, unread)
	}
	return writeCacheAck(rw, ack)
}

// abortStream also expires the deadlines: a yamux abort is only a half-close,
// which leaves a blocked Read waiting for the peer.
func abortStream(stream net.Conn) {
	protocol.AbortStream(stream)
	_ = stream.SetDeadline(time.Unix(1, 0))
}

func (h *CarrierHandler) handleInventory(rw io.Writer, req *protocol.CacheInventoryRequest) error {
	if req == nil || h.Store == nil {
		return errors.New("invalid cache inventory request")
	}
	inv, err := h.Store.Inventory(req.SegmentSetID)
	if err != nil {
		return err
	}
	return protocol.WriteFrame(rw, protocol.Frame{
		Type:           protocol.FrameCacheInventory,
		CacheInventory: toProtocolInventory(inv),
	})
}

func (h *CarrierHandler) handlePull(ctx context.Context, rw io.ReadWriter, req *protocol.CachePullRequest) error {
	if req == nil || h.Pull == nil {
		return writeCachePullResponse(rw, protocol.CachePullResponse{Status: "rejected", Error: "pull_unavailable"})
	}
	entry, ok, err := h.Pull(ctx, PullRequest{SegmentSetID: req.SegmentSetID, Segment: req.Segment})
	if err != nil {
		return writeCachePullResponse(rw, protocol.CachePullResponse{Status: "rejected", Error: "pull_error"})
	}
	if !ok {
		return writeCachePullResponse(rw, protocol.CachePullResponse{Status: "not_found"})
	}
	if err := writeCachePullResponse(rw, protocol.CachePullResponse{
		Status:      "found",
		ContentType: entry.ContentType,
		ExpiresAt:   entry.ExpiresAt,
		Bytes:       int64(len(entry.Bytes)),
	}); err != nil {
		return err
	}
	_, err = rw.Write(entry.Bytes)
	return err
}

func (h *CarrierHandler) ack(segmentSetID, status, code string) PushAck {
	quota, err := h.Store.Quota(segmentSetID)
	if err != nil {
		return PushAck{Status: status, Error: code}
	}
	return PushAck{Status: status, Error: code, Quota: quota}
}

type CarrierClient struct {
	Session protocol.Session
}

// open bounds both directions of each request by timeout; 0 leaves only the
// caller's context. QUIC Close only sends FIN; on cancellation or failure also
// reset the receive side to release credit.
func (c CarrierClient) open(ctx context.Context, timeout time.Duration) (net.Conn, func(error), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if c.Session == nil {
		return nil, nil, errors.New("cache carrier session is required")
	}
	stream, err := c.Session.Open()
	if err != nil {
		return nil, nil, err
	}
	cancel := context.CancelFunc(func() {})
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { abortStream(stream) })
	return stream, func(opErr error) {
		defer cancel()
		if !stop() {
			return // the cancellation callback owns teardown
		}
		if opErr != nil || ctx.Err() != nil {
			abortStream(stream)
		} else {
			protocol.FinishStream(stream)
		}
	}, nil
}

// ErrPushDeadlineRequired reports a Push whose context has no deadline.
var ErrPushDeadlineRequired = errors.New("cache push requires a context deadline")

// Push requires a caller deadline: the relay's rate budget can make a valid
// segment wait far longer than any fixed default, and only the caller knows
// the segment size and rate.
func (c CarrierClient) Push(ctx context.Context, req PushRequest) (ack PushAck, err error) {
	if _, ok := ctx.Deadline(); !ok {
		return PushAck{}, ErrPushDeadlineRequired
	}
	stream, finish, err := c.open(ctx, 0)
	if err != nil {
		return PushAck{}, err
	}
	defer func() { finish(err) }()
	if err := protocol.WriteFrame(stream, protocol.Frame{
		Type: protocol.FrameCachePush,
		CachePush: &protocol.CachePush{
			SegmentSetID: req.SegmentSetID,
			Segment:      req.Segment,
			ContentType:  req.ContentType,
			ExpiresAt:    req.ExpiresAt,
			Bytes:        int64(len(req.Body)),
		},
	}); err != nil {
		return PushAck{}, err
	}
	_, writeErr := stream.Write(req.Body)
	if writeErr != nil && ctx.Err() != nil {
		return PushAck{}, writeErr
	}
	// The relay may stop receiving once its rejection is queued.
	frame, err := protocol.ReadFrame(stream)
	if writeErr != nil && (err != nil || frame.CacheAck == nil || frame.CacheAck.Status != "rejected") {
		return PushAck{}, writeErr
	}
	if err != nil {
		return PushAck{}, err
	}
	if frame.Type != protocol.FrameCacheAck || frame.CacheAck == nil {
		return PushAck{}, fmt.Errorf("unexpected cache ack frame %q", frame.Type)
	}
	return fromProtocolAck(frame.CacheAck), nil
}

func (c CarrierClient) Inventory(ctx context.Context, segmentSetID string) (inv Inventory, err error) {
	stream, finish, err := c.open(ctx, defaultStreamIOTimeout)
	if err != nil {
		return Inventory{}, err
	}
	defer func() { finish(err) }()
	if err := protocol.WriteFrame(stream, protocol.Frame{
		Type:                  protocol.FrameCacheInventoryRequest,
		CacheInventoryRequest: &protocol.CacheInventoryRequest{SegmentSetID: segmentSetID},
	}); err != nil {
		return Inventory{}, err
	}
	frame, err := protocol.ReadFrame(stream)
	if err != nil {
		return Inventory{}, err
	}
	if frame.Type != protocol.FrameCacheInventory || frame.CacheInventory == nil {
		return Inventory{}, fmt.Errorf("unexpected cache inventory frame %q", frame.Type)
	}
	return fromProtocolInventory(frame.CacheInventory), nil
}

func (c CarrierClient) Pull(ctx context.Context, req PullRequest) (entry Entry, found bool, err error) {
	stream, finish, err := c.open(ctx, defaultStreamIOTimeout)
	if err != nil {
		return Entry{}, false, err
	}
	defer func() { finish(err) }()
	if err := protocol.WriteFrame(stream, protocol.Frame{
		Type:             protocol.FrameCachePullRequest,
		CachePullRequest: &protocol.CachePullRequest{SegmentSetID: req.SegmentSetID, Segment: req.Segment},
	}); err != nil {
		return Entry{}, false, err
	}
	frame, err := protocol.ReadFrame(stream)
	if err != nil {
		return Entry{}, false, err
	}
	if frame.Type != protocol.FrameCachePullResponse || frame.CachePullResponse == nil {
		return Entry{}, false, fmt.Errorf("unexpected cache pull frame %q", frame.Type)
	}
	resp := frame.CachePullResponse
	if resp.Status == "not_found" {
		return Entry{}, false, nil
	}
	if resp.Status != "found" {
		return Entry{}, false, fmt.Errorf("cache pull rejected: %s", resp.Error)
	}
	// Bound single-segment RAM allocation independently of DefaultTenantCapBytes.
	if resp.Bytes < 0 || resp.Bytes > MaxSegmentBytes {
		return Entry{}, false, errors.New("invalid cache pull body")
	}
	body, err := io.ReadAll(io.LimitReader(stream, resp.Bytes))
	if err != nil || int64(len(body)) != resp.Bytes {
		return Entry{}, false, errors.New("invalid cache pull body")
	}
	return Entry{Bytes: body, ContentType: resp.ContentType, ExpiresAt: resp.ExpiresAt}, true, nil
}

func writeCacheAck(w io.Writer, ack PushAck) error {
	return protocol.WriteFrame(w, protocol.Frame{
		Type:     protocol.FrameCacheAck,
		CacheAck: toProtocolAck(ack),
	})
}

func writeCachePullResponse(w io.Writer, resp protocol.CachePullResponse) error {
	return protocol.WriteFrame(w, protocol.Frame{
		Type:              protocol.FrameCachePullResponse,
		CachePullResponse: &resp,
	})
}

func toProtocolAck(ack PushAck) *protocol.CacheAck {
	return &protocol.CacheAck{
		Status: ack.Status,
		Error:  ack.Error,
		Quota: protocol.CacheQuotaState{
			UsedBytes: ack.Quota.UsedBytes,
			CapBytes:  ack.Quota.CapBytes,
		},
	}
}

func fromProtocolAck(ack *protocol.CacheAck) PushAck {
	return PushAck{
		Status: ack.Status,
		Error:  ack.Error,
		Quota: QuotaState{
			UsedBytes: ack.Quota.UsedBytes,
			CapBytes:  ack.Quota.CapBytes,
		},
	}
}

func toProtocolInventory(inv Inventory) *protocol.CacheInventory {
	entries := make([]protocol.CacheInventoryEntry, 0, len(inv.Entries))
	for _, entry := range inv.Entries {
		entries = append(entries, protocol.CacheInventoryEntry{
			Segment:     entry.Segment,
			Bytes:       entry.Bytes,
			ContentType: entry.ContentType,
			ExpiresAt:   entry.ExpiresAt,
		})
	}
	return &protocol.CacheInventory{
		Entries: entries,
		Quota: protocol.CacheQuotaState{
			UsedBytes: inv.Quota.UsedBytes,
			CapBytes:  inv.Quota.CapBytes,
		},
	}
}

func fromProtocolInventory(inv *protocol.CacheInventory) Inventory {
	entries := make([]InventoryEntry, 0, len(inv.Entries))
	for _, entry := range inv.Entries {
		entries = append(entries, InventoryEntry{
			Segment:     entry.Segment,
			Bytes:       entry.Bytes,
			ContentType: entry.ContentType,
			ExpiresAt:   entry.ExpiresAt,
		})
	}
	return Inventory{
		Entries: entries,
		Quota: QuotaState{
			UsedBytes: inv.Quota.UsedBytes,
			CapBytes:  inv.Quota.CapBytes,
		},
	}
}
