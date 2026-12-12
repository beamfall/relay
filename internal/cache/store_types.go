package cache

import (
	"errors"
	"io"
	"sync"
	"time"
)

const DefaultTenantCapBytes int64 = 25 * 1024 * 1024 * 1024

// defaultSweepEvery is how many Store.Put calls (across all tenants) elapse
// between amortized expiry sweeps when SweepEvery is unset.
const defaultSweepEvery = 64

var ErrQuotaExceeded = errors.New("quota_exceeded")
var ErrStoreClosed = errors.New("cache store is closed")

type Entry struct {
	Bytes       []byte
	ContentType string
	ExpiresAt   time.Time
}

type StreamEntry struct {
	Body        io.ReadCloser
	Size        int64
	ContentType string
	ExpiresAt   time.Time
}

type QuotaState struct {
	UsedBytes int64
	CapBytes  int64
}

type InventoryEntry struct {
	Segment     string
	Bytes       int64
	ContentType string
	ExpiresAt   time.Time
}

type Inventory struct {
	Entries []InventoryEntry
	Quota   QuotaState
}

const cacheCopyBufSize = 32 * 1024

var cacheCopyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, cacheCopyBufSize)
		return &buf
	},
}

var errShortPushBody = errors.New("short cache push body")
