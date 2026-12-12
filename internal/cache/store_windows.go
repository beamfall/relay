//go:build windows

package cache

import (
	"errors"
	"io"
	"time"
)

// ErrStoreUnsupported is returned by every Store operation on Windows. The
// durable store relies on openat, O_NOFOLLOW and flock semantics that have no
// safe Windows equivalent here; the relay's cache is Unix-only. The package
// still builds on Windows so the relay and its load generator can run there.
var ErrStoreUnsupported = errors.New("cache store is not supported on windows")

// Store is a Windows placeholder with the exported surface of the Unix store.
type Store struct {
	Root            string
	Key             []byte
	TenantCapBytes  int64
	MaxSegmentBytes int64
	// SweepEvery mirrors the Unix field and is ignored.
	SweepEvery int64
}

func NewStore(string, []byte, int64) (*Store, error) { return nil, ErrStoreUnsupported }

func DefaultTenantCap(string) (int64, error) { return 0, ErrStoreUnsupported }

func (s *Store) Close() error { return nil }

func (s *Store) Get(string, string) (Entry, bool, error) {
	return Entry{}, false, ErrStoreUnsupported
}

func (s *Store) Open(string, string) (StreamEntry, bool, error) {
	return StreamEntry{}, false, ErrStoreUnsupported
}

func (s *Store) Put(string, string, Entry) error { return ErrStoreUnsupported }

func (s *Store) PutStream(string, string, string, time.Time, int64, io.Reader) error {
	return ErrStoreUnsupported
}

func (s *Store) Quota(string) (QuotaState, error) { return QuotaState{}, ErrStoreUnsupported }

func (s *Store) Inventory(string) (Inventory, error) { return Inventory{}, ErrStoreUnsupported }

func (s *Store) Delete(string, string) error { return ErrStoreUnsupported }
