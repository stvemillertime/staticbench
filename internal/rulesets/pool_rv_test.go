package rulesets

import (
	"errors"
	"testing"
	"time"
)

// TestRVARCH007PoolOwnsItsRules: Close waits for a scanner in use before
// it destroys the pool's Rules, destroys them once however often it is
// called, and later scans are refused.
func TestRVARCH007PoolOwnsItsRules(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "drafts", "a.yar", "rule A { condition: true }")
	c := fx.mustCompile(t, "drafts")
	p := NewPool(c.Yara, 1, 0)
	s, err := p.get() // a scan in use
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a scanner was in use")
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := s.Scan([]byte("x")); err != nil { // the rules are still there
		t.Fatal(err)
	}
	p.put(s)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return once the scanner came back")
	}
	p.Close() // once more: no second destroy
	if _, err := p.Scan(ctx, []byte("x")); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("scan after close: %v", err)
	}
}

// TestPoolCloseAfterScannerFailure: when YARA-X
// cannot make a scanner (the pool's Rules destroyed under it, as the
// bench did by giving one Rules to a pool per benchmark), Scan returns
// ErrScanner instead of panicking with the pool counted busy, and Close
// returns at once instead of waiting for that scan forever.
func TestPoolCloseAfterScannerFailure(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "drafts", "a.yar", "rule A { condition: true }")
	c := fx.mustCompile(t, "drafts")
	first := NewPool(c.Yara, 1, 0)
	first.Close() // destroys c.Yara, which a second pool is wrongly given
	p := NewPool(c.Yara, 1, 0)
	for range 3 {
		if _, err := p.Scan(ctx, []byte("x")); !errors.Is(err, ErrScanner) {
			t.Fatalf("scan over destroyed rules: %v, want ErrScanner", err)
		}
	}
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung after a failed scanner create")
	}
}
