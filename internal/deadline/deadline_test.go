package deadline

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTicker(t *testing.T) {
	if New(context.Background()) != nil {
		t.Fatal("a ctx that cannot end has a ticker")
	}
	var nilT *Ticker
	if nilT.Stop() || nilT.Now() || nilT.Err() != nil {
		t.Fatal("nil ticker stopped")
	}
	ctx, cancel := context.WithCancel(context.Background())
	tk := New(ctx)
	for range 2 * Every {
		if tk.Stop() {
			t.Fatal("stopped before cancel")
		}
	}
	cancel()
	n := 0
	for !tk.Stop() {
		n++
	}
	if n >= Every {
		t.Fatalf("took %d turns to see the cancel", n)
	}
	if !tk.Stop() || !errors.Is(tk.Err(), context.Canceled) {
		t.Fatal("not sticky")
	}
}

func TestSample(t *testing.T) {
	ctx, cancel := Sample(context.Background(), 0)
	defer cancel()
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) > DefaultSample || time.Until(d) < DefaultSample-time.Second {
		t.Fatalf("deadline %v", d)
	}
}

func TestLimit(t *testing.T) {
	var l Limit
	ctx := WithLimit(context.Background(), &l)
	l.Set(2 * time.Hour)
	c, cancel := Sample(ctx, 0)
	defer cancel()
	if d, _ := c.Deadline(); time.Until(d) < time.Hour {
		t.Fatalf("limit not used: %v", time.Until(d))
	}
	if got := Explain(ctx, context.DeadlineExceeded); got != "stopped at the sample deadline (2h0m0s, [limits] sample_timeout)" {
		t.Fatal(got)
	}
	if Explain(ctx, nil) != "" || Explain(ctx, errors.New("x")) != "x" {
		t.Fatal("explain")
	}
}
