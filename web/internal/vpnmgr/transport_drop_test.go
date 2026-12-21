package vpnmgr

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corplink-web/internal/corplink"
)

func TestTransportDropBackoff(t *testing.T) {
	cases := []struct {
		streak int
		want   time.Duration
	}{
		{0, 0},
		{1, 0},
		{2, 3 * time.Second},
		{3, 6 * time.Second},
		{4, transportDropMaxBackoff},
		{10, transportDropMaxBackoff},
	}
	for _, tc := range cases {
		if got := transportDropBackoff(tc.streak); got != tc.want {
			t.Fatalf("transportDropBackoff(%d) = %s, want %s", tc.streak, got, tc.want)
		}
	}
}

func TestRunRefresherFastRefreshOnTransportDrop(t *testing.T) {
	t.Run("immediate refresh on active drop and ignores stale dev", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		dev2 := &corplink.NetstackDevice{}
		staleDev := &corplink.NetstackDevice{}

		var mu sync.Mutex
		cur := dev1
		refreshedCh := make(chan bool, 4)

		dropCh := make(chan *corplink.NetstackDevice, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRefresherLoop(ctx, nil, dropCh, refresherHooks{
				refresh: func(ctx context.Context, kicked bool) (bool, time.Duration, error) {
					mu.Lock()
					cur = dev2
					mu.Unlock()
					refreshedCh <- kicked
					return true, 0, nil
				},
				isCurrent: func(dev *corplink.NetstackDevice) bool {
					mu.Lock()
					defer mu.Unlock()
					return dev == cur
				},
				tunnelAge:         func() time.Duration { return 20 * time.Second },
				shouldDefer:       func(time.Time) bool { return false },
				refreshAfter:      time.Hour,
				deferStep:         time.Second,
				rapidDropInterval: 8 * time.Second,
				dropBuildRetry:    20 * time.Millisecond,
				dropBackoff:       transportDropBackoff,
			})
		}()

		// Stale device drop must be ignored.
		dropCh <- staleDev
		select {
		case <-refreshedCh:
			t.Fatalf("stale device drop must not trigger refresh")
		case <-time.After(40 * time.Millisecond):
		}

		// Current device drop triggers immediate kicked refresh.
		dropCh <- dev1
		select {
		case kicked := <-refreshedCh:
			if !kicked {
				t.Fatalf("expected kicked=true on transport drop refresh")
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for fast refresh on transport drop")
		}

		cancel()
		<-done
	})

	t.Run("coalesced drop retries after floor instead of being lost", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		dev2 := &corplink.NetstackDevice{}

		var mu sync.Mutex
		cur := dev1
		var attempts atomic.Int32
		swappedCh := make(chan struct{}, 1)

		dropCh := make(chan *corplink.NetstackDevice, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRefresherLoop(ctx, nil, dropCh, refresherHooks{
				refresh: func(ctx context.Context, kicked bool) (bool, time.Duration, error) {
					if attempts.Add(1) == 1 {
						// Simulate minKickRefreshInterval coalescing floor.
						return false, 40 * time.Millisecond, nil
					}
					mu.Lock()
					cur = dev2
					mu.Unlock()
					swappedCh <- struct{}{}
					return true, 0, nil
				},
				isCurrent: func(dev *corplink.NetstackDevice) bool {
					mu.Lock()
					defer mu.Unlock()
					return dev == cur
				},
				tunnelAge:         func() time.Duration { return 1 * time.Second },
				shouldDefer:       func(time.Time) bool { return false },
				refreshAfter:      time.Hour,
				deferStep:         time.Second,
				rapidDropInterval: 8 * time.Second,
				dropBuildRetry:    20 * time.Millisecond,
				dropBackoff:       transportDropBackoff,
			})
		}()

		start := time.Now()
		dropCh <- dev1
		select {
		case <-swappedCh:
			if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
				t.Fatalf("expected retry after coalescing floor (~40ms), got %s", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatalf("coalesced transport drop was lost instead of retried")
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}

		cancel()
		<-done
	})

	t.Run("consecutive rapid drops back off instead of thrashing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		dev2 := &corplink.NetstackDevice{}
		dev3 := &corplink.NetstackDevice{}

		var mu sync.Mutex
		cur := dev1
		timesCh := make(chan time.Time, 4)

		dropCh := make(chan *corplink.NetstackDevice, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRefresherLoop(ctx, nil, dropCh, refresherHooks{
				refresh: func(ctx context.Context, kicked bool) (bool, time.Duration, error) {
					mu.Lock()
					if cur == dev1 {
						cur = dev2
					} else {
						cur = dev3
					}
					mu.Unlock()
					timesCh <- time.Now()
					return true, 0, nil
				},
				isCurrent: func(dev *corplink.NetstackDevice) bool {
					mu.Lock()
					defer mu.Unlock()
					return dev == cur
				},
				tunnelAge:         func() time.Duration { return 2 * time.Second },
				shouldDefer:       func(time.Time) bool { return false },
				refreshAfter:      time.Hour,
				deferStep:         time.Second,
				rapidDropInterval: 200 * time.Millisecond,
				dropBuildRetry:    20 * time.Millisecond,
				dropBackoff: func(streak int) time.Duration {
					if streak <= 1 {
						return 0
					}
					return 80 * time.Millisecond
				},
			})
		}()

		// 1st short-lived drop: immediate.
		t0 := time.Now()
		dropCh <- dev1
		t1 := <-timesCh
		if t1.Sub(t0) > 60*time.Millisecond {
			t.Fatalf("first drop should refresh immediately, took %s", t1.Sub(t0))
		}

		// 2nd consecutive short-lived drop: backed off by 80ms.
		t2Start := time.Now()
		dropCh <- dev2
		t2 := <-timesCh
		if d := t2.Sub(t2Start); d < 65*time.Millisecond {
			t.Fatalf("second consecutive rapid drop should back off (~80ms), took %s", d)
		}

		cancel()
		<-done
	})
}

type droppableFakeNodeDev struct {
	fakeNodeDev
	mu     sync.Mutex
	onDrop func(endpoint string, err error)
}

func (f *droppableFakeNodeDev) SetOnTransportDrop(fn func(endpoint string, err error)) {
	f.mu.Lock()
	f.onDrop = fn
	f.mu.Unlock()
}

func (f *droppableFakeNodeDev) fireDrop(ep string, err error) {
	f.mu.Lock()
	fn := f.onDrop
	f.mu.Unlock()
	if fn != nil {
		fn(ep, err)
	}
}

func TestSecondaryEvictedImmediatelyOnTransportDrop(t *testing.T) {
	m := newTestManager(t, "https://ctrl.example.invalid")
	primary := &fakeNodeDev{name: "primary"}

	m.mu.Lock()
	m.state = StateConnected
	m.curID = 10
	m.primaryOverride = primary
	m.mu.Unlock()

	dev1 := &droppableFakeNodeDev{fakeNodeDev: fakeNodeDev{name: "sec-20-v1"}}
	dev2 := &droppableFakeNodeDev{fakeNodeDev: fakeNodeDev{name: "sec-20-v2"}}
	var builds atomic.Int32
	m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
		n := builds.Add(1)
		if n == 1 {
			return dev1, corplink.VPNInfo{ID: nodeID, EnName: "node-20"}, "10.0.0.2", nil
		}
		return dev2, corplink.VPNInfo{ID: nodeID, EnName: "node-20"}, "10.0.0.3", nil
	}

	c1, err := m.DialForNode(context.Background(), 20, "tcp", "172.16.0.1:80")
	if err != nil {
		t.Fatalf("DialForNode #1: %v", err)
	}
	c1.Close()

	// Simulate active TCP EOF on the cached secondary tunnel.
	dev1.fireDrop("47.89.225.236:80", io.EOF)

	// Old secondary must be evicted and closed right away.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if dev1.closed.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !dev1.closed.Load() {
		t.Fatalf("dropped secondary tunnel was not closed")
	}

	// Next dial on node 20 must build and use dev2 immediately.
	c2, err := m.DialForNode(context.Background(), 20, "tcp", "172.16.0.1:80")
	if err != nil {
		t.Fatalf("DialForNode #2: %v", err)
	}
	c2.Close()
	if got := builds.Load(); got != 2 {
		t.Fatalf("builds = %d, want 2 after transport-drop eviction", got)
	}
	if dev2.dialCalls.Load() != 1 {
		t.Fatalf("dev2.dialCalls = %d, want 1", dev2.dialCalls.Load())
	}
}
