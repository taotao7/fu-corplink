package vpnmgr

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		{4, 12 * time.Second},
		{5, transportDropMaxBackoff},
		{10, transportDropMaxBackoff},
	}
	for _, tc := range cases {
		if got := transportDropBackoff(tc.streak); got != tc.want {
			t.Fatalf("transportDropBackoff(%d) = %s, want %s", tc.streak, got, tc.want)
		}
	}
	for range 64 {
		j := defaultDropJitter(12 * time.Second)
		if j < 0 || j > 3*time.Second {
			t.Fatalf("defaultDropJitter(12s) = %s, out of [0, 3s]", j)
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
				tunnelAge:      func() time.Duration { return 20 * time.Second },
				shouldDefer:    func(time.Time) bool { return false },
				refreshAfter:   time.Hour,
				deferStep:      time.Second,
				rapidDropAge:   12 * time.Second,
				dropBuildRetry: 20 * time.Millisecond,
				dropBackoff:    transportDropBackoff,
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
				tunnelAge:      func() time.Duration { return 1 * time.Second },
				shouldDefer:    func(time.Time) bool { return false },
				refreshAfter:   time.Hour,
				deferStep:      time.Second,
				rapidDropAge:   12 * time.Second,
				dropBuildRetry: 20 * time.Millisecond,
				dropBackoff:    transportDropBackoff,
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

	t.Run("consecutive short-lived drops escalate without self-resetting and block kick bypass", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		dev2 := &corplink.NetstackDevice{}
		dev3 := &corplink.NetstackDevice{}
		dev4 := &corplink.NetstackDevice{}

		var mu sync.Mutex
		cur := dev1
		timesCh := make(chan time.Time, 8)
		var streaks []int

		kickCh := make(chan struct{}, 2)
		dropCh := make(chan *corplink.NetstackDevice, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRefresherLoop(ctx, kickCh, dropCh, refresherHooks{
				refresh: func(ctx context.Context, kicked bool) (bool, time.Duration, error) {
					// Simulate build/probe taking longer than rapidDropAge so a
					// wall-clock inter-drop timer would falsely self-reset.
					time.Sleep(25 * time.Millisecond)
					mu.Lock()
					switch cur {
					case dev1:
						cur = dev2
					case dev2:
						cur = dev3
					default:
						cur = dev4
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
				tunnelAge:      func() time.Duration { return 5 * time.Millisecond },
				shouldDefer:    func(time.Time) bool { return false },
				refreshAfter:   time.Hour,
				deferStep:      time.Second,
				rapidDropAge:   20 * time.Millisecond,
				dropBuildRetry: 20 * time.Millisecond,
				dropBackoff: func(streak int) time.Duration {
					mu.Lock()
					streaks = append(streaks, streak)
					mu.Unlock()
					switch streak {
					case 0, 1:
						return 0
					case 2:
						return 60 * time.Millisecond
					default:
						return 120 * time.Millisecond
					}
				},
			})
		}()

		// 1st short-lived drop: immediate (streak=1).
		t0 := time.Now()
		dropCh <- dev1
		t1 := <-timesCh
		if t1.Sub(t0) > 80*time.Millisecond {
			t.Fatalf("first drop should refresh immediately, took %s", t1.Sub(t0))
		}

		// 2nd consecutive short-lived drop (streak=2 -> 60ms backoff).
		// Sending a proxy kick mid-backoff MUST NOT bypass the backoff timer.
		t2Start := time.Now()
		dropCh <- dev2
		time.Sleep(15 * time.Millisecond)
		kickCh <- struct{}{}
		t2 := <-timesCh
		if d := t2.Sub(t2Start); d < 75*time.Millisecond { // 60ms backoff + 25ms build
			t.Fatalf("second rapid drop should honor 60ms backoff despite kick, took %s", d)
		}

		// 3rd consecutive short-lived drop: total elapsed since drop #2 already
		// exceeds rapidDropAge (85ms > 20ms), yet tunnelAge (5ms) is still below
		// rapidDropAge so streak MUST escalate to 3 (120ms), NOT reset to 1.
		t3Start := time.Now()
		dropCh <- dev3
		t3 := <-timesCh
		if d := t3.Sub(t3Start); d < 130*time.Millisecond {
			t.Fatalf("third rapid drop must escalate to streak=3 (~120ms backoff), took %s", d)
		}

		mu.Lock()
		gotStreaks := append([]int(nil), streaks...)
		mu.Unlock()
		if len(gotStreaks) != 3 || gotStreaks[0] != 1 || gotStreaks[1] != 2 || gotStreaks[2] != 3 {
			t.Fatalf("streaks = %v, want [1 2 3]", gotStreaks)
		}

		cancel()
		<-done
	})

	t.Run("long-lived tunnel resets rapid drop streak", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		dev2 := &corplink.NetstackDevice{}
		dev3 := &corplink.NetstackDevice{}

		var mu sync.Mutex
		cur := dev1
		age := 25 * time.Second // healthy tunnel above rapidDropAge
		var streaks []int
		refreshedCh := make(chan struct{}, 4)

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
					refreshedCh <- struct{}{}
					return true, 0, nil
				},
				isCurrent: func(dev *corplink.NetstackDevice) bool {
					mu.Lock()
					defer mu.Unlock()
					return dev == cur
				},
				tunnelAge:      func() time.Duration { return age },
				shouldDefer:    func(time.Time) bool { return false },
				refreshAfter:   time.Hour,
				deferStep:      time.Second,
				rapidDropAge:   12 * time.Second,
				dropBuildRetry: 20 * time.Millisecond,
				dropBackoff: func(streak int) time.Duration {
					mu.Lock()
					streaks = append(streaks, streak)
					mu.Unlock()
					return transportDropBackoff(streak)
				},
			})
		}()

		dropCh <- dev1
		<-refreshedCh
		dropCh <- dev2
		<-refreshedCh

		mu.Lock()
		gotStreaks := append([]int(nil), streaks...)
		mu.Unlock()
		if len(gotStreaks) != 2 || gotStreaks[0] != 1 || gotStreaks[1] != 1 {
			t.Fatalf("streaks for long-lived tunnels = %v, want [1 1]", gotStreaks)
		}

		cancel()
		<-done
	})

	t.Run("fatal logged-out error stops refresher without retrying", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dev1 := &corplink.NetstackDevice{}
		errSessionInvalid := errors.New("logged out (101)")
		var attempts atomic.Int32
		var loggedOutCalls atomic.Int32

		dropCh := make(chan *corplink.NetstackDevice, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRefresherLoop(ctx, nil, dropCh, refresherHooks{
				refresh: func(ctx context.Context, kicked bool) (bool, time.Duration, error) {
					attempts.Add(1)
					return false, 0, errSessionInvalid
				},
				isCurrent:      func(dev *corplink.NetstackDevice) bool { return dev == dev1 },
				tunnelAge:      func() time.Duration { return 5 * time.Second },
				shouldDefer:    func(time.Time) bool { return false },
				refreshAfter:   time.Hour,
				deferStep:      time.Second,
				rapidDropAge:   12 * time.Second,
				dropBuildRetry: 10 * time.Millisecond,
				dropBackoff:    transportDropBackoff,
				isLoggedOut:    func(err error) bool { return errors.Is(err, errSessionInvalid) },
				onLoggedOut:    func(err error) { loggedOutCalls.Add(1) },
			})
		}()

		dropCh <- dev1
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("runRefresherLoop did not exit on fatal logged-out error")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("refresh attempts = %d, want 1 (no retries after logout)", got)
		}
		if got := loggedOutCalls.Load(); got != 1 {
			t.Fatalf("onLoggedOut calls = %d, want 1", got)
		}
	})
}

func TestLegacyDeviceIDMigrationOnStartupAndLogout(t *testing.T) {
	t.Run("auto-rotates legacy ID on startup when no session cookie exists", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		legacy := `{"company_name":"acme","server":"https://corp.example.test","device_name":"DollarOS","device_id":"` + corplink.LegacyDefaultDeviceID + `"}`
		if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		conf, err := corplink.LoadConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		m, err := New(conf)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer m.Shutdown(context.Background())

		snap := conf.Snapshot()
		if snap.DeviceID == corplink.LegacyDefaultDeviceID {
			t.Fatalf("expected legacy device_id to rotate on startup without session")
		}
		if snap.DeviceName == "DollarOS" {
			t.Fatalf("expected legacy device_name DollarOS to rotate, got %q", snap.DeviceName)
		}
	})

	t.Run("preserves active session on startup and rotates on 101 logout", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":101,"message":"invalid session"}`))
		}))
		defer srv.Close()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		legacy := `{"company_name":"acme","server":"` + srv.URL + `","device_name":"DollarOS","device_id":"` + corplink.LegacyDefaultDeviceID + `"}`
		if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		// Seed a persisted session cookie for srv's host so startup sees an active session.
		cookiePath := filepath.Join(dir, "corplink_cookies.json")
		cookieJSON := `[{"name":"session","value":"live-tok","host":"127.0.0.1","path":"/"}]`
		if err := os.WriteFile(cookiePath, []byte(cookieJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		conf, err := corplink.LoadConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		m, err := New(conf)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer m.Shutdown(context.Background())

		if !conf.HasLegacyDefaultDeviceID() {
			t.Fatalf("startup with active session cookie must not break session by rotating device_id immediately")
		}

		// Calling Servers() receives 101 -> handleLoggedOut must transition to
		// StateLoggedOut, clear cookies, and rotate away from LegacyDefaultDeviceID.
		if _, err := m.Servers(context.Background(), false); !corplink.IsLoggedOut(err) {
			t.Fatalf("expected IsLoggedOut error from Servers(), got %v", err)
		}
		if got := m.Status().State; got != StateLoggedOut {
			t.Fatalf("state = %s, want %s", got, StateLoggedOut)
		}
		if conf.HasLegacyDefaultDeviceID() {
			t.Fatalf("expected legacy device_id to rotate after 101 logout")
		}
		if m.client.HasSession() {
			t.Fatalf("expected session cookies cleared after 101 logout")
		}
	})

	t.Run("explicit Logout rotates legacy device_id and clears session", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		legacy := `{"company_name":"acme","server":"` + srv.URL + `","device_name":"DollarOS","device_id":"` + corplink.LegacyDefaultDeviceID + `"}`
		if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		cookiePath := filepath.Join(dir, "corplink_cookies.json")
		cookieJSON := `[{"name":"session","value":"live-tok","host":"127.0.0.1","path":"/"}]`
		if err := os.WriteFile(cookiePath, []byte(cookieJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		conf, err := corplink.LoadConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		m, err := New(conf)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer m.Shutdown(context.Background())

		if !conf.HasLegacyDefaultDeviceID() {
			t.Fatalf("expected legacy device_id preserved while active session exists")
		}
		if err := m.Logout(context.Background()); err != nil {
			t.Fatalf("Logout: %v", err)
		}
		if conf.HasLegacyDefaultDeviceID() {
			t.Fatalf("expected legacy device_id rotated after Logout")
		}
		if m.client.HasSession() {
			t.Fatalf("expected session cookies cleared after Logout")
		}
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
