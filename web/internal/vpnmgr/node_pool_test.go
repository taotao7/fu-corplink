package vpnmgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"corplink-web/internal/corplink"
)

type fakeNodeDev struct {
	name        string
	activeConns atomic.Int64
	dialCalls   atomic.Int32
	lookupCalls atomic.Int32
	closed      atomic.Bool

	dialErr    error
	resolveIPs []string
}

func (f *fakeNodeDev) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dialCalls.Add(1)
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	c1, c2 := net.Pipe()
	go func() { _ = c2.Close() }()
	return c1, nil
}

func (f *fakeNodeDev) LookupHost(ctx context.Context, host string) ([]string, error) {
	f.lookupCalls.Add(1)
	if len(f.resolveIPs) > 0 {
		return append([]string(nil), f.resolveIPs...), nil
	}
	return []string{"10.1.1.1"}, nil
}

func (f *fakeNodeDev) ActiveConns() int64 { return f.activeConns.Load() }

func (f *fakeNodeDev) Close() { f.closed.Store(true) }

func newTestManager(t *testing.T, serverURL string) *Manager {
	t.Helper()
	confPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := corplink.LoadConfig(confPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	conf.Mutate(func(c *corplink.Config) {
		c.CompanyName = "acme"
		c.Server = serverURL
		c.SocksListen = "127.0.0.1:0"
	})
	m, err := New(conf)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		_ = m.Shutdown(context.Background())
	})
	return m
}

func TestNodeRouterDispatchesPrimaryAndSecondary(t *testing.T) {
	m := newTestManager(t, "https://ctrl.example.invalid")
	primary := &fakeNodeDev{name: "primary", resolveIPs: []string{"10.0.0.10"}}
	secondary20 := &fakeNodeDev{name: "sec-20", resolveIPs: []string{"10.0.20.99"}}

	m.mu.Lock()
	m.state = StateConnected
	m.curID = 10
	m.primaryOverride = primary
	m.mu.Unlock()

	var secBuilds atomic.Int32
	m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
		secBuilds.Add(1)
		if nodeID != 20 {
			return nil, corplink.VPNInfo{}, "", fmt.Errorf("unexpected nodeID %d", nodeID)
		}
		return secondary20, corplink.VPNInfo{ID: 20, Name: "Node 20"}, "10.0.20.2/24", nil
	}
	m.reportSecondaryFn = func(ctx context.Context, node corplink.VPNInfo, address, mode string, disconnect bool) error {
		return nil
	}

	// nodeID == 0 -> primary
	c, err := m.DialForNode(context.Background(), 0, "tcp", "10.1.2.3:80")
	if err != nil {
		t.Fatalf("DialForNode(0): %v", err)
	}
	c.Close()

	// nodeID == m.curID (10) -> ALSO primary, must not build secondary
	c, err = m.DialForNode(context.Background(), 10, "tcp", "10.1.2.3:80")
	if err != nil {
		t.Fatalf("DialForNode(10): %v", err)
	}
	c.Close()

	if primary.dialCalls.Load() != 2 || secBuilds.Load() != 0 {
		t.Fatalf("expected 2 primary dials and 0 secondary builds, got primary=%d secBuilds=%d",
			primary.dialCalls.Load(), secBuilds.Load())
	}

	// nodeID == 20 -> builds secondary once and routes both lookup + dial there
	ips, err := m.LookupHostForNode(context.Background(), 20, "py-rule-engine.int-ack-prod.financifyx.com")
	if err != nil || len(ips) != 1 || ips[0] != "10.0.20.99" {
		t.Fatalf("LookupHostForNode(20): ips=%v err=%v", ips, err)
	}
	c, err = m.DialForNode(context.Background(), 20, "tcp", "10.0.20.99:80")
	if err != nil {
		t.Fatalf("DialForNode(20): %v", err)
	}
	c.Close()

	if secBuilds.Load() != 1 || secondary20.lookupCalls.Load() != 1 || secondary20.dialCalls.Load() != 1 {
		t.Fatalf("unexpected secondary counts: builds=%d lookups=%d dials=%d",
			secBuilds.Load(), secondary20.lookupCalls.Load(), secondary20.dialCalls.Load())
	}
}

func TestNodeRouterDeduplicatesConcurrentBuildsForSameNode(t *testing.T) {
	m := newTestManager(t, "https://ctrl.example.invalid")
	m.mu.Lock()
	m.state = StateLoggedIn
	m.mu.Unlock()

	var builds sync.Map // nodeID -> *atomic.Int32
	m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
		val, _ := builds.LoadOrStore(nodeID, &atomic.Int32{})
		val.(*atomic.Int32).Add(1)
		time.Sleep(40 * time.Millisecond)
		return &fakeNodeDev{name: fmt.Sprintf("node-%d", nodeID)}, corplink.VPNInfo{ID: nodeID}, "10.0.0.2/24", nil
	}
	m.reportSecondaryFn = func(ctx context.Context, node corplink.VPNInfo, address, mode string, disconnect bool) error {
		return nil
	}

	var wg sync.WaitGroup
	for _, nid := range []int{20, 21, 22} {
		for g := 0; g < 5; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				c, err := m.DialForNode(context.Background(), id, "tcp", "10.1.1.1:80")
				if err != nil {
					t.Errorf("DialForNode(%d): %v", id, err)
					return
				}
				c.Close()
			}(nid)
		}
	}
	wg.Wait()

	for _, nid := range []int{20, 21, 22} {
		val, ok := builds.Load(nid)
		if !ok {
			t.Fatalf("node %d was never built", nid)
		}
		if got := val.(*atomic.Int32).Load(); got != 1 {
			t.Fatalf("node %d built %d times, want 1 (singleflight)", nid, got)
		}
	}
}

// Verifies real buildTunnelForNode serializes /vpn/conn handshakes behind
// m.handshakeMu so concurrent Bowel probes across multiple nodes never race
// on cookies or TOTP.
func TestBuildTunnelForNodeSerializesHandshakes(t *testing.T) {
	var inFlight atomic.Int32
	var maxConcurrent atomic.Int32
	var connCount atomic.Int32

	var srvURL string
	var srvHost string
	var srvPort uint16

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/vpn/list":
			nodes := []map[string]any{
				{"id": 101, "ip": srvHost, "api_port": srvPort, "vpn_port": 10101, "protocol_mode": 1, "name": "N1"},
				{"id": 102, "ip": srvHost, "api_port": srvPort, "vpn_port": 10102, "protocol_mode": 1, "name": "N2"},
				{"id": 103, "ip": srvHost, "api_port": srvPort, "vpn_port": 10103, "protocol_mode": 1, "name": "N3"},
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nodes})
		case "/vpn/ping":
			http.SetCookie(w, &http.Cookie{Name: "vpn-token", Value: "tok-serialized", Path: "/"})
			_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
		case "/vpn/conn":
			cur := inFlight.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(35 * time.Millisecond)
			inFlight.Add(-1)
			connCount.Add(1)
			// Return non-zero code after verifying serialization so we don't spin up real netstack TUNs.
			_, _ = w.Write([]byte(`{"code":500,"message":"synthetic stop after handshake"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	u, _ := url.Parse(srvURL)
	srvHost = u.Hostname()
	p, _ := strconv.Atoi(u.Port())
	srvPort = uint16(p)

	m := newTestManager(t, srvURL)

	var wg sync.WaitGroup
	for _, nid := range []int{101, 102, 103} {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, _, _, _ = m.buildTunnelForNode(context.Background(), id, "")
		}(nid)
	}
	wg.Wait()

	if connCount.Load() != 3 {
		t.Fatalf("expected 3 /vpn/conn calls, got %d", connCount.Load())
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("max concurrent /vpn/conn = %d, want 1 (must be serialized)", maxConcurrent.Load())
	}
}

func TestSecondaryTunnelIdleTTLAndActiveConns(t *testing.T) {
	prevTTL, prevSweep := nodeTunnelIdleTTL, nodePoolSweepInterval
	prevRefresh := nodeTunnelRefreshAfter
	nodeTunnelIdleTTL = 60 * time.Millisecond
	nodePoolSweepInterval = 15 * time.Millisecond
	nodeTunnelRefreshAfter = 10 * time.Second
	t.Cleanup(func() {
		nodeTunnelIdleTTL = prevTTL
		nodePoolSweepInterval = prevSweep
		nodeTunnelRefreshAfter = prevRefresh
	})

	m := newTestManager(t, "https://ctrl.example.invalid")
	dev := &fakeNodeDev{name: "node-30"}
	dev.activeConns.Store(1)

	var disconnectReports atomic.Int32
	m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
		return dev, corplink.VPNInfo{ID: nodeID}, "10.30.0.2/24", nil
	}
	m.reportSecondaryFn = func(ctx context.Context, node corplink.VPNInfo, address, mode string, disconnect bool) error {
		if disconnect {
			disconnectReports.Add(1)
		}
		return nil
	}

	c, err := m.DialForNode(context.Background(), 30, "tcp", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("DialForNode: %v", err)
	}
	c.Close()

	// Still has ActiveConns == 1 -> must NOT expire even past IdleTTL
	time.Sleep(110 * time.Millisecond)
	if dev.closed.Load() {
		t.Fatalf("secondary tunnel closed while ActiveConns > 0")
	}

	// Release active conn -> janitor must expire, report disconnect, and close
	dev.activeConns.Store(0)
	deadline := time.Now().Add(2 * time.Second)
	for !dev.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !dev.closed.Load() {
		t.Fatalf("idle secondary tunnel was not closed after IdleTTL")
	}
	if disconnectReports.Load() != 1 {
		t.Fatalf("expected 1 disconnect report on idle eviction, got %d", disconnectReports.Load())
	}
}

func TestSecondaryTunnelProactiveRefreshAndTimeoutEviction(t *testing.T) {
	t.Run("proactive active refresh swaps fresh tunnel and closes old", func(t *testing.T) {
		prevTTL, prevSweep := nodeTunnelIdleTTL, nodePoolSweepInterval
		prevRefresh, prevActive := nodeTunnelRefreshAfter, nodeTunnelActiveWindow
		prevDrain := secondaryDrainAfter
		nodeTunnelIdleTTL = 5 * time.Second
		nodePoolSweepInterval = 15 * time.Millisecond
		nodeTunnelRefreshAfter = 50 * time.Millisecond
		nodeTunnelActiveWindow = 2 * time.Second
		secondaryDrainAfter = 10 * time.Millisecond
		t.Cleanup(func() {
			nodeTunnelIdleTTL = prevTTL
			nodePoolSweepInterval = prevSweep
			nodeTunnelRefreshAfter = prevRefresh
			nodeTunnelActiveWindow = prevActive
			secondaryDrainAfter = prevDrain
		})

		m := newTestManager(t, "https://ctrl.example.invalid")
		gen1 := &fakeNodeDev{name: "gen1"}
		gen2 := &fakeNodeDev{name: "gen2"}
		var builds atomic.Int32
		m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
			if builds.Add(1) == 1 {
				return gen1, corplink.VPNInfo{ID: nodeID}, "10.40.0.2/24", nil
			}
			return gen2, corplink.VPNInfo{ID: nodeID}, "10.40.0.3/24", nil
		}
		m.reportSecondaryFn = func(ctx context.Context, node corplink.VPNInfo, address, mode string, disconnect bool) error {
			return nil
		}

		c, err := m.DialForNode(context.Background(), 40, "tcp", "10.1.1.1:80")
		if err != nil {
			t.Fatalf("initial dial: %v", err)
		}
		c.Close()

		// Wait for janitor to proactively build gen2 and drain-close gen1.
		deadline := time.Now().Add(2 * time.Second)
		for (!gen1.closed.Load() || builds.Load() < 2) && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if builds.Load() < 2 {
			t.Fatalf("expected proactive refresh build, got builds=%d", builds.Load())
		}
		if !gen1.closed.Load() {
			t.Fatalf("expected old gen1 tunnel to be drained and closed")
		}

		c2, err := m.DialForNode(context.Background(), 40, "tcp", "10.1.1.1:80")
		if err != nil {
			t.Fatalf("post-refresh dial: %v", err)
		}
		c2.Close()
		if gen2.dialCalls.Load() < 1 {
			t.Fatalf("expected post-refresh dial to hit gen2")
		}
	})

	t.Run("evicts stale secondary tunnel on dial timeout", func(t *testing.T) {
		prevEvictAge, prevDrain := minSecondaryEvictAge, secondaryDrainAfter
		minSecondaryEvictAge = 15 * time.Millisecond
		secondaryDrainAfter = 5 * time.Millisecond
		t.Cleanup(func() {
			minSecondaryEvictAge = prevEvictAge
			secondaryDrainAfter = prevDrain
		})

		m := newTestManager(t, "https://ctrl.example.invalid")
		dead := &fakeNodeDev{name: "dead", dialErr: context.DeadlineExceeded}
		live := &fakeNodeDev{name: "live"}
		var builds atomic.Int32
		m.buildSecondaryFn = func(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, error) {
			if builds.Add(1) == 1 {
				return dead, corplink.VPNInfo{ID: nodeID}, "10.41.0.2/24", nil
			}
			return live, corplink.VPNInfo{ID: nodeID}, "10.41.0.3/24", nil
		}
		m.reportSecondaryFn = func(ctx context.Context, node corplink.VPNInfo, address, mode string, disconnect bool) error {
			return nil
		}

		// Warm the entry and wait past minSecondaryEvictAge.
		_, _ = m.LookupHostForNode(context.Background(), 41, "internal.example")
		time.Sleep(25 * time.Millisecond)

		// Dial times out -> triggers eviction of dead entry.
		if _, err := m.DialForNode(context.Background(), 41, "tcp", "10.1.1.1:80"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
		// Next dial builds fresh live tunnel and succeeds.
		c, err := m.DialForNode(context.Background(), 41, "tcp", "10.1.1.1:80")
		if err != nil {
			t.Fatalf("retry after eviction failed: %v", err)
		}
		c.Close()
		if builds.Load() != 2 || live.dialCalls.Load() != 1 {
			t.Fatalf("expected rebuild to live tunnel, builds=%d liveDials=%d", builds.Load(), live.dialCalls.Load())
		}
		// Evicted dead tunnel must be drained and closed cleanly.
		deadline := time.Now().Add(time.Second)
		for !dead.closed.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !dead.closed.Load() {
			t.Fatalf("expected evicted dead tunnel to be closed")
		}
	})
}

func TestAlwaysOnProxyAndSerializedAutoConnect(t *testing.T) {
	m := newTestManager(t, "https://ctrl.example.invalid")
	if err := m.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	listenAddr := m.Status().ProxyListen
	if listenAddr == "" || listenAddr == "127.0.0.1:0" {
		t.Fatalf("expected resolved listen addr while StateLoggedIn, got %q", listenAddr)
	}

	// Verify listener accepts TCP connections while still in StateLoggedIn.
	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("always-on proxy not accepting in StateLoggedIn: %v", err)
	}
	conn.Close()

	// Concurrent DialForNode(0) triggers serialized auto-connect exactly once.
	primary := &fakeNodeDev{name: "auto-primary"}
	var autoCalls atomic.Int32
	m.autoConnectFn = func(ctx context.Context) error {
		autoCalls.Add(1)
		time.Sleep(35 * time.Millisecond)
		m.mu.Lock()
		m.primaryOverride = primary
		m.curID = 5
		m.state = StateConnected
		m.mu.Unlock()
		return nil
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := m.DialForNode(context.Background(), 0, "tcp", "10.5.5.5:80")
			if err != nil {
				t.Errorf("auto-connect dial failed: %v", err)
				return
			}
			c.Close()
		}()
	}
	wg.Wait()

	if autoCalls.Load() != 1 {
		t.Fatalf("autoConnectFn called %d times, want 1", autoCalls.Load())
	}
	if primary.dialCalls.Load() != 6 {
		t.Fatalf("expected 6 primary dials, got %d", primary.dialCalls.Load())
	}

	// Disconnect tears down tunnels while keeping the always-on proxy bound.
	if err := m.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if m.Status().State != StateLoggedIn {
		t.Fatalf("expected StateLoggedIn after Disconnect, got %s", m.Status().State)
	}
	conn2, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("proxy listener should stay bound after Disconnect: %v", err)
	}
	conn2.Close()

	// Verify ErrNeedOTP fails fast on auto-connect.
	m.mu.Lock()
	m.primaryOverride = nil
	m.mu.Unlock()
	m.autoConnectFn = func(ctx context.Context) error { return ErrNeedOTP }
	if _, err := m.DialForNode(context.Background(), 0, "tcp", "10.5.5.5:80"); !errors.Is(err, ErrNeedOTP) {
		t.Fatalf("expected ErrNeedOTP, got %v", err)
	}

	// Shutdown closes the proxy listener cleanly.
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if conn3, err := net.DialTimeout("tcp", listenAddr, 200*time.Millisecond); err == nil {
		conn3.Close()
		t.Fatalf("expected proxy listener to be closed after Shutdown")
	}
}

// Regression test for Phase A finding #1: a single failing/5xx/403 secondary
// node during Bowel probes must NOT transition global Manager state to
// StateLoggedOut, wipe serverCache, or disrupt the healthy primary tunnel.
func TestSecondaryNodeHTTPErrorPreservesPrimaryStateAndCache(t *testing.T) {
	for _, statusCode := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("HTTP_%d", statusCode), func(t *testing.T) {
			var srvHost string
			var srvPort uint16
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/vpn/list":
					w.Header().Set("Content-Type", "application/json")
					nodes := []map[string]any{
						{"id": 10, "ip": srvHost, "api_port": srvPort, "vpn_port": 10010, "protocol_mode": 1, "name": "Primary"},
						{"id": 20, "ip": srvHost, "api_port": srvPort, "vpn_port": 10020, "protocol_mode": 1, "name": "BrokenSecondary"},
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nodes})
				case "/vpn/ping":
					http.SetCookie(w, &http.Cookie{Name: "vpn-token", Value: "tok-sec", Path: "/"})
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
				case "/vpn/conn":
					http.Error(w, "gateway failure", statusCode)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			srvHost = u.Hostname()
			p, _ := strconv.Atoi(u.Port())
			srvPort = uint16(p)

			m := newTestManager(t, srv.URL)
			servers, err := m.Servers(context.Background(), false)
			if err != nil || len(servers) != 2 {
				t.Fatalf("Servers: err=%v len=%d", err, len(servers))
			}

			primary := &fakeNodeDev{name: "primary"}
			m.mu.Lock()
			m.state = StateConnected
			m.curID = 10
			m.primaryOverride = primary
			m.mu.Unlock()

			// Secondary node handshake returns HTTP 403/500 (which client wraps as errLoggedOut).
			if _, _, _, err := m.buildTunnelForNode(context.Background(), 20, ""); err == nil {
				t.Fatalf("expected error from broken secondary node")
			}

			if got := m.Status().State; got != StateConnected {
				t.Fatalf("secondary HTTP %d flipped global state to %s, want %s", statusCode, got, StateConnected)
			}
			if cached := m.CachedServers(); len(cached) != 2 {
				t.Fatalf("secondary HTTP %d wiped serverCache (len=%d, want 2)", statusCode, len(cached))
			}
			c, err := m.DialForNode(context.Background(), 0, "tcp", "10.0.0.1:80")
			if err != nil {
				t.Fatalf("primary dial broken after secondary HTTP %d: %v", statusCode, err)
			}
			c.Close()
		})
	}
}

// Regression test for Phase A finding #2: Shutdown must cancel and wait for an
// in-flight on-demand auto-connect goroutine and prevent proxy rebinding once
// shutdown has begun.
func TestShutdownWaitsForInFlightAutoConnectAndPreventsProxyRebind(t *testing.T) {
	m := newTestManager(t, "https://ctrl.example.invalid")
	started := make(chan struct{})
	var autoFinished atomic.Bool
	var startProxyErr error

	m.autoConnectFn = func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		time.Sleep(25 * time.Millisecond)
		// Attempting to bind proxy after Shutdown starts must be rejected.
		startProxyErr = m.StartProxy()
		autoFinished.Store(true)
		return ctx.Err()
	}

	dialDone := make(chan error, 1)
	go func() {
		_, err := m.DialForNode(context.Background(), 0, "tcp", "10.0.0.1:80")
		dialDone <- err
	}()

	<-started
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !autoFinished.Load() {
		t.Fatalf("Shutdown returned before tracked in-flight auto-connect finished")
	}
	if startProxyErr == nil {
		t.Fatalf("StartProxy succeeded after Shutdown began; expected error")
	}
	m.mu.Lock()
	leakedProxy := m.proxy
	m.mu.Unlock()
	if leakedProxy != nil {
		t.Fatalf("proxy listener leaked after Shutdown")
	}
	select {
	case err := <-dialDone:
		if err == nil {
			t.Fatalf("expected DialForNode to fail on Shutdown")
		}
	case <-time.After(time.Second):
		t.Fatalf("DialForNode did not return after Shutdown")
	}
}
