package corplink

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsCacheTTL      = 5 * time.Minute
	dnsLookupRetries = 4
	proxyCopyBufSize = 256 << 10
)

// Dial timing knobs. Package-level vars (not consts) so tests can shrink them.
// The overall budget spans multiple attempts: a dial that lands in the dead
// window between a gateway data-path cutoff and the refresher's tunnel swap
// fails its attempt quickly and retries on the freshly-swapped tunnel, instead
// of burning the whole budget hanging on the dead one.
var (
	// The overall budget must exceed one full refresher rotation plus tunnel
	// build time, so a request that spends its early attempts on a dead
	// tunnel is guaranteed at least one attempt on the next freshly-probed one.
	// Generous because the tunnel is low-throughput (~tens of KB/s): a browser
	// fanning out a dozen parallel asset requests congests it enough that
	// in-tunnel DNS + TCP connect for later dials can take several seconds.
	// The per-attempt bound stays well under one rotation period: an attempt
	// hung on a dead-window tunnel should fail (and kick the refresher) fast,
	// not pin the request to that generation while fresh tunnels come and go.
	proxyDialTimeout          = 60 * time.Second        // overall per-request budget
	proxyDialAttemptTimeout   = 3500 * time.Millisecond // per-attempt (DNS + connect) on hot primary tunnel; < mihomo's 5s dial timeout
	proxyRouterAttemptTimeout = 20 * time.Second        // per-attempt on routed/cold node tunnel
	dialRetryDelay            = 300 * time.Millisecond  // pause before retrying the same tunnel

	// recentDialTTL bounds how long a successfully-dialed destination is
	// considered representative of live user demand for tunnel-probe purposes.
	recentDialTTL = 10 * time.Minute

	// liveHostTTL bounds how long a host that dialed successfully stays eligible
	// to kick an immediate tunnel refresh on timeout (separate from recentDialTTL
	// so returning to a page after a break still kicks fast while dead probes
	// never thrash rotation).
	liveHostTTL = 30 * time.Minute
)

// errTunnelSwapped indicates a primary dial attempt was canceled early because
// SetTunnel installed a fresher tunnel generation; dialContextForNode retries
// immediately on the new tunnel without kicking another refresh.
var errTunnelSwapped = errors.New("tunnel swapped during dial")

// recentDialCap bounds the tracked destination list; only the few most recent
// are ever probed, so a small cap suffices.
const recentDialCap = 8

var proxyCopyBufferPool = sync.Pool{
	New: func() any {
		return make([]byte, proxyCopyBufSize)
	},
}

// Dialer dials TCP connections to a host:port, typically through the tunnel.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Resolver resolves hostnames through the tunnel.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// dialActivityMarker lets a dialer record that a proxied request was attempted,
// even when the subsequent in-tunnel DNS or dial hangs on a dead tunnel. The
// handshake watchdog treats this as outbound demand.
type dialActivityMarker interface{ MarkDialActivity() }

// NodeUsernamePrefix marks a per-node routing directive inside a SOCKS5 or
// HTTP Basic proxy username ("corplink-node-<id>" or "<user>+corplink-node-<id>").
const NodeUsernamePrefix = "corplink-node-"

// NodeRouter optionally dispatches dials and in-tunnel DNS lookups by CorpLink
// VPN node ID. nodeID == 0 selects the primary/default tunnel; non-zero selects
// a specific CorpLink node. IsPrimaryNode reports whether nodeID is currently
// served by the primary hot tunnel (so named primary nodes share the 8s hot
// path, RefreshKick, recent-dial probe list, and primary DNS cache).
type NodeRouter interface {
	IsPrimaryNode(nodeID int) bool
	DialForNode(ctx context.Context, nodeID int, network, addr string) (net.Conn, error)
	LookupHostForNode(ctx context.Context, nodeID int, host string) ([]string, error)
}

type routerResolver struct {
	router NodeRouter
	nodeID int
}

func (r routerResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return r.router.LookupHostForNode(ctx, r.nodeID, host)
}

// ParseProxyNodeUsername extracts an optional per-node routing ID from a SOCKS5
// or HTTP Basic username. Supported forms:
//   - "corplink-node-<id>"          -> baseUser="", nodeID=<id>
//   - "<user>+corplink-node-<id>"   -> baseUser="<user>", nodeID=<id>
//   - anything else                 -> baseUser=rawUser, nodeID=0
func ParseProxyNodeUsername(rawUser string) (baseUser string, nodeID int) {
	if strings.HasPrefix(rawUser, NodeUsernamePrefix) {
		if id, ok := parsePositiveNodeID(rawUser[len(NodeUsernamePrefix):]); ok {
			return "", id
		}
		return rawUser, 0
	}
	const sep = "+" + NodeUsernamePrefix
	if idx := strings.LastIndex(rawUser, sep); idx >= 0 {
		if id, ok := parsePositiveNodeID(rawUser[idx+len(sep):]); ok {
			return rawUser[:idx], id
		}
	}
	return rawUser, 0
}

func parsePositiveNodeID(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	id, err := strconv.Atoi(s)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// ProxyAuth optionally gates the proxy with username/password credentials
// (applied to SOCKS5 via RFC 1929 and to HTTP via Proxy-Authorization Basic).
type ProxyAuth struct {
	Username string
	Password string
}

func (a *ProxyAuth) required() bool { return a != nil && a.Username != "" }

// MixedProxy serves HTTP CONNECT, plain HTTP forward, and SOCKS5 on a single
// listener, auto-detecting the protocol from the first byte (like mihomo's
// mixed-port). All upstream connections are dialed via the provided Dialer or
// NodeRouter so traffic egresses through the VPN tunnel; DNS is resolved in-tunnel.
type MixedProxy struct {
	// tunMu guards dialer/resolver/router/auth so a background refresh can swap
	// the proxy onto a freshly-established tunnel (make-before-break) without
	// dropping the listener or connections already bound to the previous tunnel.
	tunMu    sync.RWMutex
	dialer   Dialer
	resolver Resolver
	router   NodeRouter
	// tunGen increments on every SetTunnel; tunSwapped is closed (and replaced)
	// at the same time so stalled requests can block until a fresh tunnel is in
	// place instead of burning retries on a generation that already failed.
	// refreshDone is non-nil while a primary tunnel rotation is building a
	// replacement session so new primary dials pause briefly for SetTunnel
	// instead of dialing onto a retiring TCP transport about to receive EOF.
	tunGen      uint64
	tunSwapped  chan struct{}
	refreshDone chan struct{}

	// refreshKick is a capacity-1 signal to the tunnel refresher: a proxied
	// request just proved the current tunnel dead (stall/dial timeout), so
	// rotate now instead of waiting out the periodic timer. Nil when no
	// refresher is subscribed. lastKickGen dedupes kicks per tunnel
	// generation: one failed request per generation is enough evidence, and
	// unbounded kicking under sustained load thrashes rotations — each fresh
	// tunnel has a routes-converging birth window, so rotating faster than
	// the gateway requires *creates* dead windows instead of escaping them.
	refreshKick chan struct{}
	lastKickGen uint64

	auth *ProxyAuth

	dnsMu    sync.Mutex
	dnsCache map[dnsCacheKey]dnsCacheEntry
	dnsCalls map[dnsCacheKey]*dnsLookupCall

	// recentMu guards recentDials: destinations (ip:port) recently dialed
	// successfully through the tunnel, most-recent-first. The refresher probes
	// these on a candidate tunnel so a swap only happens onto a tunnel that can
	// reach what users are actually using — the DNS-server probe alone can pass
	// while the gateway's internal routes are still converging.
	recentMu    sync.Mutex
	recentDials []recentDial

	// liveHosts records hostnames that dialed successfully recently. Used to
	// gate refresh kicks: only a failure against a proven-reachable host is
	// evidence the tunnel died. Without this, perpetually-unreachable
	// destinations (e.g. macOS connectivity probes to www.apple.com leaking
	// into the proxy) kick a rotation every failure cycle, doubling the
	// rotation rate and with it the number of dead windows.
	liveMu    sync.Mutex
	liveHosts map[string]time.Time

	ln     net.Listener
	closed chan struct{}
	once   sync.Once

	// assets caches complete immutable (content-hashed) static assets so
	// repeat page loads don't depend on tunnel health at all.
	assets *assetCache
}

type dnsCacheKey struct {
	nodeID int
	host   string
}

type dnsCacheEntry struct {
	addrs   []string
	expires time.Time
}

type recentDial struct {
	addr string // ip:port
	at   time.Time
}

type dnsLookupCall struct {
	done  chan struct{}
	addrs []string
	err   error
}

// NewMixedProxy creates a proxy that dials via dialer. auth may be nil.
func NewMixedProxy(dialer Dialer, auth *ProxyAuth) *MixedProxy {
	resolver, _ := dialer.(Resolver)
	return &MixedProxy{
		dialer:     dialer,
		resolver:   resolver,
		tunGen:     1, // generation 0 is reserved as the "never kicked" sentinel for lastKickGen
		tunSwapped: make(chan struct{}),
		auth:       auth,
		dnsCache:   make(map[dnsCacheKey]dnsCacheEntry),
		dnsCalls:   make(map[dnsCacheKey]*dnsLookupCall),
		closed:     make(chan struct{}),
		assets:     newAssetCache(assetCacheBudget),
		liveHosts:  make(map[string]time.Time),
	}
}

// NewMixedProxyWithRouter creates an always-on proxy backed by router for
// per-node routing and on-demand connection. dialer/resolver may still be
// updated via SetTunnel for the primary hot tunnel.
func NewMixedProxyWithRouter(router NodeRouter, auth *ProxyAuth) *MixedProxy {
	p := NewMixedProxy(nil, auth)
	p.router = router
	return p
}

// SetRouter sets or clears the per-node router.
func (p *MixedProxy) SetRouter(router NodeRouter) {
	p.tunMu.Lock()
	p.router = router
	p.tunMu.Unlock()
}

// SetAuth updates the proxy authentication credentials dynamically.
func (p *MixedProxy) SetAuth(auth *ProxyAuth) {
	p.tunMu.Lock()
	p.auth = auth
	p.tunMu.Unlock()
}

func (p *MixedProxy) currentAuth() *ProxyAuth {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.auth
}

// ClearDNSCache drops all cached in-tunnel DNS answers (e.g. on disconnect).
func (p *MixedProxy) ClearDNSCache() {
	p.dnsMu.Lock()
	clear(p.dnsCache)
	p.dnsMu.Unlock()
}

// markHostLive records a successful dial to host, making later failures
// against it eligible to kick a tunnel refresh.
func (p *MixedProxy) markHostLive(host string) {
	p.liveMu.Lock()
	p.liveHosts[host] = time.Now()
	if len(p.liveHosts) > 256 { // bound the map; stale entries expire on read
		for h, at := range p.liveHosts {
			if time.Since(at) > liveHostTTL {
				delete(p.liveHosts, h)
			}
		}
	}
	p.liveMu.Unlock()
}

// hostWasLive reports whether host dialed successfully within liveHostTTL.
func (p *MixedProxy) hostWasLive(host string) bool {
	p.liveMu.Lock()
	at, ok := p.liveHosts[host]
	p.liveMu.Unlock()
	return ok && time.Since(at) <= liveHostTTL
}

// SetTunnel atomically swaps the dialer/resolver the proxy dials through, so a
// background refresh can move new connections onto a freshly-established tunnel
// (make-before-break) without dropping the listener. Connections already relaying
// keep using whatever tunnel they were dialed on until they close.
func (p *MixedProxy) SetTunnel(dialer Dialer, resolver Resolver) {
	p.tunMu.Lock()
	p.dialer = dialer
	p.resolver = resolver
	p.tunGen++
	if p.refreshDone != nil {
		close(p.refreshDone)
		p.refreshDone = nil
	}
	close(p.tunSwapped)
	p.tunSwapped = make(chan struct{})
	p.tunMu.Unlock()
	if dialer == nil {
		p.ClearDNSCache()
	}
}

// BeginRefresh marks a primary-tunnel rotation as in progress. While active,
// new primary dials wait for SetTunnel (or the returned end callback on error)
// rather than dialing onto a retiring TCP transport whose gateway session is
// about to be torn down by /vpn/conn.
func (p *MixedProxy) BeginRefresh() func() {
	p.tunMu.Lock()
	ch := make(chan struct{})
	if p.refreshDone != nil {
		close(p.refreshDone)
	}
	p.refreshDone = ch
	p.tunMu.Unlock()
	return func() {
		p.tunMu.Lock()
		if p.refreshDone == ch {
			close(ch)
			p.refreshDone = nil
		}
		p.tunMu.Unlock()
	}
}

// tunnelGen returns the current tunnel generation and a channel that is closed
// when the next SetTunnel happens.
func (p *MixedProxy) tunnelGen() (uint64, <-chan struct{}) {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.tunGen, p.tunSwapped
}

// RefreshKick returns a capacity-1 channel that receives a signal whenever a
// proxied request proves the current tunnel dead (mid-body stall or dial
// timeout). The tunnel refresher selects on it to rotate immediately instead
// of letting the request wait out the rest of the periodic rotation timer.
func (p *MixedProxy) RefreshKick() <-chan struct{} {
	p.tunMu.Lock()
	defer p.tunMu.Unlock()
	if p.refreshKick == nil {
		p.refreshKick = make(chan struct{}, 1)
	}
	return p.refreshKick
}

// kickRefresh signals the refresher (non-blocking) that the current tunnel
// generation has been proven dead by real traffic. At most one kick fires per
// tunnel generation: once a rotation is on its way, further failures on the
// same dying tunnel add no information, and kicking every fresh generation
// under sustained load would rotate faster than tunnels can stabilize.
func (p *MixedProxy) kickRefresh() {
	p.tunMu.Lock()
	ch := p.refreshKick
	if ch == nil || p.lastKickGen == p.tunGen {
		p.tunMu.Unlock()
		return
	}
	p.lastKickGen = p.tunGen
	p.tunMu.Unlock()
	select {
	case ch <- struct{}{}:
	default: // a kick is already pending
	}
}

// waitTunnelSwap blocks until the tunnel generation advances past gen, or
// until timeout/proxy close. Returns true if a swap happened.
func (p *MixedProxy) waitTunnelSwap(gen uint64, timeout time.Duration) bool {
	cur, swapped := p.tunnelGen()
	if cur != gen {
		return true
	}
	select {
	case <-swapped:
		return true
	case <-time.After(timeout):
		return false
	case <-p.closed:
		return false
	}
}

// tunnel returns the currently active dialer/resolver under the read lock.
func (p *MixedProxy) tunnel() (Dialer, Resolver) {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.dialer, p.resolver
}

func (p *MixedProxy) tunnelAndRouter() (Dialer, Resolver, NodeRouter) {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.dialer, p.resolver, p.router
}

func (p *MixedProxy) tunnelAndRouterWithSwap() (Dialer, Resolver, NodeRouter, <-chan struct{}, <-chan struct{}) {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.dialer, p.resolver, p.router, p.tunSwapped, p.refreshDone
}

func (p *MixedProxy) currentRouter() NodeRouter {
	p.tunMu.RLock()
	defer p.tunMu.RUnlock()
	return p.router
}

func (p *MixedProxy) isPrimaryNode(nodeID int, router NodeRouter) bool {
	if nodeID == 0 {
		return true
	}
	return router != nil && router.IsPrimaryNode(nodeID)
}

// ListenAndServe binds listenAddr and serves until Close is called.
func (p *MixedProxy) ListenAndServe(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %s: %w", listenAddr, err)
	}
	p.ln = ln
	go p.acceptLoop()
	return nil
}

// Addr returns the actual listen address (useful when binding :0).
func (p *MixedProxy) Addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// Close stops the proxy.
func (p *MixedProxy) Close() {
	p.once.Do(func() {
		close(p.closed)
		if p.ln != nil {
			_ = p.ln.Close()
		}
	})
}

func (p *MixedProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				continue
			}
		}
		go p.handle(conn)
	}
}

func (p *MixedProxy) handle(client net.Conn) {
	defer client.Close()
	tuneProxyConn(client)
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	// SOCKS5 begins with version byte 0x05; anything else is treated as HTTP.
	if first[0] == 0x05 {
		p.handleSocks5(client, br)
		return
	}
	p.handleHTTP(client, br)
}

// --- SOCKS5 (RFC 1928 / 1929) -------------------------------------------

func (p *MixedProxy) handleSocks5(client net.Conn, br *bufio.Reader) {
	nodeID, ok := p.negotiateSOCKS5(client, br)
	if !ok {
		return
	}

	// request: VER CMD RSV ATYP DST.ADDR DST.PORT
	header := make([]byte, 4)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	if header[1] != 0x01 { // only CONNECT
		socks5Reply(client, 0x07) // command not supported
		return
	}

	host, err := readSocksAddr(br, header[3])
	if err != nil {
		socks5Reply(client, 0x08) // address type not supported
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	// Extend client deadline past proxyDialTimeout so a cold multi-node tunnel
	// build doesn't expire the client socket before the SOCKS5 reply is sent.
	_ = client.SetDeadline(time.Now().Add(proxyDialTimeout + 10*time.Second))

	upstream, err := p.dialContextForNode(context.Background(), nodeID, "tcp", host, strconv.Itoa(int(port)))
	if err != nil {
		log.Printf("socks5 dial node=%d %s:%d failed: %v", nodeID, host, port, err)
		socks5Reply(client, 0x05) // connection refused
		return
	}
	tuneProxyConn(upstream)
	defer upstream.Close()
	socks5Reply(client, 0x00) // succeeded

	_ = client.SetDeadline(time.Time{})
	relay(client, upstream, br)
}

// negotiateSOCKS5 runs the RFC 1928 method selection and (when selected) RFC
// 1929 username/password subnegotiation, returning the parsed target nodeID.
//
// CRITICAL RFC 1929 detail: even when proxy_auth_enabled is false, if the
// client offers method 0x02 (USERNAME/PASSWORD, even alongside 0x00), we MUST
// select 0x02 so mihomo/Bowel actually transmits "corplink-node-<id>". Any
// password is accepted while proxy_auth_enabled is false; when enabled, both
// the stripped base username and password are validated strictly.
func (p *MixedProxy) negotiateSOCKS5(client net.Conn, br *bufio.Reader) (int, bool) {
	// greeting: VER NMETHODS METHODS...
	ver, _ := br.ReadByte()
	if ver != 0x05 {
		return 0, false
	}
	nmethods, err := br.ReadByte()
	if err != nil {
		return 0, false
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return 0, false
	}

	auth := p.currentAuth()
	if auth.required() {
		if !containsByte(methods, 0x02) {
			_, _ = client.Write([]byte{0x05, 0xff}) // no acceptable methods
			return 0, false
		}
		_, _ = client.Write([]byte{0x05, 0x02}) // username/password
		return p.socks5Auth(client, br)
	}

	if containsByte(methods, 0x02) {
		_, _ = client.Write([]byte{0x05, 0x02}) // username/password for per-node routing
		return p.socks5Auth(client, br)
	}
	if containsByte(methods, 0x00) {
		_, _ = client.Write([]byte{0x05, 0x00}) // no auth
		return 0, true
	}
	_, _ = client.Write([]byte{0x05, 0xff}) // no acceptable methods
	return 0, false
}

// authenticateProxyUser parses any per-node suffix from rawUser and checks
// credentials when proxy auth is enabled.
func (p *MixedProxy) authenticateProxyUser(rawUser, pass string) (int, bool) {
	baseUser, nodeID := ParseProxyNodeUsername(rawUser)
	auth := p.currentAuth()
	if !auth.required() {
		return nodeID, true
	}
	userOK := subtle.ConstantTimeCompare([]byte(baseUser), []byte(auth.Username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(auth.Password)) == 1
	if !userOK || !passOK {
		return 0, false
	}
	return nodeID, true
}

// dialContext dials host:port through the primary tunnel (nodeID=0).
func (p *MixedProxy) dialContext(ctx context.Context, network, host, port string) (net.Conn, error) {
	return p.dialContextForNode(ctx, 0, network, host, port)
}

// dialContextForNode dials host:port through the target node (0 = primary
// tunnel), retrying with a fresh tunnel snapshot when an attempt times out. A
// request that lands in the dead window of a tunnel rotation (gateway cut the
// data path; refresher hasn't swapped yet) hangs its first attempt; capping
// each attempt and re-snapshotting the tunnel lets the retry ride the
// freshly-swapped tunnel instead of returning 502 after the full budget.
func (p *MixedProxy) dialContextForNode(ctx context.Context, nodeID int, network, host, port string) (net.Conn, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, proxyDialTimeout)
		defer cancel()
	}

	var lastErr error
	for {
		conn, usedPrimary, err := p.dialOnceForNode(ctx, nodeID, network, host, port)
		if err == nil {
			if usedPrimary || p.isPrimaryNode(nodeID, p.currentRouter()) {
				// Record the destination IP as live demand for refresh probing. For
				// hostname dials the conn's remote addr carries the resolved IP.
				if net.ParseIP(host) != nil {
					p.recordRecentDial(net.JoinHostPort(host, port))
				} else if remote := conn.RemoteAddr(); remote != nil {
					p.recordRecentDial(remote.String())
				}
				p.markHostLive(host)
			}
			return conn, nil
		}
		if ctx.Err() != nil {
			// overall budget exhausted; report the most informative error
			if lastErr != nil && !errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		if !isRetryableDialError(err) {
			return nil, err
		}
		// If the attempt was aborted solely because a fresh tunnel was just
		// swapped in, retry immediately on the new generation without sleeping
		// or kicking another rotation.
		if errors.Is(err, errTunnelSwapped) {
			continue
		}
		// A timed-out attempt against a host that recently dialed fine is the
		// signature of a dead-window primary tunnel: tell the refresher to rotate
		// now rather than letting this request burn its whole budget waiting for
		// the periodic timer. Secondary node timeouts are handled by NodeRouter.
		if (usedPrimary || p.isPrimaryNode(nodeID, p.currentRouter())) && p.hostWasLive(host) {
			p.kickRefresh()
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(dialRetryDelay):
		}
	}
}

// dialOnceForNode performs a single dial attempt (in-tunnel DNS + connect)
// against the primary tunnel or NodeRouter, returning whether the primary hot
// path was used.
func (p *MixedProxy) dialOnceForNode(ctx context.Context, nodeID int, network, host, port string) (net.Conn, bool, error) {
	// Snapshot the active tunnel per attempt so a mid-request refresh swap is
	// picked up by the next attempt.
	dialer, resolver, router, swappedCh, refreshDone := p.tunnelAndRouterWithSwap()
	primary := p.isPrimaryNode(nodeID, router)

	// Hot path for primary tunnel (nodeID == 0 OR named node matching active
	// primary nodeID): short attempt timeout, early abort on tunnel swap,
	// shared nodeID=0 DNS cache, MarkDialActivity, RefreshKick, and recentDial.
	if primary && dialer != nil {
		conn, err := p.dialPrimaryAttempt(ctx, dialer, resolver, swappedCh, refreshDone, network, host, port)
		return conn, true, err
	}

	// Routed path: secondary nodeID, or primary not yet connected (serialized
	// on-demand auto-connect inside NodeRouter).
	if router != nil {
		actx, cancel := context.WithTimeout(ctx, proxyRouterAttemptTimeout)
		defer cancel()
		if net.ParseIP(host) != nil {
			conn, err := router.DialForNode(actx, nodeID, network, net.JoinHostPort(host, port))
			return conn, primary || router.IsPrimaryNode(nodeID), err
		}
		dnsNodeID := nodeID
		if primary {
			dnsNodeID = 0
		}
		addrs, err := p.lookupHostForNode(actx, dnsNodeID, routerResolver{router: router, nodeID: nodeID}, host)
		if err != nil {
			return nil, primary || router.IsPrimaryNode(nodeID), err
		}
		var lastErr error
		for _, addr := range addrs {
			upstream, err := router.DialForNode(actx, nodeID, network, net.JoinHostPort(addr, port))
			if err == nil {
				return upstream, primary || router.IsPrimaryNode(nodeID), nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, primary || router.IsPrimaryNode(nodeID), lastErr
		}
		return nil, primary || router.IsPrimaryNode(nodeID), &net.DNSError{Err: "no addresses found", Name: host}
	}

	if dialer == nil {
		return nil, primary, errors.New("tunnel not connected")
	}
	conn, err := p.dialPrimaryAttempt(ctx, dialer, resolver, swappedCh, refreshDone, network, host, port)
	return conn, true, err
}

// dialPrimaryAttempt executes one primary-tunnel dial attempt bounded by
// proxyDialAttemptTimeout, pausing if a primary rotation is in progress and
// aborting early with errTunnelSwapped if SetTunnel installs a fresher tunnel
// while the attempt is still pending.
func (p *MixedProxy) dialPrimaryAttempt(
	ctx context.Context,
	dialer Dialer,
	resolver Resolver,
	swappedCh <-chan struct{},
	refreshDone <-chan struct{},
	network, host, port string,
) (net.Conn, error) {
	if refreshDone != nil {
		select {
		case <-refreshDone:
			return nil, errTunnelSwapped
		case <-swappedCh:
			return nil, errTunnelSwapped
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if m, ok := dialer.(dialActivityMarker); ok {
		m.MarkDialActivity()
	}
	actx, cancel := context.WithTimeout(ctx, proxyDialAttemptTimeout)
	var swapped atomic.Bool
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-swappedCh:
			swapped.Store(true)
			cancel()
		case <-stopWatch:
		}
	}()
	conn, err := p.dialWithPair(actx, 0, dialer, resolver, network, host, port)
	close(stopWatch)
	cancel()
	if err != nil && swapped.Load() && ctx.Err() == nil {
		return nil, errTunnelSwapped
	}
	return conn, err
}

func (p *MixedProxy) dialWithPair(ctx context.Context, nodeID int, dialer Dialer, resolver Resolver, network, host, port string) (net.Conn, error) {
	if net.ParseIP(host) != nil || resolver == nil {
		return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
	}
	addrs, err := p.lookupHostForNode(ctx, nodeID, resolver, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, addr := range addrs {
		upstream, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
		if err == nil {
			return upstream, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &net.DNSError{Err: "no addresses found", Name: host}
}

// recordRecentDial remembers a successfully-dialed destination (ip:port) as
// live user demand, deduplicated and most-recent-first. Addresses that don't
// parse as host:port (e.g. synthetic test conns) are skipped.
func (p *MixedProxy) recordRecentDial(addr string) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return
	}
	now := time.Now()
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	out := make([]recentDial, 0, len(p.recentDials)+1)
	out = append(out, recentDial{addr: addr, at: now})
	for _, d := range p.recentDials {
		if d.addr == addr || now.Sub(d.at) > recentDialTTL || len(out) >= recentDialCap {
			continue
		}
		out = append(out, d)
	}
	p.recentDials = out
}

// RecentDialAddrs returns up to max destinations (ip:port) that were dialed
// successfully through the tunnel within recentDialTTL, most-recent-first.
func (p *MixedProxy) RecentDialAddrs(max int) []string {
	now := time.Now()
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	var out []string
	for _, d := range p.recentDials {
		if now.Sub(d.at) > recentDialTTL {
			continue
		}
		out = append(out, d.addr)
		if len(out) >= max {
			break
		}
	}
	return out
}

// isRetryableDialError reports whether a failed attempt is the signature of a
// dead/rotating tunnel (worth retrying on a fresh tunnel snapshot) rather than
// a definitive answer from a live network (refused, unreachable, DNS NXDOMAIN).
func isRetryableDialError(err error) bool {
	if errors.Is(err, errTunnelSwapped) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsTimeout {
		return true
	}
	// gVisor netstack surfaces a mid-dial device teardown (refresher closing the
	// old tunnel while our SYN was in flight) as "operation aborted".
	if strings.Contains(err.Error(), "operation aborted") {
		return true
	}
	return false
}

func (p *MixedProxy) lookupHost(ctx context.Context, resolver Resolver, host string) ([]string, error) {
	return p.lookupHostForNode(ctx, 0, resolver, host)
}

func (p *MixedProxy) lookupHostForNode(ctx context.Context, nodeID int, resolver Resolver, host string) ([]string, error) {
	key := dnsCacheKey{nodeID: nodeID, host: host}
	now := time.Now()
	p.dnsMu.Lock()
	if entry, ok := p.dnsCache[key]; ok && now.Before(entry.expires) {
		addrs := append([]string(nil), entry.addrs...)
		p.dnsMu.Unlock()
		return addrs, nil
	}
	if call, ok := p.dnsCalls[key]; ok {
		p.dnsMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return append([]string(nil), call.addrs...), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &dnsLookupCall{done: make(chan struct{})}
	p.dnsCalls[key] = call
	p.dnsMu.Unlock()

	addrs, err := p.resolveHost(ctx, resolver, host)

	p.dnsMu.Lock()
	if err == nil {
		p.dnsCache[key] = dnsCacheEntry{
			addrs:   append([]string(nil), addrs...),
			expires: now.Add(dnsCacheTTL),
		}
	}
	call.addrs = append([]string(nil), addrs...)
	call.err = err
	delete(p.dnsCalls, key)
	close(call.done)
	p.dnsMu.Unlock()

	return addrs, err
}

func (p *MixedProxy) resolveHost(ctx context.Context, resolver Resolver, host string) ([]string, error) {
	var lastErr error
	for attempt := 0; attempt < dnsLookupRetries; attempt++ {
		addrs, err := resolver.LookupHost(ctx, host)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return nil, lastErr
			}
			// Only retry genuine DNS errors; non-DNS failures (e.g. logged out,
			// OTP required, unknown node) fail fast.
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) {
				return nil, lastErr
			}
			continue
		}
		ips := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			if ip := net.ParseIP(addr); ip != nil && !isBenchmarkFakeIP(ip) {
				ips = append(ips, ip.String())
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
		lastErr = &net.DNSError{Err: "no addresses found", Name: host}
	}
	return nil, lastErr
}

func isBenchmarkFakeIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)
}

func tuneProxyConn(conn net.Conn) {
	type noDelayer interface {
		SetNoDelay(bool) error
	}
	if c, ok := conn.(noDelayer); ok {
		_ = c.SetNoDelay(true)
	}
	type readBufferSetter interface {
		SetReadBuffer(int) error
	}
	if c, ok := conn.(readBufferSetter); ok {
		_ = c.SetReadBuffer(proxyCopyBufSize)
	}
	type writeBufferSetter interface {
		SetWriteBuffer(int) error
	}
	if c, ok := conn.(writeBufferSetter); ok {
		_ = c.SetWriteBuffer(proxyCopyBufSize)
	}
}

func (p *MixedProxy) socks5Auth(client net.Conn, br *bufio.Reader) (int, bool) {
	// VER ULEN UNAME PLEN PASSWD
	ver, _ := br.ReadByte()
	if ver != 0x01 {
		_, _ = client.Write([]byte{0x01, 0x01})
		return 0, false
	}
	ulen, err := br.ReadByte()
	if err != nil {
		return 0, false
	}
	uname := make([]byte, ulen)
	if _, err := io.ReadFull(br, uname); err != nil {
		return 0, false
	}
	plen, err := br.ReadByte()
	if err != nil {
		return 0, false
	}
	passwd := make([]byte, plen)
	if _, err := io.ReadFull(br, passwd); err != nil {
		return 0, false
	}
	nodeID, ok := p.authenticateProxyUser(string(uname), string(passwd))
	if ok {
		_, _ = client.Write([]byte{0x01, 0x00})
		return nodeID, true
	}
	_, _ = client.Write([]byte{0x01, 0x01})
	return 0, false
}

func readSocksAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case 0x03: // domain
		l, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf := make([]byte, l)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	default:
		return "", errors.New("unsupported address type")
	}
}

func socks5Reply(w io.Writer, code byte) {
	// VER REP RSV ATYP BND.ADDR(0.0.0.0) BND.PORT(0)
	_, _ = w.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func containsByte(b []byte, target byte) bool {
	for _, x := range b {
		if x == target {
			return true
		}
	}
	return false
}

// relay pipes data bidirectionally between client and upstream. The client's
// buffered reader is used so any bytes already buffered are not lost.
func relay(client net.Conn, upstream net.Conn, clientBuf *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		copyAndCloseWrite(upstream, clientBuf)
		done <- struct{}{}
	}()
	go func() {
		copyAndCloseWrite(client, upstream)
		done <- struct{}{}
	}()
	<-done
}

func copyAndCloseWrite(dst net.Conn, src io.Reader) {
	buf := proxyCopyBufferPool.Get().([]byte)
	_, _ = io.CopyBuffer(dst, src, buf)
	proxyCopyBufferPool.Put(buf)
	type closeWriter interface {
		CloseWrite() error
	}
	if c, ok := dst.(closeWriter); ok {
		_ = c.CloseWrite()
	}
}
