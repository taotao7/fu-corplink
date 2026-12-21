package corplink

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// NetstackDevice runs WireGuard entirely in userspace via gVisor netstack. It
// creates no kernel TUN device and installs no system routes or DNS, so it
// needs no elevated privileges. It exposes a Dialer/Resolver scoped to the
// tunnel for the proxy to use, and tracks transferred byte counts.
type NetstackDevice struct {
	tun      *netstack.Net
	dev      *device.Device
	tcpBind  *conn.TcpBind
	protocol int
	peerHex  string
	dns      []netip.Addr
	has6     bool
	closed   atomic.Bool

	rxBytes atomic.Int64
	txBytes atomic.Int64

	// dialActivityAt is the unixnano of the last dial attempt through the tunnel,
	// success or failure. A dead tunnel times out every dial and thus transfers
	// no bytes, so this is the only outbound-demand signal the watchdog has for
	// that state.
	dialActivityAt atomic.Int64

	// activeConns counts proxied connections currently open on this device, so
	// the refresher can hold off closing a drained-out tunnel while a transfer
	// (e.g. a large asset download) is still in flight on it.
	activeConns atomic.Int64

	// test hook for sequential DNS lookup tests (nil in production).
	lookupServerFn func(ctx context.Context, host string, server netip.Addr, timeout time.Duration) ([]string, error)

	mu sync.Mutex
}

// dnsPerServerTimeout caps how long LookupHost waits on each individual VPN DNS
// server before falling back to the next configured server. Package-level var
// so unit tests can shrink it.
var dnsPerServerTimeout = 1500 * time.Millisecond

// trackConn registers one open proxied connection (paired with countingConn.Close).
func (n *NetstackDevice) trackConn() { n.activeConns.Add(1) }

// ActiveConns returns how many proxied connections are currently open on this
// device.
func (n *NetstackDevice) ActiveConns() int64 { return n.activeConns.Load() }

// StartNetstack brings up a userspace WireGuard interface from the given config
// and returns a running device. The tunnel addresses, MTU and DNS come from the
// WgConf; peers/keys/routes are programmed via the wg-go UAPI.
func StartNetstack(conf *WgConf) (*NetstackDevice, error) {
	return StartNetstackWithProxy(conf, nil)
}

// StartNetstackWithProxy is like StartNetstack but routes the WireGuard TCP
// transport (force_protocol=tcp) through the given upstream proxy so the WG
// tunnel itself isn't captured by a host-layer TUN VPN. A nil proxy keeps the
// default direct transport. UDP transport is not yet proxied; callers relying on
// coexistence with a TUN VPN should use force_protocol=tcp.
func StartNetstackWithProxy(conf *WgConf, proxy *UpstreamProxyConfig) (*NetstackDevice, error) {
	localAddrs, err := parseAddrs(conf)
	if err != nil {
		return nil, err
	}
	dnsAddrs := parseDNS(conf.DNS)

	mtu := int(conf.MTU)
	if mtu == 0 {
		mtu = 1280
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}

	bind, err := newWireGuardBind(conf.Protocol, proxy)
	if err != nil {
		_ = tunDev.Close()
		return nil, err
	}
	tcpBind, _ := bind.(*conn.TcpBind)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelError, "wg-corplink "))
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring up wireguard: %w", err)
	}

	uapi, peerHex, err := buildUAPI(conf)
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard: %w", err)
	}

	return &NetstackDevice{
		tun:      tnet,
		dev:      dev,
		tcpBind:  tcpBind,
		protocol: conf.Protocol,
		peerHex:  peerHex,
		dns:      dnsAddrs,
		has6:     hasIPv6(localAddrs),
	}, nil
}

// SetReconnectAllowed toggles whether a TCP WireGuard transport (protocol=1)
// may auto-redial on peer EOF. Used during same-node make-before-break rotation
// so a retiring tunnel never redials and kicks off its replacement session.
func (n *NetstackDevice) SetReconnectAllowed(allowed bool) {
	if n != nil && n.tcpBind != nil {
		n.tcpBind.SetReconnectAllowed(allowed)
	}
}

// Retire permanently disables TCP auto-redialing on a draining tunnel.
func (n *NetstackDevice) Retire() {
	n.SetReconnectAllowed(false)
}

// TransportDead reports whether a retired TCP transport has dropped its last
// connection and can no longer carry traffic.
func (n *NetstackDevice) TransportDead() bool {
	if n == nil || n.tcpBind == nil {
		return false
	}
	return n.tcpBind.TransportDead()
}

// TransportDeadCh returns a channel closed as soon as a retired TCP transport
// drops its last connection (nil for UDP tunnels).
func (n *NetstackDevice) TransportDeadCh() <-chan struct{} {
	if n == nil || n.tcpBind == nil {
		return nil
	}
	return n.tcpBind.TransportDeadCh()
}

// SetOnTransportDrop registers a callback invoked whenever an active TCP
// WireGuard transport connection drops unexpectedly (e.g. gateway EOF). No-op
// for UDP tunnels. Passing nil clears the callback.
func (n *NetstackDevice) SetOnTransportDrop(fn func(endpoint string, err error)) {
	if n != nil && n.tcpBind != nil {
		n.tcpBind.SetOnActiveDrop(fn)
	}
}

// TransportDropped reports whether this TCP WireGuard transport has already
// suffered an unexpected active drop (always false for UDP tunnels).
func (n *NetstackDevice) TransportDropped() bool {
	if n == nil || n.tcpBind == nil {
		return false
	}
	return n.tcpBind.HasActiveDrop()
}

// AddAllowedIPs appends additional CIDR routes onto the live peer's AllowedIPs
// (used after in-tunnel DNS resolves private vpn_additional_domains).
func (n *NetstackDevice) AddAllowedIPs(cidrs []string) error {
	if len(cidrs) == 0 || n.peerHex == "" {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\n", n.peerHex)
	for _, ip := range cidrs {
		if strings.Contains(ip, "/") {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		} else {
			fmt.Fprintf(&b, "allowed_ip=%s/32\n", ip)
		}
	}
	return n.dev.IpcSet(b.String())
}

func newWireGuardBind(protocol int, proxy *UpstreamProxyConfig) (conn.Bind, error) {
	switch protocol {
	case 0:
		return conn.NewDefaultBind(), nil
	case 1:
		bind, ok := conn.NewTCPBind().(*conn.TcpBind)
		if !ok {
			return nil, fmt.Errorf("expected *conn.TcpBind")
		}
		if proxy != nil && proxy.Enabled() {
			bind.SetDialer(proxyDialer(proxy))
		}
		return bind, nil
	default:
		return nil, fmt.Errorf("unsupported wireguard protocol %d", protocol)
	}
}

// proxyDialer returns a tcpDialer-compatible func that connects to addr through
// the upstream proxy. It lives here (in the corplink package) to keep the
// wireguard-go vendored package free of corplink-specific deps.
func proxyDialer(proxy *UpstreamProxyConfig) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return proxy.DialContext(ctx, network, addr)
	}
}

// buildUAPI renders the wg-go IPC configuration string from a WgConf, following
// the cross-platform configuration protocol.
func buildUAPI(conf *WgConf) (string, string, error) {
	priv, err := b64DecodeToHex(conf.PrivateKey)
	if err != nil {
		return "", "", fmt.Errorf("decode private key: %w", err)
	}
	peer, err := b64DecodeToHex(conf.PeerKey)
	if err != nil {
		return "", "", fmt.Errorf("decode peer key: %w", err)
	}
	endpoint, err := resolveEndpoint(conf.PeerAddress)
	if err != nil {
		return "", "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", peer)
	b.WriteString("replace_allowed_ips=true\n")
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	b.WriteString("persistent_keepalive_interval=10\n")
	for _, ip := range conf.AllowedIPs {
		if strings.Contains(ip, "/") {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		} else {
			fmt.Fprintf(&b, "allowed_ip=%s/32\n", ip)
		}
	}
	return b.String(), peer, nil
}

// resolveEndpoint resolves a host:port endpoint to an ip:port, since the wg-go
// bind expects a numeric address.
func resolveEndpoint(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid peer address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		return addr, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("resolve peer host %q: %w", host, err)
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

func parseAddrs(conf *WgConf) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, cidr := range []string{conf.Address, conf.Address6} {
		if cidr == "" {
			continue
		}
		// addresses may carry a prefix; netstack wants the bare address
		host := cidr
		if i := strings.IndexByte(cidr, '/'); i >= 0 {
			host = cidr[:i]
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("invalid tunnel address %q: %w", cidr, err)
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tunnel address configured")
	}
	return out, nil
}

func parseDNS(dns string) []netip.Addr {
	var out []netip.Addr
	for _, s := range strings.FieldsFunc(dns, func(r rune) bool { return r == ',' || r == ' ' }) {
		if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		// fall back to a sane public resolver inside the tunnel
		out = append(out, netip.MustParseAddr("8.8.8.8"))
	}
	return out
}

func hasIPv6(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		if addr.Is6() {
			return true
		}
	}
	return false
}

// DialContext dials a TCP connection through the tunnel.
func (n *NetstackDevice) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	n.MarkDialActivity()
	conn, err := n.tun.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	n.trackConn()
	return &countingConn{Conn: conn, dev: n}, nil
}

// MarkDialActivity records that a proxied request was attempted through the
// tunnel. The proxy calls this at request entry — before in-tunnel DNS and the
// dial — so a tunnel dead enough to hang DNS resolution (never reaching
// DialContext) still shows outbound demand to the handshake watchdog.
func (n *NetstackDevice) MarkDialActivity() {
	n.dialActivityAt.Store(time.Now().UnixNano())
}

// LastDialActivity returns when a dial through the tunnel was last attempted
// (whether it succeeded or failed), or the zero time if none yet.
func (n *NetstackDevice) LastDialActivity() time.Time {
	ns := n.dialActivityAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// LookupHost resolves a hostname using the tunnel's configured DNS servers
// strictly sequentially (dns[0] first with ~2s timeout, falling back to dns[1]
// only if dns[0] fails or yields no usable IP). This prevents a blackholed
// backup DNS server (e.g. 8.8.8.8 behind GFW) from stalling lookups when
// dns[0] (e.g. 223.5.5.5 or corporate VPNDNS) answers cleanly.
func (n *NetstackDevice) LookupHost(ctx context.Context, host string) ([]string, error) {
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return []string{ip.String()}, nil
	}
	if len(n.dns) == 0 {
		if n.tun == nil {
			return nil, &net.DNSError{Err: "no dns servers configured", Name: host}
		}
		addrs, err := n.tun.LookupContextHost(ctx, host)
		if err != nil {
			return nil, err
		}
		return n.filterAddrs(addrs), nil
	}

	var lastErr error
	for _, server := range n.dns {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		sctx, cancel := context.WithTimeout(ctx, dnsPerServerTimeout)
		var (
			addrs []string
			err   error
		)
		if n.lookupServerFn != nil {
			addrs, err = n.lookupServerFn(sctx, host, server, dnsPerServerTimeout)
		} else {
			addrs, err = n.tun.LookupContextHostServer(sctx, host, server, dnsPerServerTimeout)
		}
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		filtered := n.filterAddrs(addrs)
		if len(filtered) > 0 {
			return filtered, nil
		}
		lastErr = &net.DNSError{Err: "no addresses found", Name: host, Server: server.String(), IsNotFound: true}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &net.DNSError{Err: "no addresses found", Name: host}
}

func (n *NetstackDevice) filterAddrs(addrs []string) []string {
	if n.has6 {
		return addrs
	}
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is6() {
			out = append(out, addr)
		}
	}
	return out
}

// Transfer returns the cumulative rx/tx byte counts observed on proxied conns.
func (n *NetstackDevice) Transfer() (rx, tx int64) {
	return n.rxBytes.Load(), n.txBytes.Load()
}

// Probe verifies the tunnel's data path actually works end-to-end by opening a
// short TCP connection through it to probeAddr (typically the in-tunnel DNS
// server on :53) and confirming the peer answers. WireGuard handshakes can
// succeed on a tunnel whose data plane is dead (gateway integrity cutoff), so a
// completed handshake is not sufficient — this exercises the real path. It does
// not count as MarkDialActivity demand.
func (n *NetstackDevice) Probe(ctx context.Context, probeAddr string) error {
	c, err := n.tun.DialContext(ctx, "tcp", probeAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	// A successful TCP handshake to an in-tunnel host proves bidirectional data
	// flow (SYN out, SYN-ACK back) — enough to distinguish a live tunnel from one
	// whose data plane the gateway has silently cut.
	return nil
}

// Close tears down the WireGuard device.
func (n *NetstackDevice) Close() {
	if n.closed.Swap(true) {
		return
	}
	if n.tcpBind != nil {
		n.tcpBind.SetOnActiveDrop(nil)
		n.tcpBind.StopReconnect()
	}
	if n.dev != nil {
		n.dev.Close()
	}
}

// PeerStats is a snapshot of the WireGuard peer's wire-level counters and last
// handshake time. WireGuard does not expose per-packet loss counters (data
// packets are UDP fire-and-forget; only handshakes are retransmitted), so true
// packet-loss % is not directly measurable. The VPNGateway derives a
// handshake-staleness proxy from these fields instead.
type PeerStats struct {
	LastHandshakeSec int64
	TxBytes          int64 // encrypted bytes sent to peer (wire-level)
	RxBytes          int64 // encrypted bytes received from peer (wire-level)
}

// PeerStats reads the live peer counters from the WireGuard UAPI. With a single
// peer configured (the corplink case) the tx_bytes/rx_bytes/last_handshake
// fields belong to that peer; if IpcGet fails or no peer is present, zero
// values are returned.
func (n *NetstackDevice) PeerStats() PeerStats {
	out, err := n.dev.IpcGet()
	if err != nil {
		return PeerStats{}
	}
	var stats PeerStats
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "tx_bytes="):
			stats.TxBytes, _ = parseInt64(strings.TrimPrefix(line, "tx_bytes="))
		case strings.HasPrefix(line, "rx_bytes="):
			stats.RxBytes, _ = parseInt64(strings.TrimPrefix(line, "rx_bytes="))
		case strings.HasPrefix(line, "last_handshake_time_sec="):
			sec, _ := parseInt64(strings.TrimPrefix(line, "last_handshake_time_sec="))
			if sec > stats.LastHandshakeSec {
				stats.LastHandshakeSec = sec
			}
		}
	}
	return stats
}

// LastHandshake returns the most recent handshake unix time across peers, or 0.
func (n *NetstackDevice) LastHandshake() int64 {
	return n.PeerStats().LastHandshakeSec
}

func parseInt64(s string) (int64, error) {
	var v int64
	_, err := fmt.Sscan(strings.TrimSpace(s), &v)
	return v, err
}

// countingConn tallies bytes read/written through the tunnel and keeps the
// device's active-connection refcount, so the refresher knows when a retiring
// tunnel still has transfers in flight.
type countingConn struct {
	net.Conn
	dev    *NetstackDevice
	closed atomic.Bool
}

func (c *countingConn) Close() error {
	if !c.closed.Swap(true) {
		c.dev.activeConns.Add(-1)
	}
	return c.Conn.Close()
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.dev.rxBytes.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.dev.txBytes.Add(int64(n))
	return n, err
}
