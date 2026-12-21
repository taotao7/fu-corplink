package vpnmgr

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"corplink-web/internal/corplink"
)

// ErrNeedOTP indicates a 2FA code is required to complete the connection.
var ErrNeedOTP = errors.New("otp required")

// Connect establishes the VPN tunnel and starts the proxy. serverID, when
// non-zero, pins the node for this connection (and is persisted). otp, when
// non-empty, supplies a 2FA code; if a code is required and none is available,
// ErrNeedOTP is returned so the caller can prompt for one.
func (m *Manager) Connect(ctx context.Context, serverID int, otp string) error {
	if m.isShuttingDown() {
		return errors.New("corplink shutting down")
	}
	m.mu.Lock()
	if m.state == StateConnected || m.state == StateConnecting || m.state == StateDisconnecting {
		st := m.state
		m.mu.Unlock()
		return fmt.Errorf("already %s", st)
	}
	m.beginConnectingLocked()
	m.lastErr = ""
	m.mu.Unlock()
	if serverID != 0 {
		m.conf.Mutate(func(cfg *corplink.Config) {
			cfg.VPNServerID = serverID
		})
		m.retireSecondaryForPrimary(serverID)
	}
	_ = m.conf.Save()

	if err := m.connectReal(ctx, otp); err != nil {
		// Only revert to StateLoggedIn if buildTunnel didn't already downgrade
		// us to StateLoggedOut.
		m.mu.Lock()
		if m.state != StateLoggedOut {
			m.state = StateLoggedIn
			m.lastErr = err.Error()
		}
		m.finishConnectingLocked()
		m.mu.Unlock()
		m.teardownTunnels(ctx, false)
		return err
	}
	return nil
}

func proxyAuthFromConfig(snap corplink.ConfigSnapshot) *corplink.ProxyAuth {
	if snap.ProxyAuthEnabled && snap.ProxyUsername != "" {
		return &corplink.ProxyAuth{Username: snap.ProxyUsername, Password: snap.ProxyPassword}
	}
	return nil
}

// StartProxy ensures the always-on mixed HTTP/SOCKS5 proxy listener is bound on
// the configured socks_listen address (and rebinds it if socks_listen changed).
// Calling StartProxy at startup and after login ensures Bowel / Mihomo never
// encounters connection refused before a manual Connect in the Web UI.
func (m *Manager) StartProxy() error {
	_, err := m.ensureProxy()
	return err
}

func (m *Manager) isShuttingDown() bool {
	m.bgMu.Lock()
	stopped := m.bgStopped
	m.bgMu.Unlock()
	return stopped || (m.bgCtx != nil && m.bgCtx.Err() != nil)
}

func (m *Manager) ensureProxy() (*corplink.MixedProxy, error) {
	if m.isShuttingDown() {
		return nil, errors.New("corplink shutting down")
	}
	snap := m.conf.Snapshot()
	listenAddr := strings.TrimSpace(snap.SocksListen)
	if listenAddr == "" {
		return nil, fmt.Errorf("socks_listen is empty")
	}
	auth := proxyAuthFromConfig(snap)

	m.mu.Lock()
	if m.proxy != nil && m.proxyListenAddr == listenAddr {
		proxy := m.proxy
		m.mu.Unlock()
		proxy.SetAuth(auth)
		return proxy, nil
	}
	m.mu.Unlock()

	proxy := corplink.NewMixedProxyWithRouter(m, auth)
	if err := proxy.ListenAndServe(listenAddr); err != nil {
		proxy.Close()
		return nil, err
	}

	var oldProxy *corplink.MixedProxy
	m.mu.Lock()
	if m.isShuttingDown() {
		m.mu.Unlock()
		proxy.Close()
		return nil, errors.New("corplink shutting down")
	}
	if m.proxy != nil && m.proxyListenAddr == listenAddr {
		// Another caller beat us to binding the exact same address.
		existing := m.proxy
		m.mu.Unlock()
		proxy.Close()
		existing.SetAuth(auth)
		return existing, nil
	}
	oldProxy = m.proxy
	m.proxy = proxy
	m.proxyListenAddr = listenAddr
	dev := m.device
	m.mu.Unlock()

	if dev != nil {
		proxy.SetTunnel(dev, dev)
	}
	if oldProxy != nil {
		oldProxy.Close()
	}
	log.Printf("mixed proxy listening on %s", proxy.Addr())
	return proxy, nil
}

func (m *Manager) closeProxy() {
	m.mu.Lock()
	proxy := m.proxy
	m.proxy = nil
	m.proxyListenAddr = ""
	m.mu.Unlock()
	if proxy != nil {
		proxy.Close()
	}
}

func (m *Manager) connectReal(ctx context.Context, otp string) error {
	device, wgConf, node, err := m.buildTunnel(ctx, otp)
	if err != nil {
		return err
	}
	if m.isShuttingDown() {
		device.Close()
		return errors.New("corplink shutting down")
	}
	// Validate the data path before committing, but only when no OTP handoff is
	// in play (buildLiveTunnel always uses an empty OTP on retry). For the very
	// first connect we keep the caller-supplied otp path via buildTunnel above and
	// probe once here; a dead first tunnel will be caught by the watchdog/refresher.
	probeAddr := tunnelProbeAddr(wgConf)
	pctx, pcancel := context.WithTimeout(ctx, probeEachTimeout)
	device.SetOnTransportDrop(func(_ string, _ error) { pcancel() })
	if perr := device.Probe(pctx, probeAddr); perr != nil {
		log.Printf("initial tunnel data-path probe failed: %v (continuing; refresher will rotate)", perr)
	}
	device.SetOnTransportDrop(nil)
	pcancel()

	if m.isShuttingDown() {
		device.Close()
		return errors.New("corplink shutting down")
	}

	snap := m.conf.Snapshot()
	proxy, err := m.ensureProxy()
	if err != nil {
		device.Close()
		return err
	}

	// report the connection to the node (best-effort) using this tunnel's own key
	mode := routeModeReport(snap.RouteModeOrDefault())
	if err := m.client.ReportDeviceWithKey(ctx, wgConf.PublicKey, wgConf.Address, mode, false); err != nil {
		// non-fatal: the tunnel is up regardless
		_ = err
	}

	m.mu.Lock()
	if m.isShuttingDown() || m.state != StateConnecting {
		m.mu.Unlock()
		device.Close()
		return errors.New("corplink connection aborted")
	}
	m.device = device
	m.connGen++
	m.since = time.Now()
	m.curID = node.ID
	m.curName = node.EnName
	m.curAddress = wgConf.Address
	m.curPubKey = wgConf.PublicKey
	m.curNode = *node
	m.resetTunnelStatsLocked()
	m.state = StateConnected
	m.finishConnectingLocked()
	m.lastErr = ""
	loopCtx, cancel := context.WithCancel(context.Background())
	dropCh := make(chan *corplink.NetstackDevice, 1)
	m.cancelLoops = cancel
	m.transportDropCh = dropCh
	m.mu.Unlock()

	m.watchPrimaryTransportDrop(device)
	proxy.SetTunnel(device, device)

	// Unconditionally retire any secondary tunnel for the same node without
	// sending disconnect=true (primary now owns this node).
	m.retireSecondaryForPrimary(node.ID)

	go m.runSampler(loopCtx)
	go m.runReporter(loopCtx)
	go m.runHandshakeWatch(loopCtx)
	go m.runRefresher(loopCtx, dropCh)
	return nil
}

// buildTunnel performs the handshake exchange and brings up a fresh userspace
// WireGuard device for the primary selected node. It does not touch Manager
// connection state, so it is safe to call both for the initial connect and for
// a background refresh.
func (m *Manager) buildTunnel(ctx context.Context, otp string) (*corplink.NetstackDevice, *corplink.WgConf, *corplink.VPNInfo, error) {
	return m.buildTunnelForNode(ctx, 0, otp)
}

// buildTunnelForNode performs a serialized handshake exchange and brings up a
// fresh userspace WireGuard device. When nodeID == 0 it selects the primary
// node using the configured pinning/strategy (updating Client.vpnBase); when
// nodeID > 0 it connects directly to that specific node without mutating
// Client.vpnBase so primary ReportDevice calls stay scoped to the primary node.
func (m *Manager) buildTunnelForNode(ctx context.Context, nodeID int, otp string) (*corplink.NetstackDevice, *corplink.WgConf, *corplink.VPNInfo, error) {
	// Generate a fresh ephemeral X25519 keypair per tunnel build so draining
	// oldDevice and candidate newDevice are distinct WireGuard peers on the
	// gateway (true zero-downtime make-before-break without kicking the old
	// tunnel's TCP transport or overwriting its AllowedIPs mid-download).
	pubKey, privKey, err := corplink.GenerateKeypair()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ephemeral wireguard keypair: %w", err)
	}

	var (
		node   *corplink.VPNInfo
		wgConf *corplink.WgConf
	)

	if nodeID == 0 {
		m.handshakeMu.Lock()
		vpns, lerr := m.client.ListVPN(ctx)
		if lerr != nil {
			m.handshakeMu.Unlock()
			return nil, nil, nil, m.classifyHandshakeErr(lerr, otp)
		}
		m.cacheMu.Lock()
		m.vpnInfoCache = append([]corplink.VPNInfo(nil), vpns...)
		m.vpnInfoAt = time.Now()
		m.cacheMu.Unlock()

		sel, serr := m.client.SelectVPN(ctx, vpns)
		if serr != nil {
			m.handshakeMu.Unlock()
			return nil, nil, nil, m.classifyHandshakeErr(serr, otp)
		}
		// Don't pre-gate on 2FA. Most accounts either have no 2FA at all (an
		// empty code connects fine) or have a TOTP secret we generate
		// automatically. Try the handshake first; only prompt for a code if the
		// server actually rejects it for an OTP-related reason.
		info, ferr := m.client.FetchPeerInfoWithKey(ctx, pubKey, otp)
		m.handshakeMu.Unlock()
		if ferr != nil {
			return nil, nil, nil, m.classifyHandshakeErr(ferr, otp)
		}
		// Retire any pre-existing secondary tunnel on the selected primary node
		// before dialing the new primary WireGuard transport.
		m.retireSecondaryForPrimary(sel.ID)
		node = sel
		wgConf, err = m.client.BuildWgConfWithKey(ctx, *node, info, pubKey, privKey)
	} else {
		target, ferr := m.findVPNNode(ctx, nodeID)
		if ferr != nil {
			return nil, nil, nil, ferr
		}
		m.handshakeMu.Lock()
		info, perr := m.client.FetchPeerInfoForNodeWithKey(ctx, target, pubKey, otp)
		m.handshakeMu.Unlock()
		if perr != nil {
			// Never downgrade global session state or wipe serverCache on a
			// secondary node error: client.requestWithBase maps any HTTP >= 400
			// to errLoggedOut, so a single offline/5xx/403 secondary gateway
			// must not break the healthy primary tunnel or empty /api/sub.
			if otp == "" && !m.client.HasOTPSecret() && looksLikeOTPError(perr) {
				return nil, nil, nil, ErrNeedOTP
			}
			return nil, nil, nil, perr
		}
		node = &target
		wgConf, err = m.client.BuildWgConfWithKey(ctx, *node, info, pubKey, privKey)
	}

	if err != nil {
		return nil, nil, nil, err
	}

	device, err := corplink.StartNetstackWithProxy(wgConf, m.client.UpstreamProxy())
	if err != nil {
		return nil, nil, nil, err
	}

	// Phase 2 domain route injection: private intranet hostnames in
	// vpn_additional_domains cannot be resolved by host OS DNS before tunnel
	// startup. Warm the WireGuard handshake first so DNS queries land on an
	// established session instead of stalling on the first UDP packet.
	if len(wgConf.UnresolvedDomains) > 0 {
		wctx, wcancel := context.WithTimeout(ctx, 3*time.Second)
		_ = device.Probe(wctx, tunnelProbeAddr(wgConf))
		wcancel()
		extra := resolveDomainsInTunnel(ctx, device, m.conf.Snapshot(), wgConf)
		if len(extra) > 0 {
			if aerr := device.AddAllowedIPs(extra); aerr != nil {
				log.Printf("append in-tunnel domain routes failed: %v", aerr)
			} else {
				wgConf.AllowedIPs = append(wgConf.AllowedIPs, extra...)
			}
		}
	}

	log.Printf(
		"wireguard config: node_id=%d protocol=%d endpoint=%s address=%s ipv6=%t allowed_ips=%d dns=%q",
		node.ID,
		wgConf.Protocol,
		wgConf.PeerAddress,
		wgConf.Address,
		wgConf.Address6 != "",
		len(wgConf.AllowedIPs),
		wgConf.DNS,
	)
	return device, wgConf, node, nil
}

func (m *Manager) classifyHandshakeErr(err error, otp string) error {
	if corplink.IsLoggedOut(err) {
		m.handleLoggedOut(err.Error())
		return err
	}
	if otp == "" && !m.client.HasOTPSecret() && looksLikeOTPError(err) {
		return ErrNeedOTP
	}
	return err
}

const vpnInfoCacheTTL = 60 * time.Second

func (m *Manager) findVPNNode(ctx context.Context, nodeID int) (corplink.VPNInfo, error) {
	m.cacheMu.Lock()
	if time.Since(m.vpnInfoAt) <= vpnInfoCacheTTL {
		for _, v := range m.vpnInfoCache {
			if v.ID == nodeID {
				m.cacheMu.Unlock()
				return v, nil
			}
		}
	}
	m.cacheMu.Unlock()

	m.handshakeMu.Lock()
	vpns, err := m.client.ListVPN(ctx)
	m.handshakeMu.Unlock()
	if err != nil {
		return corplink.VPNInfo{}, err
	}
	m.cacheMu.Lock()
	m.vpnInfoCache = append([]corplink.VPNInfo(nil), vpns...)
	m.vpnInfoAt = time.Now()
	m.cacheMu.Unlock()

	for _, v := range vpns {
		if v.ID == nodeID {
			return v, nil
		}
	}
	return corplink.VPNInfo{}, fmt.Errorf("vpn node %d not found", nodeID)
}

func resolveDomainsInTunnel(
	ctx context.Context,
	device *corplink.NetstackDevice,
	snap corplink.ConfigSnapshot,
	wgConf *corplink.WgConf,
) []string {
	type res struct {
		ips []string
	}
	ch := make(chan res, len(wgConf.UnresolvedDomains))
	for _, d := range wgConf.UnresolvedDomains {
		go func(domain string) {
			dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			ips, err := device.LookupHost(dctx, domain)
			if err != nil {
				log.Printf("in-tunnel lookup for vpn_additional_domains %q failed: %v", domain, err)
				ch <- res{}
				return
			}
			ch <- res{ips: ips}
		}(d)
	}
	var allIPs []string
	for range wgConf.UnresolvedDomains {
		r := <-ch
		allIPs = append(allIPs, r.ips...)
	}
	return corplink.FilterDynamicDomainIPs(snap, allIPs, wgConf.Address6 != "", wgConf.PeerIPs)
}

// buildLiveTunnel builds a tunnel and verifies its data path works before
// returning it, retrying a few times because a freshly-handshaked CorpLink
// tunnel is sometimes dead-on-arrival (the gateway's data plane doesn't come up
// even though the handshake completed). A validated tunnel is essential for the
// refresher: swapping the proxy onto a dead tunnel would break every connection.
//
// Validation covers recently-used destinations, not just the DNS server: a new
// session's route to internal (172.16.x) services can lag its route to DNS by
// several seconds, and swapping during that gap turns every user request into a
// timeout. Early attempts therefore require a recent destination to answer;
// the final attempt relaxes to DNS-only so a service that is genuinely down
// can't block rotation forever.
func (m *Manager) buildLiveTunnel(ctx context.Context) (*corplink.NetstackDevice, *corplink.WgConf, *corplink.VPNInfo, error) {
	recentAddrs := m.recentProxyDials()
	var lastErr error
	for attempt := 0; attempt < tunnelBuildAttempts; attempt++ {
		device, wgConf, node, err := m.buildTunnel(ctx, "")
		if err != nil {
			return nil, nil, nil, err // build/handshake errors are not transient here
		}
		strict := attempt < tunnelBuildAttempts-1
		pctx, cancel := context.WithTimeout(ctx, tunnelProbeTimeout)
		device.SetOnTransportDrop(func(_ string, _ error) { cancel() })
		err = probeTunnel(pctx, device, tunnelProbeAddr(wgConf), recentAddrs, strict)
		device.SetOnTransportDrop(nil)
		cancel()
		if err == nil && device.TransportDropped() {
			err = errors.New("transport dropped during probe")
		}
		if err == nil {
			return device, wgConf, node, nil
		}
		lastErr = err
		log.Printf("new tunnel failed data-path probe (attempt %d/%d): %v", attempt+1, tunnelBuildAttempts, err)
		device.Retire()
		device.Close()
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("tunnel probe failed")
	}
	return nil, nil, nil, lastErr
}

// recentProxyDials returns destinations users recently reached through the live
// proxy, for route-convergence probing of candidate tunnels. Empty when no
// proxy is running or nothing was dialed recently.
func (m *Manager) recentProxyDials() []string {
	m.mu.Lock()
	proxy := m.proxy
	m.mu.Unlock()
	if proxy == nil {
		return nil
	}
	return proxy.RecentDialAddrs(recentProbeAddrs)
}

// recentProbeAddrs is how many recently-dialed destinations a candidate tunnel
// is probed against; one answering suffices.
const recentProbeAddrs = 3

// tunnelProbeAddr picks an in-tunnel host:port to validate the data path against
// — the tunnel's DNS server on port 53, which every CorpLink node routes.
func tunnelProbeAddr(wgConf *corplink.WgConf) string {
	dns := strings.FieldsFunc(wgConf.DNS, func(r rune) bool { return r == ',' || r == ' ' })
	if len(dns) > 0 && strings.TrimSpace(dns[0]) != "" {
		return net.JoinHostPort(strings.TrimSpace(dns[0]), "53")
	}
	return "223.5.5.5:53"
}

const (
	tunnelBuildAttempts = 4
	// Window for one probeTunnel pass: DNS plus up to recentProbeAddrs
	// destinations at probeEachTimeout each.
	tunnelProbeTimeout = 12 * time.Second
)

// resetTunnelStatsLocked zeroes the per-tunnel sampling baselines. Caller holds m.mu.
func (m *Manager) resetTunnelStatsLocked() {
	m.lastRx, m.lastTx = 0, 0
	m.lastHandshake = 0
	m.wgTxBytes, m.wgRxBytes = 0, 0
	m.lastSampleTime = time.Now()
	m.appTxAt = time.Time{}
	m.appRxAt = time.Time{}
	m.dialAt = time.Time{}
	m.tunnelSince = time.Now()
}

// Disconnect tears down the primary tunnel and any cached secondary per-node
// tunnels, reporting disconnects, while keeping the always-on proxy listener
// bound so Bowel/Mihomo does not hit connection refused in StateLoggedIn.
func (m *Manager) Disconnect(ctx context.Context) error {
	m.mu.Lock()
	if m.state != StateConnected && m.state != StateConnecting {
		m.mu.Unlock()
		m.closeSecondaryTunnels(ctx, true)
		return nil
	}
	m.state = StateDisconnecting
	m.finishConnectingLocked()
	address := ""
	pubKey := ""
	if m.device != nil {
		address = m.curAddress
		pubKey = m.curPubKey
	}
	m.mu.Unlock()

	// best-effort disconnect report
	mode := routeModeReport(m.conf.RouteModeOrDefault())
	if address != "" {
		_ = m.client.ReportDeviceWithKey(ctx, pubKey, address, mode, true)
	}

	m.teardownTunnels(ctx, true)
	m.setState(StateLoggedIn, "")
	return nil
}

// Shutdown disconnects active VPN tunnels (reporting tunnel disconnect), closes
// the always-on proxy listener, and waits for background goroutines to exit.
// It intentionally does NOT call Logout() so container restarts (SIGTERM)
// preserve the user's saved CorpLink login session and cookies.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.bgMu.Lock()
	m.bgStopped = true
	m.bgMu.Unlock()
	if m.bgCancel != nil {
		m.bgCancel()
	}
	err := m.Disconnect(ctx)
	m.closeProxy()
	m.bgWG.Wait()
	return err
}

// spawnBG runs fn in a tracked goroutine unless Shutdown has begun.
func (m *Manager) spawnBG(fn func()) bool {
	m.bgMu.Lock()
	if m.bgStopped {
		m.bgMu.Unlock()
		return false
	}
	m.bgWG.Add(1)
	m.bgMu.Unlock()
	go func() {
		defer m.bgWG.Done()
		fn()
	}()
	return true
}

// teardownTunnels stops primary background loops, clears the primary tunnel
// from the always-on proxy (keeping the proxy listener bound), closes the
// primary WireGuard device, and closes all cached secondary per-node tunnels.
func (m *Manager) teardownTunnels(ctx context.Context, reportSecondary bool) {
	m.mu.Lock()
	cancel := m.cancelLoops
	proxy := m.proxy
	device := m.device
	m.device = nil
	m.cancelLoops = nil
	m.transportDropCh = nil
	m.connGen++
	m.since = time.Time{}
	m.txBps, m.rxBps = 0, 0
	m.lastHandshake = 0
	m.wgTxBytes, m.wgRxBytes = 0, 0
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if proxy != nil {
		proxy.SetTunnel(nil, nil)
	}
	if device != nil {
		device.SetOnTransportDrop(nil)
		device.Close()
	}
	m.closeSecondaryTunnels(ctx, reportSecondary)
}

// runSampler periodically samples tunnel byte counters to compute live rates.
func (m *Manager) runSampler(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sampleOnce()
		}
	}
}

func (m *Manager) sampleOnce() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device == nil {
		return
	}
	rx, tx := m.device.Transfer()
	now := time.Now()
	dt := now.Sub(m.lastSampleTime).Seconds()
	if dt > 0 {
		m.rxBps = float64(rx-m.lastRx) / dt
		m.txBps = float64(tx-m.lastTx) / dt
	}
	// Record when real (application-level) traffic last advanced, for the
	// fake-alive watchdog. These countingConn totals exclude WireGuard keepalive,
	// so an idle tunnel shows no outbound demand and is never falsely reconnected.
	if tx > m.lastTx {
		m.appTxAt = now
	}
	if rx > m.lastRx {
		m.appRxAt = now
	}
	m.lastRx, m.lastTx = rx, tx
	m.lastSampleTime = now
	m.dialAt = m.device.LastDialActivity()

	// refresh cached WireGuard peer stats so Traffic() never blocks on the
	// wg-go UAPI. Reads are cheap (one IpcGet per second). These wire-level
	// counters are for the UI only; the watchdog uses the app-level times above.
	ps := m.device.PeerStats()
	m.lastHandshake = ps.LastHandshakeSec
	m.wgTxBytes = ps.TxBytes
	m.wgRxBytes = ps.RxBytes
}

// runReporter periodically refreshes the device connection status with the
// selected node. Some CorpLink gateways expire node-side session state if the
// mobile client stops reporting after the initial connect, even though the
// WireGuard transport keepalive is still running.
func (m *Manager) runReporter(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	mode := routeModeReport(m.conf.RouteModeOrDefault())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Skip reporting while a tunnel rotation is in flight (avoids
			// sending the retiring session's pubkey while the new session is
			// handshaking) or when the current tunnel was already reported
			// recently on creation/refresh.
			if !m.refreshMu.TryLock() {
				continue
			}
			m.mu.Lock()
			addr := m.curAddress
			pubKey := m.curPubKey
			tunnelAge := time.Since(m.tunnelSince)
			connected := m.state == StateConnected && !m.tunnelSince.IsZero()
			m.mu.Unlock()
			if connected && tunnelAge >= 45*time.Second {
				if err := m.client.ReportDeviceWithKey(ctx, pubKey, addr, mode, false); err != nil {
					log.Printf("wireguard report failed: %v", err)
				}
			}
			m.refreshMu.Unlock()
		}
	}
}

// tunnelRefreshAfter is how long a freshly-established tunnel is used before the
// refresher proactively rotates it. Some Feilian gateways enforce a client
// "integrity heartbeat" (an encrypted per-few-seconds report the official client
// sends) and silently cut the data path ~60s after connect when they don't see
// it — the /vpn/report reply is {"code":1000,"action":"alert"}. We cannot forge
// that proprietary heartbeat, so instead we make-before-break: build a brand new
// tunnel (new session, fresh cutoff budget) and hot-swap the proxy onto it just
// before the old one is due to die, so proxied connections never see the gap.
// Kept safely under the observed ~60s cutoff while avoiding excessive rotation
// churn so HTTPS SPA bundles finish inside one session.
const (
	tunnelRefreshAfter     = 38 * time.Second
	tunnelRefreshMaxAge    = 50 * time.Second
	tunnelRefreshDeferStep = 1 * time.Second
	activeDownloadRxWindow = 2 * time.Second

	// rapidTransportDropAge is the tunnel survival threshold below which an
	// active TCP EOF counts as a rapid collision/flapping drop. Measuring the
	// tunnel's own lifetime (instead of wall-clock inter-drop spacing, which
	// includes our own backoff and build/probe time and would self-reset the
	// streak) ensures sustained ping-pong storms escalate backoff while an
	// external ~20s+ periodic cadence still resets cleanly.
	rapidTransportDropAge   = 12 * time.Second
	prematureDropWarnAge    = 30 * time.Second
	prematureDropWarnCount  = 3
	transportDropMaxBackoff = 20 * time.Second
	transportDropBuildRetry = 3 * time.Second
	transportDropMaxRetries = 2
)

// transportDropBackoff returns the base delay before refreshing after streak
// consecutive active TCP transport drops where the tunnel survived less than
// rapidTransportDropAge. The first rapid drop still refreshes immediately
// (subject only to minKickRefreshInterval); repeated rapid drops escalate so
// colliding clients cannot ping-pong /vpn/conn indefinitely.
func transportDropBackoff(streak int) time.Duration {
	switch {
	case streak <= 1:
		return 0
	case streak == 2:
		return 3 * time.Second
	case streak == 3:
		return 6 * time.Second
	case streak == 4:
		return 12 * time.Second
	default:
		return transportDropMaxBackoff
	}
}

// defaultDropJitter returns a uniform random offset in [0, d/4] to break
// lockstep synchronization when two clients back off after colliding.
func defaultDropJitter(d time.Duration) time.Duration {
	maxJitter := d / 4
	if maxJitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(maxJitter) + 1))
}

func (m *Manager) watchPrimaryTransportDrop(dev *corplink.NetstackDevice) {
	if dev == nil {
		return
	}
	dev.SetOnTransportDrop(func(endpoint string, err error) {
		m.onPrimaryTransportDrop(dev, endpoint, err)
	})
}

func (m *Manager) onPrimaryTransportDrop(dev *corplink.NetstackDevice, endpoint string, err error) {
	m.mu.Lock()
	isCurrent := m.state == StateConnected && m.device == dev
	ch := m.transportDropCh
	m.mu.Unlock()
	if !isCurrent || ch == nil {
		return
	}
	// Stop auto-redialing dead zombie TCP sockets on the dropped session right
	// away; refreshTunnelWithStatus re-enables reconnect only if building a
	// replacement tunnel fails.
	dev.SetReconnectAllowed(false)
	log.Printf("active tunnel transport dropped (%s: %v); requesting fast refresh", endpoint, err)
	select {
	case ch <- dev:
	default:
	}
}

func (m *Manager) isCurrentDevice(dev *corplink.NetstackDevice) bool {
	m.mu.Lock()
	ok := m.state == StateConnected && m.device != nil && m.device == dev
	m.mu.Unlock()
	return ok
}

func (m *Manager) currentTunnelAge() time.Duration {
	m.mu.Lock()
	since := m.tunnelSince
	m.mu.Unlock()
	if since.IsZero() {
		return 0
	}
	return time.Since(since)
}

// shouldDeferProactiveRefresh reports whether a periodic proactive rotation
// should be deferred by tunnelRefreshDeferStep because an active download is
// mid-stream (open proxied connections with inbound app bytes advancing within
// activeDownloadRxWindow) and the tunnel is still below tunnelRefreshMaxAge
// (safely ahead of the ~60s gateway cutoff).
func shouldDeferProactiveRefresh(activeConns int64, tunnelSince, appRxAt, now time.Time) bool {
	if activeConns <= 0 {
		return false
	}
	if tunnelSince.IsZero() || now.Sub(tunnelSince) >= tunnelRefreshMaxAge {
		return false
	}
	if appRxAt.IsZero() || now.Sub(appRxAt) > activeDownloadRxWindow {
		return false
	}
	return true
}

func (m *Manager) shouldDeferPeriodicRefresh(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != StateConnected || m.device == nil {
		return false
	}
	appRxAt := m.appRxAt
	rx, tx := m.device.Transfer()
	if rx > m.lastRx {
		appRxAt = now
	}
	activityAt := appRxAt
	// If the tunnel has already proven live (appRxAt is non-zero), also treat
	// recent outbound writes or fresh dials (e.g. an HTTPS TLS handshake
	// waiting for ServerHello) as active in-flight traffic so proactive rotation
	// waits for an idle gap instead of severing the handshake mid-flight.
	if !appRxAt.IsZero() {
		if tx > m.lastTx {
			activityAt = now
		} else if m.appTxAt.After(activityAt) {
			activityAt = m.appTxAt
		}
		if dialAt := m.device.LastDialActivity(); dialAt.After(activityAt) {
			activityAt = dialAt
		}
	}
	return shouldDeferProactiveRefresh(m.device.ActiveConns(), m.tunnelSince, activityAt, now)
}

// runRefresher proactively rotates the tunnel before the gateway's integrity
// cutoff. It builds a new tunnel out-of-band, atomically swaps the live proxy
// onto it, then retires the old device after a short drain so in-flight
// connections on it can finish. When an active download is mid-stream at 38s,
// periodic rotation defers in 2s steps up to 50s max age so bursts started near
// t=36s finish cleanly. Besides the periodic timer it also reacts immediately
// to kicks from the proxy (never deferred).
type refresherHooks struct {
	refresh        func(ctx context.Context, kicked bool) (refreshed bool, retryAfter time.Duration, err error)
	isCurrent      func(dev *corplink.NetstackDevice) bool
	tunnelAge      func() time.Duration
	shouldDefer    func(now time.Time) bool
	refreshAfter   time.Duration
	deferStep      time.Duration
	rapidDropAge   time.Duration
	dropBuildRetry time.Duration
	dropBackoff    func(streak int) time.Duration
	jitter         func(d time.Duration) time.Duration
	isLoggedOut    func(err error) bool
	onLoggedOut    func(err error)
}

func (m *Manager) runRefresher(ctx context.Context, dropCh <-chan *corplink.NetstackDevice) {
	m.mu.Lock()
	proxy := m.proxy
	m.mu.Unlock()
	var kick <-chan struct{}
	if proxy != nil {
		kick = proxy.RefreshKick()
	}

	runRefresherLoop(ctx, kick, dropCh, refresherHooks{
		refresh:        m.refreshTunnelWithStatus,
		isCurrent:      m.isCurrentDevice,
		tunnelAge:      m.currentTunnelAge,
		shouldDefer:    m.shouldDeferPeriodicRefresh,
		refreshAfter:   tunnelRefreshAfter,
		deferStep:      tunnelRefreshDeferStep,
		rapidDropAge:   rapidTransportDropAge,
		dropBuildRetry: transportDropBuildRetry,
		dropBackoff:    transportDropBackoff,
		jitter:         defaultDropJitter,
		isLoggedOut:    corplink.IsLoggedOut,
		onLoggedOut: func(err error) {
			m.handleLoggedOut(err.Error())
		},
	})
}

func runRefresherLoop(
	ctx context.Context,
	kick <-chan struct{},
	dropCh <-chan *corplink.NetstackDevice,
	h refresherHooks,
) {
	ticker := time.NewTicker(h.refreshAfter)
	defer ticker.Stop()

	var (
		pendingTimer        *time.Timer
		pendingC            <-chan time.Time
		pendingDev          *corplink.NetstackDevice
		pendingIsBackoff    bool
		rapidDropStreak     int
		prematureDropStreak int
		dropBuildRetries    int
	)

	clearPending := func() {
		if pendingTimer != nil {
			pendingTimer.Stop()
			pendingTimer = nil
		}
		pendingC = nil
		pendingDev = nil
		pendingIsBackoff = false
	}
	defer clearPending()

	schedulePending := func(dev *corplink.NetstackDevice, d time.Duration, isBackoff bool) {
		clearPending()
		if d <= 0 {
			d = time.Millisecond
		}
		pendingDev = dev
		pendingIsBackoff = isBackoff
		pendingTimer = time.NewTimer(d)
		pendingC = pendingTimer.C
	}

	handleFatalLoggedOut := func(err error) bool {
		if err == nil || h.isLoggedOut == nil || !h.isLoggedOut(err) {
			return false
		}
		clearPending()
		if h.onLoggedOut != nil {
			h.onLoggedOut(err)
		}
		return true
	}

	attemptDropRefresh := func(dev *corplink.NetstackDevice) bool {
		if !h.isCurrent(dev) {
			dropBuildRetries = 0
			return false
		}
		refreshed, retryAfter, err := h.refresh(ctx, true)
		if refreshed {
			dropBuildRetries = 0
			ticker.Reset(h.refreshAfter)
			return false
		}
		if err == nil && retryAfter > 0 {
			if h.isCurrent(dev) {
				schedulePending(dev, retryAfter, false)
			}
			return false
		}
		if err != nil {
			log.Printf("transport-drop tunnel refresh failed: %v", err)
			if handleFatalLoggedOut(err) {
				return true
			}
			if dropBuildRetries < transportDropMaxRetries && h.isCurrent(dev) {
				dropBuildRetries++
				schedulePending(dev, h.dropBuildRetry, false)
			}
		}
		return false
	}

	for {
		select {
		case <-ctx.Done():
			return
		case droppedDev := <-dropCh:
			if !h.isCurrent(droppedDev) {
				continue
			}
			clearPending()
			age := h.tunnelAge()
			if age < prematureDropWarnAge {
				prematureDropStreak++
				if prematureDropStreak >= prematureDropWarnCount {
					log.Printf("warning: active tunnel transport dropped prematurely %d times in a row (last age %s); another CorpLink client may be sharing this account/device_id",
						prematureDropStreak, age.Round(time.Second))
				}
			} else {
				prematureDropStreak = 0
			}
			if age < h.rapidDropAge {
				rapidDropStreak++
			} else {
				rapidDropStreak = 1
			}
			dropBuildRetries = 0
			if backoff := h.dropBackoff(rapidDropStreak); backoff > 0 {
				if h.jitter != nil {
					backoff += h.jitter(backoff)
				}
				log.Printf("warning: rapid transport drops (%d consecutive tunnels lived < %s, last age %s); backing off %s to avoid reconnect storm",
					rapidDropStreak, h.rapidDropAge, age.Round(time.Second), backoff.Round(100*time.Millisecond))
				schedulePending(droppedDev, backoff, true)
				continue
			}
			if attemptDropRefresh(droppedDev) {
				return
			}
		case <-pendingC:
			dev := pendingDev
			pendingTimer = nil
			pendingC = nil
			pendingDev = nil
			pendingIsBackoff = false
			if attemptDropRefresh(dev) {
				return
			}
		case <-kick:
			// Do not let proxy dial timeouts punch through an active storm
			// backoff for the same dropped device; pendingC will refresh as
			// soon as the backoff window elapses.
			if pendingIsBackoff && pendingDev != nil && h.isCurrent(pendingDev) {
				continue
			}
			refreshed, _, err := h.refresh(ctx, true)
			if err != nil {
				log.Printf("kicked tunnel refresh failed: %v", err)
				if handleFatalLoggedOut(err) {
					return
				}
			} else if refreshed {
				clearPending()
				dropBuildRetries = 0
				// A successful rotation restarts the proactive cadence.
				ticker.Reset(h.refreshAfter)
			}
		case <-ticker.C:
			if h.shouldDefer(time.Now()) {
				ticker.Reset(h.deferStep)
				continue
			}
			refreshed, _, err := h.refresh(ctx, false)
			if err != nil {
				log.Printf("tunnel refresh failed: %v", err)
				if handleFatalLoggedOut(err) {
					return
				}
			} else if refreshed {
				clearPending()
				dropBuildRetries = 0
				prematureDropStreak = 0
				rapidDropStreak = 0
			}
			ticker.Reset(h.refreshAfter)
		}
	}
}

// refreshTunnel builds a replacement tunnel and hot-swaps the proxy onto it
// without dropping the listener (make-before-break). The old device is closed
// after a short drain window. Calls are serialized and rate-limited so the timer
// and stall-detector paths don't build tunnels concurrently or thrash.
func (m *Manager) refreshTunnel(ctx context.Context) error {
	_, _, err := m.refreshTunnelWithStatus(ctx, false)
	return err
}

// refreshTunnelWithStatus is refreshTunnel with the kicked flag: kicked
// refreshes (a proxied request or active TCP EOF proved the tunnel dead) use a
// lower coalescing floor. When coalesced by the floor it reports refreshed=false
// and the remaining retryAfter duration so callers do not drop an active-EOF
// event or reset the periodic timer spuriously.
func (m *Manager) refreshTunnelWithStatus(ctx context.Context, kicked bool) (bool, time.Duration, error) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	m.mu.Lock()
	proxy := m.proxy
	oldDevice := m.device
	oldID := m.curID
	oldNode := m.curNode
	oldAddress := m.curAddress
	oldPubKey := m.curPubKey
	startConnGen := m.connGen
	sinceLast := time.Since(m.lastRefreshAt)
	if m.state != StateConnected || proxy == nil || oldDevice == nil {
		m.mu.Unlock()
		return false, 0, nil
	}
	m.mu.Unlock()

	// Coalesce refreshes that land right on top of each other (e.g. stall detector
	// firing just after the periodic timer). Kicked refreshes carry live proof the
	// current tunnel is dead (a request stalled or transport dropped), so they
	// get a lower floor and report retryAfter so transport drops are rescheduled.
	floor := minRefreshInterval
	if kicked {
		floor = minKickRefreshInterval
	}
	if sinceLast < floor {
		return false, floor - sinceLast, nil
	}

	// Hold new primary dials briefly while the replacement tunnel is being
	// built so requests arriving right as /vpn/conn tears down oldDevice's TCP
	// transport land directly on the new tunnel instead of dying mid-TLS
	// handshake. Cleared atomically by SetTunnel (or by defer on error).
	endRefresh := proxy.BeginRefresh()
	defer endRefresh()

	// Defense-in-depth for protocol=1 (TcpBind): prevent oldDevice from
	// auto-redialing on peer EOF while building/probing the replacement tunnel
	// so it can never ping-pong and kick newDevice off the gateway. Existing
	// open TCP sockets continue relaying unaffected; re-enabled on build error.
	oldDevice.SetReconnectAllowed(false)

	bctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	device, wgConf, node, err := m.buildLiveTunnel(bctx)
	if err != nil {
		if !corplink.IsLoggedOut(err) && !oldDevice.TransportDropped() {
			oldDevice.SetReconnectAllowed(true)
		}
		return false, 0, err
	}

	// Report the new session with its own ephemeral public key so the node marks it active.
	mode := routeModeReport(m.conf.RouteModeOrDefault())
	_ = m.client.ReportDeviceWithKey(bctx, wgConf.PublicKey, wgConf.Address, mode, false)

	// Guard against a transport EOF that landed in the narrow window between
	// probeTunnel returning and activation: never swap an already-dead tunnel
	// onto the live proxy (which would immediately fire a 0s-age drop).
	if device.TransportDropped() {
		device.Retire()
		device.Close()
		if !oldDevice.TransportDropped() {
			oldDevice.SetReconnectAllowed(true)
		}
		return false, 0, errors.New("candidate tunnel transport dropped before activation")
	}

	m.mu.Lock()
	// A manual disconnect/reconnect may have raced us; if so, abandon the new
	// tunnel rather than resurrect a torn-down connection.
	if m.state != StateConnected || m.connGen != startConnGen || m.proxy == nil {
		m.mu.Unlock()
		device.Retire()
		device.Close()
		return false, 0, nil
	}
	activeProxy := m.proxy
	m.device = device
	m.curID = node.ID
	m.curName = node.EnName
	m.curAddress = wgConf.Address
	m.curPubKey = wgConf.PublicKey
	m.curNode = *node
	m.resetTunnelStatsLocked()
	m.lastRefreshAt = time.Now()
	m.mu.Unlock()

	oldDevice.SetOnTransportDrop(nil)
	m.watchPrimaryTransportDrop(device)

	// Swap the proxy onto the new tunnel; new connections use it immediately.
	activeProxy.SetTunnel(device, device)

	// Unconditionally retire any secondary tunnel on this node without sending disconnect=true.
	m.retireSecondaryForPrimary(node.ID)

	log.Printf("tunnel refreshed: new session on %s (%s)", node.EnName, wgConf.Address)

	// Drain the old tunnel until connections dialed on it finish (a large asset
	// download can easily outlive a fixed grace), then close it. Capped so a
	// wedged connection can't leak devices.
	//
	// Do NOT send disconnect=true on same-node rotation (oldID == node.ID):
	// gateways that track sessions by device/account can tear down the active
	// replacement session when receiving type=101 on the same node. Only report
	// disconnect to the OLD node endpoint when rotating onto a different node.
	sameNode := oldID == 0 || oldID == node.ID
	if !m.spawnBG(func() {
		waitDrainedCtx(m.bgCtx, oldDevice, tunnelDrainAfter, tunnelDrainMax, time.Second)
		if !sameNode && oldAddress != "" && m.bgCtx.Err() == nil {
			rctx, rcancel := context.WithTimeout(m.bgCtx, 2*time.Second)
			_ = m.client.ReportDeviceForNodeWithKey(rctx, oldNode, oldPubKey, oldAddress, mode, true)
			rcancel()
		}
		oldDevice.Close()
	}) {
		oldDevice.Close()
	}
	return true, 0, nil
}

// tunnelDrainAfter is the minimum time the previous tunnel is kept alive after
// a refresh swap; beyond it the tunnel is held only while proxied connections
// remain open on it, up to tunnelDrainMax.
const tunnelDrainAfter = 10 * time.Second

// tunnelDrainMax caps how long a retiring tunnel can be held open by in-flight
// connections before it is closed regardless (bounds device leakage). Observed
// tunnel throughput can be as low as ~5KB/s, so a large SPA bundle (~500KB+)
// needs several minutes on one connection; 90s cut such downloads mid-stream
// (browser sees ERR_INCOMPLETE_CHUNKED_ENCODING and the page white-screens).
const tunnelDrainMax = 600 * time.Second

// connCounter is the slice of NetstackDevice the drain logic needs.
type connCounter interface{ ActiveConns() int64 }

// transportDeadWatcher is optionally implemented by devices backed by a TCP
// WireGuard transport: when a retired transport drops its last TCP socket with
// EOF, draining exits immediately instead of waiting out tunnelDrainAfter /
// tunnelDrainMax on a dead gateway session.
type transportDeadWatcher interface {
	TransportDead() bool
	TransportDeadCh() <-chan struct{}
}

// waitDrained blocks for at least min, then keeps waiting (polling every step)
// while dev still has open proxied connections, up to max total.
func waitDrained(dev connCounter, min, max, step time.Duration) {
	waitDrainedCtx(context.Background(), dev, min, max, step)
}

func waitDrainedCtx(ctx context.Context, dev connCounter, min, max, step time.Duration) {
	var deadCh <-chan struct{}
	if w, ok := dev.(transportDeadWatcher); ok {
		if w.TransportDead() {
			return
		}
		deadCh = w.TransportDeadCh()
	}

	deadline := time.Now().Add(max)
	minTimer := time.NewTimer(min)
	defer minTimer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-deadCh:
		return
	case <-minTimer.C:
	}
	if dev.ActiveConns() <= 0 || !time.Now().Before(deadline) {
		return
	}
	ticker := time.NewTicker(step)
	defer ticker.Stop()
	for dev.ActiveConns() > 0 && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-deadCh:
			return
		case <-ticker.C:
		}
	}
}

// minRefreshInterval coalesces refreshes triggered close together (periodic
// timer + stall detector) so we don't build tunnels back-to-back.
const minRefreshInterval = 8 * time.Second

// minKickRefreshInterval is the coalescing floor for proxy-kicked refreshes.
// A kick means a request is actively stalled on a proven-dead tunnel, so it
// only needs to guard against pathological thrash (kick landing right on the
// heels of a completed swap), not enforce the full periodic spacing.
const minKickRefreshInterval = 2 * time.Second

// runHandshakeWatch reconnects the tunnel when it detects the data path is dead.
// It uses two complementary signals, because CorpLink gateways can keep the
// WireGuard handshake alive while silently dropping every data packet:
//
//  1. Handshake stale: latest-handshake timestamp older than handshakeStaleAfter.
//     Catches a peer that has stopped responding entirely (TCP conn dropped,
//     gateway gone, NAT idle-timeout).
//
//  2. RX stall (fake-alive): we keep transmitting (wgTxBytes growing) but have
//     received nothing (wgRxBytes flat) for longer than rxStallAfter. This is
//     the signature of a gateway that answers handshakes yet drops data, which a
//     handshake-only check can never see. An idle tunnel with no outbound demand
//     is left alone.
//
// Stats come from runSampler's per-second PeerStats() cache, so this loop never
// hits the wg-go UAPI itself.
func (m *Manager) runHandshakeWatch(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			dev := m.device
			if dev == nil {
				m.mu.Unlock()
				return
			}
			last := m.lastHandshake
			appTxAt := m.appTxAt
			appRxAt := m.appRxAt
			dialAt := m.dialAt
			// Measure grace windows from when the CURRENT tunnel became live (last
			// refresh swap), not the watchdog's own start, so a freshly rotated
			// tunnel isn't condemned for the previous one's silence.
			startedAt := m.tunnelSince
			m.mu.Unlock()

			now := time.Now()
			log.Printf("handshake watch: last_handshake=%d app_tx_ago=%s app_rx_ago=%s dial_ago=%s",
				last, ageString(appTxAt, now), ageString(appRxAt, now), ageString(dialAt, now))

			reason := reconnectReason(reconnectInputs{
				lastHandshake: last,
				startedAt:     startedAt,
				appTxAt:       appTxAt,
				appRxAt:       appRxAt,
				dialAt:        dialAt,
				now:           now,
			})
			if reason != "" {
				// Prefer a graceful make-before-break refresh over a hard teardown:
				// build+validate a new tunnel and hot-swap onto it so existing
				// connections aren't dropped. Fall back to a full reconnect only if
				// the refresh itself fails (e.g. can't build a live tunnel at all).
				log.Printf("tunnel stall detected (%s); refreshing", reason)
				if err := m.refreshTunnel(ctx); err != nil {
					log.Printf("stall refresh failed (%v); hard reconnect", err)
					go m.reconnect()
					return
				}
				// keep watching on the same loop; the swapped tunnel reset tunnelSince.
			}
		}
	}
}

// reconnectInputs bundles the state a reconnect decision is made from.
type reconnectInputs struct {
	lastHandshake int64     // unix seconds, 0 if never
	startedAt     time.Time // tunnel start, for the never-handshaked grace window
	appTxAt       time.Time // last time real outbound app bytes were sent; zero if never
	appRxAt       time.Time // last time real inbound app bytes arrived; zero if never
	dialAt        time.Time // last dial attempt through the tunnel (success or fail); zero if never
	now           time.Time
}

// reconnectReason returns a non-empty reason string when the tunnel should be
// torn down and re-established, or "" when it looks healthy. Extracted from the
// watchdog loop so the decision is unit-testable.
func reconnectReason(in reconnectInputs) string {
	// Signal 1: handshake stale. A handshake older than handshakeStaleAfter (or a
	// never-completed one past the same grace window) means the peer has stopped
	// responding entirely.
	if in.lastHandshake == 0 {
		if in.now.Sub(in.startedAt) > handshakeStaleAfter {
			return fmt.Sprintf("no handshake within %s of tunnel start", handshakeStaleAfter)
		}
		// fall through: a never-handshaked tunnel that is already failing dials
		// shouldn't have to wait the full grace window (see signal 2).
	} else if handshakeAge := in.now.Sub(time.Unix(in.lastHandshake, 0)); handshakeAge > handshakeStaleAfter {
		return fmt.Sprintf("handshake stale (age %s > %s)", handshakeAge, handshakeStaleAfter)
	}

	// Signal 2: dead under load. There is recent outbound demand — real bytes
	// went out (appTxAt) OR the proxy attempted a dial (dialAt, which times out
	// on a dead tunnel and never becomes countingConn bytes) — yet no real
	// inbound bytes have arrived for rxStallAfter. This catches a gateway that
	// keeps answering WireGuard handshakes while silently dropping all data
	// (session revoked / fake-alive), including the hard case where every dial
	// times out. WireGuard keepalive touches none of these app-level signals, so
	// a truly idle tunnel (no recent demand) is never torn down here.
	recentDemand := within(in.appTxAt, in.now, rxStallAfter) || within(in.dialAt, in.now, rxStallAfter)
	if recentDemand {
		// How long inbound has been silent. For a tunnel that never received any
		// app bytes, measure from its start so a healthy just-connected tunnel
		// with an in-flight first request isn't torn down before it can reply.
		inboundSilent := in.now.Sub(in.startedAt)
		if !in.appRxAt.IsZero() {
			inboundSilent = in.now.Sub(in.appRxAt)
		}
		if inboundSilent > rxStallAfter {
			return fmt.Sprintf("dead under load - outbound demand but no inbound for %s", inboundSilent)
		}
	}
	return ""
}

// within reports whether t is non-zero and less than d ago relative to now.
func within(t, now time.Time, d time.Duration) bool {
	return !t.IsZero() && now.Sub(t) < d
}

// ageString renders a duration-since in a compact form for log lines, tolerating
// the zero value (never observed).
func ageString(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Round(time.Second).String()
}

// reconnect tears down the current tunnel and re-establishes it in place,
// preserving the selected node. It is triggered by the handshake watchdog when
// the tunnel goes stale. OTP is left empty: accounts with no 2FA reconnect
// cleanly and accounts with a stored TOTP secret regenerate codes automatically;
// only manual-OTP accounts fall back to needing a user-initiated reconnect.
func (m *Manager) reconnect() {
	m.mu.Lock()
	if m.state != StateConnected {
		// a manual disconnect/reconnect raced us; let it win.
		m.mu.Unlock()
		return
	}
	m.beginConnectingLocked()
	m.mu.Unlock()

	log.Printf("wireguard handshake stale; reconnecting tunnel")
	m.teardownTunnels(context.Background(), false)

	// Retry transient failures: the control API often hiccups (EOF, timeout)
	// exactly when the data path is churning, and giving up on the first
	// failure drops the proxy listener — a total outage until the user
	// manually reconnects. Only a logged-out session is fatal.
	err := retryReconnect(m.bgCtx, reconnectAttempts, reconnectRetryDelay,
		func() error {
			ctx, cancel := context.WithTimeout(m.bgCtx, 30*time.Second)
			defer cancel()
			return m.connectReal(ctx, "")
		},
		corplink.IsLoggedOut,
	)
	if err != nil {
		log.Printf("wireguard reconnect failed: %v", err)
		if corplink.IsLoggedOut(err) {
			m.handleLoggedOut(err.Error())
			return
		}
		m.setState(StateLoggedIn, "reconnect failed: "+err.Error())
		m.teardownTunnels(context.Background(), false)
	}
}

const (
	reconnectAttempts   = 5
	reconnectRetryDelay = 5 * time.Second
)

// retryReconnect runs connect up to attempts times, sleeping delay between
// failures, stopping early on success, context cancellation, or a fatal error.
func retryReconnect(ctx context.Context, attempts int, delay time.Duration, connect func() error, fatal func(error) bool) error {
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(delay):
			}
		}
		lastErr = connect()
		if lastErr == nil {
			return nil
		}
		if fatal(lastErr) {
			return lastErr
		}
		log.Printf("reconnect attempt %d/%d failed: %v", i+1, attempts, lastErr)
	}
	return lastErr
}

func routeModeReport(mode string) string {
	if mode == corplink.RouteModeSplit {
		return "Split"
	}
	return "Full"
}

func isTpsPlatform(platform string) bool {
	return platform == corplink.PlatformLark || platform == corplink.PlatformOIDC
}

var _ = isTpsPlatform // reserved: SSO logins skip the OTP prompt entirely

// looksLikeOTPError reports whether a FetchPeerInfo failure is the server
// asking for a 2FA code, as opposed to any other error. Matching is loose
// because the upstream API returns localized/varied messages.
func looksLikeOTPError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{"otp", "2fa", "two-factor", "two factor", "verif", "动态码", "验证码", "二次"} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}
