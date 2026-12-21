package vpnmgr

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"corplink-web/internal/corplink"
)

// Compile-time check that *Manager satisfies MixedProxy's per-node router.
var _ corplink.NodeRouter = (*Manager)(nil)

// Per-node secondary tunnel cache knobs. Package-level vars so unit tests can
// shrink them cleanly.
var (
	// nodeTunnelIdleTTL bounds how long an idle secondary per-node tunnel stays
	// warm in cache before the janitor closes it and frees the gateway session.
	nodeTunnelIdleTTL = 90 * time.Second

	// nodeTunnelRefreshAfter rotates an actively-used secondary tunnel safely
	// before Feilian's ~60s gateway data-plane cutoff without excessive churn.
	nodeTunnelRefreshAfter = 38 * time.Second

	// nodeTunnelActiveWindow marks a secondary tunnel as "actively used" if it
	// served a dial/lookup within this window (eligible for proactive refresh).
	nodeTunnelActiveWindow = 55 * time.Second

	// nodePoolSweepInterval is how often the secondary pool janitor checks for
	// idle expirations and active refreshes.
	nodePoolSweepInterval = 5 * time.Second

	// secondaryDialTimeout bounds a single dial/DNS attempt on a warm secondary
	// tunnel so a silently-cut gateway session fails fast and triggers eviction.
	secondaryDialTimeout = 8 * time.Second

	// minSecondaryEvictAge prevents thrashing /vpn/conn when a freshly-built
	// tunnel fails to reach a genuinely unreachable destination.
	minSecondaryEvictAge = 5 * time.Second

	// secondaryBuildTimeout caps building a secondary tunnel (including waiting
	// behind handshakeMu when multiple nodes probe concurrently).
	secondaryBuildTimeout = 30 * time.Second

	// secondaryDrainAfter / secondaryDrainMax bound graceful drain of a retired
	// secondary device after proactive refresh.
	secondaryDrainAfter = 5 * time.Second
	secondaryDrainMax   = 120 * time.Second

	secondaryProbeAttempts = 2
	secondaryProbeTimeout  = 4 * time.Second
)

// nodeTunnelDev is the slice of *corplink.NetstackDevice used by the per-node
// router and pool, abstracted so unit tests can verify dispatch/serialization
// without opening real WireGuard sockets.
type nodeTunnelDev interface {
	corplink.Dialer
	corplink.Resolver
	ActiveConns() int64
	Close()
}

type reconnectController interface {
	SetReconnectAllowed(allowed bool)
}

func setDevReconnectAllowed(dev nodeTunnelDev, allowed bool) {
	if rc, ok := dev.(reconnectController); ok {
		rc.SetReconnectAllowed(allowed)
	}
}

type transportDropWatcher interface {
	SetOnTransportDrop(fn func(endpoint string, err error))
}

func setDevTransportDrop(dev nodeTunnelDev, fn func(endpoint string, err error)) {
	if w, ok := dev.(transportDropWatcher); ok {
		w.SetOnTransportDrop(fn)
	}
}

type nodeTunnelEntry struct {
	nodeID     int
	node       corplink.VPNInfo
	dev        nodeTunnelDev
	address    string
	pubKey     string
	createdAt  time.Time
	lastUsed   time.Time
	refreshing bool
}

type nodeTunnelFlight struct {
	done chan struct{}
	dev  nodeTunnelDev
	err  error
}

type autoConnectFlight struct {
	done chan struct{}
	err  error
}

// IsPrimaryNode reports whether nodeID is currently served by the primary hot
// tunnel (nodeID == 0, or nodeID matching the connected primary node). Used by
// MixedProxy so named primary nodes (e.g. "corplink-node-2840") share the 8s
// primary hot path, RefreshKick, recentDial tracking, and primary DNS cache.
func (m *Manager) IsPrimaryNode(nodeID int) bool {
	if nodeID == 0 {
		return true
	}
	m.mu.Lock()
	isPrimary := m.state == StateConnected && m.curID != 0 && nodeID == m.curID
	m.mu.Unlock()
	return isPrimary
}

// DialForNode dials network/addr through the primary hot tunnel (when nodeID is
// 0 or matches the currently connected primary node) or through an idle-cached,
// handshake-serialized per-node tunnel for any other CorpLink node ID.
func (m *Manager) DialForNode(ctx context.Context, nodeID int, network, addr string) (net.Conn, error) {
	dev, isSecondary, err := m.resolveTunnelForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if !isSecondary {
		if marker, ok := dev.(interface{ MarkDialActivity() }); ok {
			marker.MarkDialActivity()
		}
		return dev.DialContext(ctx, network, addr)
	}

	dctx, cancel := context.WithTimeout(ctx, secondaryDialTimeout)
	defer cancel()
	conn, err := dev.DialContext(dctx, network, addr)
	if err != nil {
		m.maybeEvictStaleSecondary(nodeID, dev, err)
		return nil, err
	}
	m.touchSecondary(nodeID, dev)
	return conn, nil
}

// LookupHostForNode resolves host via in-tunnel VPNDNS for the requested node
// (0 or primary curID -> primary hot tunnel; other IDs -> per-node tunnel).
func (m *Manager) LookupHostForNode(ctx context.Context, nodeID int, host string) ([]string, error) {
	dev, isSecondary, err := m.resolveTunnelForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if !isSecondary {
		if marker, ok := dev.(interface{ MarkDialActivity() }); ok {
			marker.MarkDialActivity()
		}
		return dev.LookupHost(ctx, host)
	}

	dctx, cancel := context.WithTimeout(ctx, secondaryDialTimeout)
	defer cancel()
	addrs, err := dev.LookupHost(dctx, host)
	if err != nil {
		m.maybeEvictStaleSecondary(nodeID, dev, err)
		return nil, err
	}
	m.touchSecondary(nodeID, dev)
	return addrs, nil
}

func (m *Manager) primaryDeviceLocked() nodeTunnelDev {
	if m.primaryOverride != nil {
		return m.primaryOverride
	}
	if m.device != nil {
		return m.device
	}
	return nil
}

func (m *Manager) primaryOwnerForNode(nodeID int) (nodeTunnelDev, bool) {
	if nodeID == 0 {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateConnected && m.curID == nodeID {
		if dev := m.primaryDeviceLocked(); dev != nil {
			return dev, true
		}
	}
	return nil, false
}

func (m *Manager) resolveTunnelForNode(ctx context.Context, nodeID int) (nodeTunnelDev, bool, error) {
	for {
		m.mu.Lock()
		st := m.state
		curID := m.curID
		primary := m.primaryDeviceLocked()
		connDone := m.connectDone
		m.mu.Unlock()

		if st == StateLoggedOut {
			return nil, false, errors.New("corplink not logged in")
		}
		if st == StateDisconnecting {
			return nil, false, errors.New("corplink disconnecting")
		}

		// Connected primary always owns nodeID == 0 and nodeID == curID.
		if st == StateConnected && primary != nil && (nodeID == 0 || nodeID == curID) {
			return primary, false, nil
		}

		// If a primary Connect/reconnect is already in flight, wait for it to
		// settle before starting any secondary build — it may be connecting to
		// this exact nodeID, and a parallel session would collide on the gateway.
		if st == StateConnecting && connDone != nil {
			select {
			case <-connDone:
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}

		// When not yet connected (StateLoggedIn), bring up primary on-demand
		// (using nodeID when specified) instead of creating an orphan secondary
		// tunnel while primary is disconnected.
		if st != StateConnected || primary == nil {
			dev, err := m.ensurePrimaryTunnel(ctx, nodeID)
			if err != nil {
				return nil, false, err
			}
			m.mu.Lock()
			connectedID := m.curID
			curPrimary := m.primaryDeviceLocked()
			connected := m.state == StateConnected && curPrimary != nil
			m.mu.Unlock()
			if connected && (nodeID == 0 || nodeID == connectedID) {
				return curPrimary, false, nil
			}
			if nodeID == 0 {
				return dev, false, nil
			}
			// Primary connected onto a different node while we waited; loop to
			// acquire a secondary tunnel for nodeID cleanly.
			continue
		}

		// Connected primary owns curID != nodeID: serve via per-node secondary pool.
		dev, err := m.getOrBuildNodeTunnel(ctx, nodeID)
		if err != nil {
			return nil, false, err
		}
		if primaryDev, ok := m.primaryOwnerForNode(nodeID); ok && primaryDev == dev {
			return dev, false, nil
		}
		return dev, true, nil
	}
}

// ensurePrimaryTunnel triggers a serialized on-demand primary Connect when a
// proxied request arrives while StateLoggedIn (and no interactive OTP is
// required). Concurrent callers share the same in-flight Connect attempt.
func (m *Manager) ensurePrimaryTunnel(ctx context.Context, preferredNodeID int) (nodeTunnelDev, error) {
	for {
		m.mu.Lock()
		if m.state == StateConnected {
			if dev := m.primaryDeviceLocked(); dev != nil {
				m.mu.Unlock()
				return dev, nil
			}
		}
		if m.state == StateLoggedOut {
			m.mu.Unlock()
			return nil, errors.New("corplink not logged in")
		}
		if m.state == StateDisconnecting {
			m.mu.Unlock()
			return nil, errors.New("corplink disconnecting")
		}
		connDone := m.connectDone
		connecting := m.state == StateConnecting && connDone != nil
		m.mu.Unlock()

		if connecting {
			select {
			case <-connDone:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		m.autoConnMu.Lock()
		// Re-check after acquiring autoConnMu in case a previous connect just settled.
		m.mu.Lock()
		if m.state == StateConnected {
			if dev := m.primaryDeviceLocked(); dev != nil {
				m.mu.Unlock()
				m.autoConnMu.Unlock()
				return dev, nil
			}
		}
		if m.state == StateConnecting && m.connectDone != nil && m.autoConnFlight == nil {
			cd := m.connectDone
			m.mu.Unlock()
			m.autoConnMu.Unlock()
			select {
			case <-cd:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		m.mu.Unlock()

		flight := m.autoConnFlight
		if flight == nil {
			flight = &autoConnectFlight{done: make(chan struct{})}
			m.autoConnFlight = flight
			reqNodeID := preferredNodeID
			if !m.spawnBG(func() {
				bctx, cancel := context.WithTimeout(m.bgCtx, secondaryBuildTimeout)
				defer cancel()
				var err error
				if m.autoConnectFn != nil {
					err = m.autoConnectFn(bctx, reqNodeID)
				} else {
					err = m.Connect(bctx, reqNodeID, "")
				}
				flight.err = err
				m.autoConnMu.Lock()
				if m.autoConnFlight == flight {
					m.autoConnFlight = nil
				}
				close(flight.done)
				m.autoConnMu.Unlock()
			}) {
				m.autoConnFlight = nil
				flight.err = errors.New("corplink shutting down")
				close(flight.done)
			}
		}
		m.autoConnMu.Unlock()

		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, flight.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}

		m.mu.Lock()
		dev := m.primaryDeviceLocked()
		st := m.state
		m.mu.Unlock()
		if st != StateConnected || dev == nil {
			return nil, errors.New("primary tunnel unavailable after auto-connect")
		}
		return dev, nil
	}
}

// getOrBuildNodeTunnel returns a warm cached tunnel for nodeID or performs a
// deduplicated singleflight build.
func (m *Manager) getOrBuildNodeTunnel(ctx context.Context, nodeID int) (nodeTunnelDev, error) {
	if primary, ok := m.primaryOwnerForNode(nodeID); ok {
		return primary, nil
	}

	now := time.Now()
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok {
		entry.lastUsed = now
		dev := entry.dev
		m.nodePoolMu.Unlock()
		return dev, nil
	}
	flight := m.nodeFlights[nodeID]
	if flight == nil {
		flight = &nodeTunnelFlight{done: make(chan struct{})}
		m.nodeFlights[nodeID] = flight
		m.ensureJanitorLocked()
		if !m.spawnBG(func() { m.runSecondaryBuild(nodeID, flight) }) {
			delete(m.nodeFlights, nodeID)
			flight.err = errors.New("corplink shutting down")
			close(flight.done)
		}
	}
	m.nodePoolMu.Unlock()

	select {
	case <-flight.done:
		if flight.err != nil {
			return nil, flight.err
		}
		return flight.dev, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) runSecondaryBuild(nodeID int, flight *nodeTunnelFlight) {
	// Check primary ownership before dialing so a racing primary Connect never
	// spawns a duplicate session on the same nodeID.
	if primary, ok := m.primaryOwnerForNode(nodeID); ok {
		m.nodePoolMu.Lock()
		delete(m.nodeFlights, nodeID)
		flight.dev = primary
		close(flight.done)
		m.nodePoolMu.Unlock()
		return
	}

	bctx, cancel := context.WithTimeout(m.bgCtx, secondaryBuildTimeout)
	defer cancel()

	dev, node, addr, pubKey, err := m.buildSecondary(bctx, nodeID)

	m.mu.Lock()
	st := m.state
	curID := m.curID
	primary := m.primaryDeviceLocked()
	m.mu.Unlock()

	m.nodePoolMu.Lock()
	delete(m.nodeFlights, nodeID)
	if err != nil {
		flight.err = err
		close(flight.done)
		m.nodePoolMu.Unlock()
		return
	}
	// Re-check primary ownership before caching: if primary connected to nodeID
	// while we were building, reuse primary and close dev WITHOUT sending
	// disconnect=true.
	if st == StateConnected && curID == nodeID && primary != nil {
		flight.dev = primary
		close(flight.done)
		m.nodePoolMu.Unlock()
		setDevReconnectAllowed(dev, false)
		dev.Close()
		return
	}
	if m.bgCtx.Err() != nil || st == StateLoggedOut || st == StateDisconnecting {
		flight.err = errors.New("corplink disconnected")
		close(flight.done)
		m.nodePoolMu.Unlock()
		setDevReconnectAllowed(dev, false)
		dev.Close()
		return
	}
	now := time.Now()
	// Replace any stale entry if somehow present.
	var old *nodeTunnelEntry
	if prev, ok := m.nodeTunnels[nodeID]; ok {
		old = prev
	}
	m.nodeTunnels[nodeID] = &nodeTunnelEntry{
		nodeID:    nodeID,
		node:      node,
		dev:       dev,
		address:   addr,
		pubKey:    pubKey,
		createdAt: now,
		lastUsed:  now,
	}
	flight.dev = dev
	close(flight.done)
	m.nodePoolMu.Unlock()

	m.watchSecondaryTransportDrop(nodeID, dev)
	if old != nil {
		setDevTransportDrop(old.dev, nil)
		setDevReconnectAllowed(old.dev, false)
		old.dev.Close()
	}
}

func (m *Manager) watchSecondaryTransportDrop(nodeID int, dev nodeTunnelDev) {
	setDevTransportDrop(dev, func(endpoint string, err error) {
		m.evictDroppedSecondary(nodeID, dev, endpoint, err)
	})
}

func (m *Manager) evictDroppedSecondary(nodeID int, dev nodeTunnelDev, endpoint string, err error) {
	var evicted *nodeTunnelEntry
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok && entry.dev == dev {
		evicted = entry
		delete(m.nodeTunnels, nodeID)
	}
	m.nodePoolMu.Unlock()

	if evicted != nil {
		log.Printf("evicting secondary tunnel for node %d after transport drop (%s: %v)", nodeID, endpoint, err)
		setDevTransportDrop(evicted.dev, nil)
		setDevReconnectAllowed(evicted.dev, false)
		if !m.spawnBG(func() {
			evicted.dev.Close()
		}) {
			evicted.dev.Close()
		}
	}
}

func (m *Manager) buildSecondary(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, string, error) {
	if m.buildSecondaryFn != nil {
		dev, node, addr, err := m.buildSecondaryFn(ctx, nodeID)
		return dev, node, addr, "", err
	}
	return m.buildLiveSecondaryTunnel(ctx, nodeID)
}

func (m *Manager) buildLiveSecondaryTunnel(ctx context.Context, nodeID int) (nodeTunnelDev, corplink.VPNInfo, string, string, error) {
	var lastErr error
	for attempt := 0; attempt < secondaryProbeAttempts; attempt++ {
		device, wgConf, node, err := m.buildTunnelForNode(ctx, nodeID, "")
		if err != nil {
			return nil, corplink.VPNInfo{}, "", "", err
		}
		probeAddr := tunnelProbeAddr(wgConf)
		pctx, cancel := context.WithTimeout(ctx, secondaryProbeTimeout)
		perr := device.Probe(pctx, probeAddr)
		cancel()
		if perr == nil || attempt == secondaryProbeAttempts-1 {
			if perr != nil {
				log.Printf("secondary node %d data-path probe warning: %v (continuing)", nodeID, perr)
			}
			mode := routeModeReport(m.conf.RouteModeOrDefault())
			_ = m.reportSecondary(ctx, *node, wgConf.PublicKey, wgConf.Address, mode, false)
			return device, *node, wgConf.Address, wgConf.PublicKey, nil
		}
		lastErr = perr
		log.Printf("secondary node %d failed data-path probe (attempt %d/%d): %v", nodeID, attempt+1, secondaryProbeAttempts, perr)
		device.Retire()
		device.Close()
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("secondary node %d probe failed", nodeID)
	}
	return nil, corplink.VPNInfo{}, "", "", lastErr
}

func (m *Manager) reportSecondary(ctx context.Context, node corplink.VPNInfo, pubKey, address, mode string, disconnect bool) error {
	if m.reportSecondaryFn != nil {
		return m.reportSecondaryFn(ctx, node, address, mode, disconnect)
	}
	return m.client.ReportDeviceForNodeWithKey(ctx, node, pubKey, address, mode, disconnect)
}

func (m *Manager) touchSecondary(nodeID int, dev nodeTunnelDev) {
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok && entry.dev == dev {
		entry.lastUsed = time.Now()
	}
	m.nodePoolMu.Unlock()
}

// maybeEvictStaleSecondary removes a cached secondary tunnel when it suffers a
// retryable timeout/abort after minSecondaryEvictAge (the signature of a
// gateway data-plane cutoff), so the next retry builds a fresh session. Does
// NOT send disconnect=true because the caller's retry immediately creates a
// replacement session on the same node.
func (m *Manager) maybeEvictStaleSecondary(nodeID int, dev nodeTunnelDev, err error) {
	if !isSecondaryRetryableErr(err) {
		return
	}
	var evicted *nodeTunnelEntry
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok && entry.dev == dev && time.Since(entry.createdAt) >= minSecondaryEvictAge {
		evicted = entry
		delete(m.nodeTunnels, nodeID)
	}
	m.nodePoolMu.Unlock()

	if evicted != nil {
		log.Printf("evicting stale secondary tunnel for node %d after dial error: %v", nodeID, err)
		setDevTransportDrop(evicted.dev, nil)
		setDevReconnectAllowed(evicted.dev, false)
		drainAfter, drainMax := secondaryDrainAfter, secondaryDrainMax
		if !m.spawnBG(func() {
			waitDrainedCtx(m.bgCtx, evicted.dev, drainAfter, drainMax, time.Second)
			evicted.dev.Close()
		}) {
			evicted.dev.Close()
		}
	}
}

func isSecondaryRetryableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsTimeout {
		return true
	}
	return strings.Contains(err.Error(), "operation aborted")
}

// retireSecondaryForPrimary unconditionally removes any cached secondary tunnel
// for nodeID (even if ActiveConns() > 0), stops TCP auto-redial immediately,
// and drains/closes it WITHOUT sending disconnect=true (since primary owns
// nodeID and must not be kicked off the gateway).
func (m *Manager) retireSecondaryForPrimary(nodeID int) {
	if nodeID == 0 {
		return
	}
	var retired *nodeTunnelEntry
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok {
		retired = entry
		delete(m.nodeTunnels, nodeID)
	}
	m.nodePoolMu.Unlock()

	if retired == nil {
		return
	}
	setDevTransportDrop(retired.dev, nil)
	setDevReconnectAllowed(retired.dev, false)
	if retired.dev.ActiveConns() == 0 {
		retired.dev.Close()
		return
	}
	drainAfter, drainMax := secondaryDrainAfter, secondaryDrainMax
	if !m.spawnBG(func() {
		waitDrainedCtx(m.bgCtx, retired.dev, drainAfter, drainMax, time.Second)
		retired.dev.Close()
	}) {
		retired.dev.Close()
	}
}

// ensureJanitorLocked starts the single per-pool janitor goroutine once.
// Caller must hold m.nodePoolMu.
func (m *Manager) ensureJanitorLocked() {
	if m.janitorStarted {
		return
	}
	sweepInterval := nodePoolSweepInterval
	if m.spawnBG(func() { m.runNodePoolJanitor(m.bgCtx, sweepInterval) }) {
		m.janitorStarted = true
	}
}

func (m *Manager) runNodePoolJanitor(ctx context.Context, sweepInterval time.Duration) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sweepNodePool(ctx)
		}
	}
}

func (m *Manager) sweepNodePool(ctx context.Context) {
	m.mu.Lock()
	primaryID := 0
	if m.state == StateConnected {
		primaryID = m.curID
	}
	m.mu.Unlock()

	now := time.Now()
	var toEvict []*nodeTunnelEntry
	var toRetirePrimary []*nodeTunnelEntry
	var toRefresh []int

	m.nodePoolMu.Lock()
	for id, entry := range m.nodeTunnels {
		// Unconditionally remove any secondary entry matching the active
		// primary node — never refresh it, and close without disconnect=true.
		if primaryID != 0 && id == primaryID {
			toRetirePrimary = append(toRetirePrimary, entry)
			delete(m.nodeTunnels, id)
			continue
		}
		if now.Sub(entry.lastUsed) > nodeTunnelIdleTTL && entry.dev.ActiveConns() == 0 {
			toEvict = append(toEvict, entry)
			delete(m.nodeTunnels, id)
			continue
		}
		if !entry.refreshing &&
			now.Sub(entry.createdAt) >= nodeTunnelRefreshAfter &&
			(now.Sub(entry.lastUsed) <= nodeTunnelActiveWindow || entry.dev.ActiveConns() > 0) {
			entry.refreshing = true
			toRefresh = append(toRefresh, id)
		}
	}
	m.nodePoolMu.Unlock()

	for _, e := range toRetirePrimary {
		setDevReconnectAllowed(e.dev, false)
		if e.dev.ActiveConns() == 0 {
			e.dev.Close()
			continue
		}
		ent := e
		drainAfter, drainMax := secondaryDrainAfter, secondaryDrainMax
		if !m.spawnBG(func() {
			waitDrainedCtx(m.bgCtx, ent.dev, drainAfter, drainMax, time.Second)
			ent.dev.Close()
		}) {
			ent.dev.Close()
		}
	}

	mode := routeModeReport(m.conf.RouteModeOrDefault())
	for _, e := range toEvict {
		log.Printf("expiring idle secondary tunnel for node %d", e.nodeID)
		setDevReconnectAllowed(e.dev, false)
		if e.address != "" && ctx.Err() == nil {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = m.reportSecondary(rctx, e.node, e.pubKey, e.address, mode, true)
			cancel()
		}
		e.dev.Close()
	}

	for _, nid := range toRefresh {
		id := nid
		if !m.spawnBG(func() { m.refreshSecondaryNode(ctx, id) }) {
			m.nodePoolMu.Lock()
			if e, ok := m.nodeTunnels[id]; ok {
				e.refreshing = false
			}
			m.nodePoolMu.Unlock()
		}
	}
}

func (m *Manager) refreshSecondaryNode(ctx context.Context, nodeID int) {
	// If primary now owns nodeID, retire without refreshing or disconnect=true.
	if _, ownedByPrimary := m.primaryOwnerForNode(nodeID); ownedByPrimary {
		m.retireSecondaryForPrimary(nodeID)
		return
	}

	// Defense-in-depth for protocol=1: disable TCP auto-redial on the current
	// secondary device while building its replacement (re-enabled if build fails).
	var curDev nodeTunnelDev
	m.nodePoolMu.Lock()
	if entry, ok := m.nodeTunnels[nodeID]; ok {
		curDev = entry.dev
	}
	m.nodePoolMu.Unlock()
	if curDev != nil {
		setDevReconnectAllowed(curDev, false)
	}

	bctx, cancel := context.WithTimeout(ctx, secondaryBuildTimeout)
	defer cancel()

	newDev, newNode, newAddr, newPubKey, err := m.buildSecondary(bctx, nodeID)

	if _, ownedByPrimary := m.primaryOwnerForNode(nodeID); ownedByPrimary {
		if newDev != nil {
			setDevReconnectAllowed(newDev, false)
			newDev.Close()
		}
		m.retireSecondaryForPrimary(nodeID)
		return
	}

	var oldDev nodeTunnelDev
	m.nodePoolMu.Lock()
	entry, ok := m.nodeTunnels[nodeID]
	if !ok || ctx.Err() != nil {
		m.nodePoolMu.Unlock()
		if newDev != nil {
			setDevReconnectAllowed(newDev, false)
			newDev.Close()
		}
		return
	}
	entry.refreshing = false
	if err != nil {
		sameDev := entry.dev == curDev
		m.nodePoolMu.Unlock()
		if sameDev && curDev != nil {
			setDevReconnectAllowed(curDev, true)
		}
		log.Printf("secondary tunnel refresh for node %d failed: %v", nodeID, err)
		return
	}
	oldDev = entry.dev
	entry.dev = newDev
	entry.node = newNode
	entry.address = newAddr
	entry.pubKey = newPubKey
	entry.createdAt = time.Now()
	m.nodePoolMu.Unlock()

	m.watchSecondaryTransportDrop(nodeID, newDev)
	log.Printf("secondary tunnel refreshed for node %d (%s)", nodeID, newAddr)
	if oldDev != nil {
		// Same-node rotation: drain and close WITHOUT sending disconnect=true.
		setDevTransportDrop(oldDev, nil)
		setDevReconnectAllowed(oldDev, false)
		drainAfter, drainMax := secondaryDrainAfter, secondaryDrainMax
		if !m.spawnBG(func() {
			waitDrainedCtx(m.bgCtx, oldDev, drainAfter, drainMax, time.Second)
			oldDev.Close()
		}) {
			oldDev.Close()
		}
	}
}

// closeSecondaryTunnels closes and clears all cached secondary per-node tunnels.
func (m *Manager) closeSecondaryTunnels(ctx context.Context, reportDisconnect bool) {
	m.nodePoolMu.Lock()
	entries := make([]*nodeTunnelEntry, 0, len(m.nodeTunnels))
	for id, e := range m.nodeTunnels {
		entries = append(entries, e)
		delete(m.nodeTunnels, id)
	}
	m.nodePoolMu.Unlock()

	if len(entries) == 0 {
		return
	}
	mode := routeModeReport(m.conf.RouteModeOrDefault())
	for _, e := range entries {
		setDevTransportDrop(e.dev, nil)
		setDevReconnectAllowed(e.dev, false)
		if reportDisconnect && e.address != "" {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = m.reportSecondary(rctx, e.node, e.pubKey, e.address, mode, true)
			cancel()
		}
		e.dev.Close()
	}
}
