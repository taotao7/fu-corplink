package corplink

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const hostDomainLookupTimeout = 3 * time.Second

// HostLookupFunc resolves a hostname to IP strings (used by BuildWgConfWithResolver
// and tests).
type HostLookupFunc func(ctx context.Context, host string) ([]string, error)

func defaultHostLookup(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// BuildWgConf assembles a WgConf from a chosen node and its peer-info response,
// applying route_mode, vpn_additional_routes, vpn_additional_domains,
// vpn_allowed_routes, vpn_disallowed_routes, IPv6 filtering, and peer-IP
// carving to avoid routing loops.
func (c *Client) BuildWgConf(node VPNInfo, info *respWgInfo) (*WgConf, error) {
	return c.BuildWgConfWithResolver(context.Background(), node, info, defaultHostLookup)
}

// BuildWgConfContext is BuildWgConf with a caller context for bounded host DNS.
func (c *Client) BuildWgConfContext(ctx context.Context, node VPNInfo, info *respWgInfo) (*WgConf, error) {
	return c.BuildWgConfWithResolver(ctx, node, info, defaultHostLookup)
}

// BuildWgConfWithKey is like BuildWgConfContext but overrides the WireGuard
// keypair with a per-tunnel ephemeral (pubKey, privKey) pair when non-empty.
func (c *Client) BuildWgConfWithKey(ctx context.Context, node VPNInfo, info *respWgInfo, pubKey, privKey string) (*WgConf, error) {
	wgConf, err := c.BuildWgConfWithResolver(ctx, node, info, defaultHostLookup)
	if err != nil {
		return nil, err
	}
	if pubKey != "" && privKey != "" {
		wgConf.PublicKey = pubKey
		wgConf.PrivateKey = privKey
	}
	return wgConf, nil
}

// BuildWgConfWithResolver is BuildWgConf with an explicit context and host
// resolver (used so unit tests can verify domain routes deterministically).
func (c *Client) BuildWgConfWithResolver(
	ctx context.Context,
	node VPNInfo,
	info *respWgInfo,
	lookup HostLookupFunc,
) (*WgConf, error) {
	snap := c.conf.Snapshot()
	ipMask, err := strconv.Atoi(info.IPMask)
	if err != nil {
		return nil, fmt.Errorf("invalid ip mask %q: %w", info.IPMask, err)
	}
	address := fmt.Sprintf("%s/%d", info.IP, ipMask)
	hasIPv6 := strings.TrimSpace(info.IPv6) != ""
	address6 := ""
	if hasIPv6 {
		address6 = fmt.Sprintf("%s/128", strings.TrimSpace(info.IPv6))
	}

	var allowed []string
	switch snap.RouteModeOrDefault() {
	case RouteModeSplit:
		allowed = append(allowed, info.Setting.VPNRouteSplit...)
		if hasIPv6 {
			allowed = append(allowed, info.Setting.V6RouteSplit...)
		} else if len(info.Setting.V6RouteSplit) > 0 {
			log.Printf("ignoring %d split IPv6 route(s): server assigned no IPv6 tunnel address", len(info.Setting.V6RouteSplit))
		}
	default: // full
		allowed = append(allowed, info.Setting.VPNRouteFull...)
		if hasIPv6 {
			allowed = append(allowed, info.Setting.V6RouteFull...)
		} else if len(info.Setting.V6RouteFull) > 0 {
			log.Printf("ignoring %d full IPv6 route(s): server assigned no IPv6 tunnel address", len(info.Setting.V6RouteFull))
		}
		allowed = filterUsableRoutes(allowed, hasIPv6)
		if len(allowed) == 0 {
			return nil, fmt.Errorf("route_mode=full but server returned no usable routes; " +
				"refusing to fall back to 0.0.0.0/0 to avoid a peer-IP routing loop")
		}
	}
	allowed = filterUsableRoutes(allowed, hasIPv6)

	// Merge vpn_additional_routes + host-resolved vpn_additional_domains.
	// Private intranet domains that fail host DNS are returned in
	// UnresolvedDomains so vpnmgr can resolve them in-tunnel via VPNDNS.
	domainCIDRs, unresolvedDomains := resolveAdditionalDomains(ctx, snap.VPNAdditionalDomains, hasIPv6, lookup)
	additional := make([]string, 0, len(snap.VPNAdditionalRoutes)+len(domainCIDRs))
	additional = append(additional, snap.VPNAdditionalRoutes...)
	additional = append(additional, domainCIDRs...)
	allowed = mergeAdditionalRoutes(allowed, additional, hasIPv6)

	// Apply allowlist intersection and denylist subtraction.
	allowed = applyRouteFilters(allowed, snap.VPNAllowedRoutes, snap.VPNDisallowedRoutes)

	// Auto-carve the peer endpoint IP(s) out of allowed_ips so outer WireGuard
	// transport packets never loop back into the tunnel.
	peerIPs := resolvePeerIPs(ctx, node.IP, lookup)
	allowed = carvePeerIPs(allowed, peerIPs)

	dnsCombined := combineDNS(info.Setting.VPNDNS, info.Setting.VPNDNSBackup)
	allowed = ensureDNSAllowedIPs(allowed, dnsCombined, hasIPv6, peerIPs)
	allowed = normalizeCIDRs(allowed)

	protocol := 0 // udp
	switch {
	case eqFold(snap.ForceProtocol, "udp"):
		protocol = 0
	case eqFold(snap.ForceProtocol, "tcp"):
		protocol = 1
	case node.ProtocolMode == 1:
		protocol = 1
	}

	cleanNodeHost := strings.TrimSpace(node.IP)
	if strings.HasPrefix(cleanNodeHost, "[") && strings.HasSuffix(cleanNodeHost, "]") {
		cleanNodeHost = cleanNodeHost[1 : len(cleanNodeHost)-1]
	}

	return &WgConf{
		Address:           address,
		Address6:          address6,
		PeerAddress:       net.JoinHostPort(cleanNodeHost, strconv.Itoa(int(node.VPNPort))),
		PeerIPs:           peerIPs,
		MTU:               info.Setting.VPNMTU,
		PublicKey:         snap.PublicKey,
		PrivateKey:        snap.PrivateKey,
		PeerKey:           info.PublicKey,
		AllowedIPs:        allowed,
		Routes:            append([]string(nil), allowed...),
		UnresolvedDomains: unresolvedDomains,
		DNS:               dnsCombined,
		Protocol:          protocol,
	}, nil
}

// FilterDynamicDomainIPs converts IPs resolved in-tunnel for private
// vpn_additional_domains into filtered, peer-safe host CIDRs ready to append
// via NetstackDevice.AddAllowedIPs.
func FilterDynamicDomainIPs(snap ConfigSnapshot, ips []string, hasIPv6 bool, peerIPs []string) []string {
	raw := ipsToHostCIDRs(ips, hasIPv6)
	if len(raw) == 0 {
		return nil
	}
	filtered := applyRouteFilters(raw, snap.VPNAllowedRoutes, snap.VPNDisallowedRoutes)
	filtered = carvePeerIPs(filtered, peerIPs)
	return normalizeCIDRs(filtered)
}

func resolveAdditionalDomains(
	ctx context.Context,
	domains []string,
	hasIPv6 bool,
	lookup HostLookupFunc,
) (cidrs []string, unresolved []string) {
	if len(domains) == 0 || lookup == nil {
		return nil, nil
	}
	cleaned := make([]string, 0, len(domains))
	seenDom := map[string]struct{}{}
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		key := strings.ToLower(d)
		if _, dup := seenDom[key]; dup {
			continue
		}
		seenDom[key] = struct{}{}
		cleaned = append(cleaned, d)
	}
	if len(cleaned) == 0 {
		return nil, nil
	}

	type res struct {
		ips []string
		err error
	}
	results := make([]res, len(cleaned))
	var wg sync.WaitGroup
	for i, d := range cleaned {
		wg.Add(1)
		go func(idx int, domain string) {
			defer wg.Done()
			lctx, cancel := context.WithTimeout(ctx, hostDomainLookupTimeout)
			defer cancel()
			ips, err := lookup(lctx, domain)
			results[idx] = res{ips: ips, err: err}
		}(i, d)
	}
	wg.Wait()

	seenCIDR := map[string]struct{}{}
	for i, d := range cleaned {
		r := results[i]
		if r.err != nil || len(r.ips) == 0 {
			unresolved = append(unresolved, d)
			continue
		}
		hostCIDRs := ipsToHostCIDRs(r.ips, hasIPv6)
		if len(hostCIDRs) == 0 {
			unresolved = append(unresolved, d)
			continue
		}
		for _, hc := range hostCIDRs {
			if _, dup := seenCIDR[hc]; !dup {
				seenCIDR[hc] = struct{}{}
				cidrs = append(cidrs, hc)
			}
		}
	}
	return cidrs, unresolved
}

var fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")

func ipsToHostCIDRs(ips []string, hasIPv6 bool) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, s := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if fakeIPRange.Contains(addr) {
			continue
		}
		if addr.Is6() && !hasIPv6 {
			continue
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		cidr := netip.PrefixFrom(addr, bits).String()
		if _, dup := seen[cidr]; !dup {
			seen[cidr] = struct{}{}
			out = append(out, cidr)
		}
	}
	return out
}

func mergeAdditionalRoutes(base, additional []string, hasIPv6 bool) []string {
	out := append([]string(nil), base...)
	seen := map[string]struct{}{}
	for _, r := range out {
		if p, err := netip.ParsePrefix(r); err == nil {
			seen[p.Masked().String()] = struct{}{}
		}
	}
	for _, raw := range additional {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			log.Printf("invalid vpn_additional_routes CIDR %q ignored", raw)
			continue
		}
		p = p.Masked()
		if p.Addr().Is6() && !hasIPv6 {
			continue
		}
		canon := p.String()
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	return out
}

func resolvePeerIPs(ctx context.Context, nodeHost string, lookup HostLookupFunc) []string {
	clean := strings.TrimSpace(nodeHost)
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		clean = clean[1 : len(clean)-1]
	}
	if addr, err := netip.ParseAddr(clean); err == nil {
		return []string{addr.Unmap().String()}
	}
	if lookup == nil {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, hostDomainLookupTimeout)
	defer cancel()
	ips, err := lookup(lctx, clean)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range ips {
		if addr, perr := netip.ParseAddr(strings.TrimSpace(s)); perr == nil {
			out = append(out, addr.Unmap().String())
		}
	}
	return out
}

func carvePeerIPs(allowed, peerIPs []string) []string {
	out := allowed
	for _, ip := range peerIPs {
		if peerCIDR, ok := hostCIDR(ip); ok {
			var carved []string
			for _, a := range out {
				carved = append(carved, subtractCIDR(a, peerCIDR)...)
			}
			out = carved
		}
	}
	return out
}

func combineDNS(primary, backup string) string {
	var primaryParts []string
	seen := map[string]struct{}{}
	hasNonGooglePrimary := false
	for _, tok := range strings.FieldsFunc(primary, func(r rune) bool { return r == ',' || r == ' ' }) {
		s := strings.TrimSpace(tok)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		primaryParts = append(primaryParts, s)
		if addr, err := netip.ParseAddr(s); err == nil && !isGooglePublicDNS(addr.Unmap()) {
			hasNonGooglePrimary = true
		}
	}

	parts := append([]string(nil), primaryParts...)
	for _, tok := range strings.FieldsFunc(backup, func(r rune) bool { return r == ',' || r == ' ' }) {
		s := strings.TrimSpace(tok)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		// Omit GFW-blackholed Google Public DNS backup servers (8.8.8.8 / 8.8.4.4)
		// when primary VPNDNS already provides a valid non-Google server (e.g.
		// 223.5.5.5 or corporate private DNS).
		if hasNonGooglePrimary {
			if addr, err := netip.ParseAddr(s); err == nil && isGooglePublicDNS(addr.Unmap()) {
				continue
			}
		}
		seen[s] = struct{}{}
		parts = append(parts, s)
	}
	return strings.Join(parts, ",")
}

func isGooglePublicDNS(addr netip.Addr) bool {
	switch addr.String() {
	case "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844":
		return true
	default:
		return false
	}
}

// SelectVPN chooses a node from vpns given the configured pinning and strategy,
// running probes concurrently (matching corplink-rs #97) and committing cookies
// only for the winning node.
func (c *Client) SelectVPN(ctx context.Context, vpns []VPNInfo) (*VPNInfo, error) {
	if len(vpns) == 0 {
		return nil, fmt.Errorf("no vpn available")
	}
	snap := c.conf.Snapshot()

	candidates := vpns
	if snap.VPNServerName != "" {
		var byName []VPNInfo
		for _, v := range candidates {
			if v.EnName == snap.VPNServerName || v.Name == snap.VPNServerName {
				byName = append(byName, v)
			}
		}
		if len(byName) == 0 {
			return nil, fmt.Errorf("no vpn matching vpn_server_name %q", snap.VPNServerName)
		}
		candidates = byName
	} else if snap.VPNServerID != 0 {
		for _, v := range candidates {
			if v.ID == snap.VPNServerID {
				candidates = []VPNInfo{v}
				break
			}
		}
	}

	type selectedVPN struct {
		vpn     VPNInfo
		cookies []*http.Cookie
	}

	var winner *selectedVPN
	switch snap.VPNSelectStrategy {
	case StrategyLatency:
		if v, cookies, ok := c.selectLowestLatency(ctx, candidates); ok {
			winner = &selectedVPN{vpn: v, cookies: cookies}
		}
	default:
		if v, cookies, ok := c.selectFirstAvailable(ctx, candidates); ok {
			winner = &selectedVPN{vpn: v, cookies: cookies}
		}
	}

	// Many nodes firewall /vpn/ping while WireGuard still works (commit 4548402);
	// fall back to the first candidate if all probes fail.
	if winner == nil {
		winner = &selectedVPN{vpn: candidates[0]}
	}
	if err := c.activateNode(winner.vpn, winner.cookies); err != nil {
		return nil, err
	}
	out := winner.vpn
	return &out, nil
}

func (c *Client) selectLowestLatency(ctx context.Context, vpns []VPNInfo) (VPNInfo, []*http.Cookie, bool) {
	type outcome struct {
		idx int
		res *vpnProbeResult
		err error
	}
	ch := make(chan outcome, len(vpns))
	for i := range vpns {
		go func(idx int, v VPNInfo) {
			res, err := c.pingNode(ctx, v.IP, v.APIPort)
			ch <- outcome{idx: idx, res: res, err: err}
		}(i, vpns[i])
	}

	bestIdx := -1
	var bestLatency int64 = 1<<63 - 1
	var bestCookies []*http.Cookie
	for range vpns {
		o := <-ch
		if o.err != nil || o.res == nil {
			continue
		}
		if o.res.latencyMS < bestLatency || (o.res.latencyMS == bestLatency && o.idx < bestIdx) {
			bestLatency = o.res.latencyMS
			bestIdx = o.idx
			bestCookies = o.res.cookies
		}
	}
	if bestIdx < 0 {
		return VPNInfo{}, nil, false
	}
	v := vpns[bestIdx]
	v.LatencyMS = bestLatency
	return v, bestCookies, true
}

// selectFirstAvailable probes all candidates concurrently while honoring
// server-list priority order: returns immediately once 0..k-1 have failed and
// candidate k succeeded.
func (c *Client) selectFirstAvailable(ctx context.Context, vpns []VPNInfo) (VPNInfo, []*http.Cookie, bool) {
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct {
		idx  int
		res  *vpnProbeResult
		err  error
		done bool
	}
	ch := make(chan outcome, len(vpns))
	for i := range vpns {
		go func(idx int, v VPNInfo) {
			res, err := c.pingNode(pctx, v.IP, v.APIPort)
			ch <- outcome{idx: idx, res: res, err: err, done: true}
		}(i, vpns[i])
	}

	results := make([]outcome, len(vpns))
	nextIdx := 0
	for range vpns {
		o := <-ch
		results[o.idx] = o
		for nextIdx < len(results) && results[nextIdx].done {
			cur := results[nextIdx]
			nextIdx++
			if cur.err == nil && cur.res != nil {
				v := vpns[cur.idx]
				v.LatencyMS = cur.res.latencyMS
				return v, cur.res.cookies, true
			}
		}
	}
	return VPNInfo{}, nil, false
}

func filterUsableRoutes(in []string, hasIPv6 bool) []string {
	out := make([]string, 0, len(in))
	for _, route := range in {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route))
		if err != nil {
			continue
		}
		if prefix.Addr().Is6() && !hasIPv6 {
			continue
		}
		out = append(out, prefix.Masked().String())
	}
	return out
}

func normalizeCIDRs(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, s := range in {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		canon := p.Masked().String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out
}

func ensureDNSAllowedIPs(allowed []string, dns string, hasIPv6 bool, peerIPs []string) []string {
	peerSet := map[string]struct{}{}
	for _, p := range peerIPs {
		peerSet[p] = struct{}{}
	}
	for _, s := range strings.FieldsFunc(dns, func(r rune) bool { return r == ',' || r == ' ' }) {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.Is6() && !hasIPv6 {
			continue
		}
		if _, isPeer := peerSet[addr.String()]; isPeer {
			continue
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		cidr := netip.PrefixFrom(addr, bits).String()
		covered := false
		for _, route := range allowed {
			if len(subtractCIDR(cidr, route)) == 0 {
				covered = true
				break
			}
		}
		if !covered {
			allowed = append(allowed, cidr)
		}
	}
	return allowed
}

func eqFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
