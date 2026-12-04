package corplink

import (
	"fmt"
	"log"
	"net/netip"
)

// WgConf is the assembled WireGuard configuration handed to the data plane.
type WgConf struct {
	Address           string   // local tunnel IPv4 with prefix, e.g. 10.1.2.3/24
	Address6          string   // local tunnel IPv6 with prefix, or "" if none
	PeerAddress       string   // peer endpoint host:port (IPv6 bracketed)
	PeerIPs           []string // resolved peer endpoint IPs carved from AllowedIPs
	MTU               uint32   //
	PublicKey         string   // our public key (base64)
	PrivateKey        string   // our private key (base64)
	PeerKey           string   // peer public key (base64)
	AllowedIPs        []string // CIDRs routed into the tunnel
	Routes            []string // system routes (same as AllowedIPs unless disabled)
	UnresolvedDomains []string // private vpn_additional_domains to resolve in-tunnel
	DNS               string   // in-tunnel DNS server(s), comma-separated
	Protocol          int      // 0 udp, 1 tcp
}

// intersectCIDR returns the intersection of two CIDRs if one contains the
// other, matching corplink-rs intersect_cidr.
func intersectCIDR(first, second string) (string, bool) {
	fp, err1 := netip.ParsePrefix(first)
	sp, err2 := netip.ParsePrefix(second)
	if err1 != nil || err2 != nil {
		return "", false
	}
	fp = fp.Masked()
	sp = sp.Masked()
	if fp.Addr().Is4() != sp.Addr().Is4() {
		return "", false
	}
	if fp.Bits() >= sp.Bits() && sp.Contains(fp.Addr()) {
		return fp.String(), true
	}
	if sp.Bits() >= fp.Bits() && fp.Contains(sp.Addr()) {
		return sp.String(), true
	}
	return "", false
}

// applyRouteFilters intersects routes with allowed (when non-nil; empty slice
// allows zero routes) and then subtracts each entry in disallowed, matching
// corplink-rs apply_route_filters.
func applyRouteFilters(routes []string, allowed *[]string, disallowed []string) []string {
	out := append([]string(nil), routes...)
	if allowed != nil {
		for _, entry := range *allowed {
			if _, err := netip.ParsePrefix(entry); err != nil {
				log.Printf("invalid vpn_allowed_routes CIDR %q ignored", entry)
			}
		}
		filtered := make([]string, 0, len(out))
		seen := map[string]struct{}{}
		for _, route := range out {
			for _, allow := range *allowed {
				if inter, ok := intersectCIDR(route, allow); ok {
					if _, dup := seen[inter]; !dup {
						seen[inter] = struct{}{}
						filtered = append(filtered, inter)
					}
				}
			}
		}
		out = filtered
	}
	for _, excl := range disallowed {
		if _, err := netip.ParsePrefix(excl); err != nil {
			log.Printf("invalid vpn_disallowed_routes CIDR %q ignored", excl)
			continue
		}
		var next []string
		for _, r := range out {
			next = append(next, subtractCIDR(r, excl)...)
		}
		out = next
	}
	return out
}

// subtractCIDR returns a list of CIDR strings covering all addresses in outer
// except those in inner.
func subtractCIDR(outer, inner string) []string {
	op, err1 := netip.ParsePrefix(outer)
	ip, err2 := netip.ParsePrefix(inner)
	if err1 != nil || err2 != nil {
		return []string{outer}
	}
	op = op.Masked()
	ip = ip.Masked()
	if op.Addr().Is4() != ip.Addr().Is4() {
		return []string{outer}
	}
	if ip.Bits() <= op.Bits() && ip.Contains(op.Addr()) {
		return nil
	}
	if !op.Contains(ip.Addr()) {
		return []string{outer}
	}
	return carve(op, ip)
}

func carve(outer, inner netip.Prefix) []string {
	if outer.Bits() == inner.Bits() {
		return nil
	}
	newBits := outer.Bits() + 1
	lower := netip.PrefixFrom(outer.Addr(), newBits).Masked()
	upper := netip.PrefixFrom(setBit(outer.Addr(), outer.Bits()), newBits).Masked()

	containing, sibling := upper, lower
	if lower.Contains(inner.Addr()) {
		containing, sibling = lower, upper
	}
	out := []string{sibling.String()}
	return append(out, carve(containing, inner)...)
}

func setBit(addr netip.Addr, pos int) netip.Addr {
	if addr.Is4() {
		b := addr.As4()
		b[pos/8] |= 1 << (7 - uint(pos%8))
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	b[pos/8] |= 1 << (7 - uint(pos%8))
	return netip.AddrFrom16(b)
}

// hostCIDR returns ip as a host CIDR (/32 or /128).
func hostCIDR(ip string) (string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	if addr.Is4() {
		return fmt.Sprintf("%s/32", addr), true
	}
	return fmt.Sprintf("%s/128", addr), true
}
