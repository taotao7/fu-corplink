package vpnmgr

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"corplink-web/internal/corplink"
)

const (
	defaultSubHost = "127.0.0.1"
	defaultSubPort = 8989
	autoNodeName   = "飞连 · 自动优选"
)

// SubRenderOptions controls Mihomo / Clash subscription YAML rendering.
type SubRenderOptions struct {
	Host             string
	Port             int
	ProxyAuthEnabled bool
	ProxyUsername    string
	ProxyPassword    string
}

// DefaultProxyPort extracts the TCP port from socksListen, defaulting to 8989.
func DefaultProxyPort(socksListen string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(socksListen))
	if err != nil {
		return defaultSubPort
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return defaultSubPort
	}
	return p
}

// RenderSubscription fetches the current CorpLink node list (using live ListVPN
// with cached fallback on brief upstream blips) and renders Mihomo/Clash YAML.
// If sub_export_path is configured, it also atomically updates that file.
func (m *Manager) RenderSubscription(ctx context.Context, host string, port int) ([]byte, error) {
	snap := m.conf.Snapshot()
	if strings.TrimSpace(host) == "" {
		host = defaultSubHost
	} else {
		host = strings.TrimSpace(host)
	}
	if port <= 0 {
		port = DefaultProxyPort(snap.SocksListen)
	}

	servers := m.ListServersForSub(ctx)
	yamlBytes := RenderMihomoYAML(servers, SubRenderOptions{
		Host:             host,
		Port:             port,
		ProxyAuthEnabled: snap.ProxyAuthEnabled,
		ProxyUsername:    snap.ProxyUsername,
		ProxyPassword:    snap.ProxyPassword,
	})

	if snap.SubExportPath != "" && host == defaultSubHost && port == DefaultProxyPort(snap.SocksListen) {
		if err := writeSubFileAtomic(snap.SubExportPath, yamlBytes, snap.ProxyAuthEnabled); err != nil {
			log.Printf("write sub_export_path %q failed: %v", snap.SubExportPath, err)
		}
	}
	return yamlBytes, nil
}

// ExportSubscriptionFile writes the subscription YAML to config's
// sub_export_path (no-op if sub_export_path is empty).
func (m *Manager) ExportSubscriptionFile(ctx context.Context) error {
	snap := m.conf.Snapshot()
	if snap.SubExportPath == "" {
		return nil
	}
	servers := m.ListServersForSub(ctx)
	yamlBytes := RenderMihomoYAML(servers, SubRenderOptions{
		Host:             defaultSubHost,
		Port:             DefaultProxyPort(snap.SocksListen),
		ProxyAuthEnabled: snap.ProxyAuthEnabled,
		ProxyUsername:    snap.ProxyUsername,
		ProxyPassword:    snap.ProxyPassword,
	})
	return writeSubFileAtomic(snap.SubExportPath, yamlBytes, snap.ProxyAuthEnabled)
}

func (m *Manager) exportSubBestEffort(servers []Server) {
	snap := m.conf.Snapshot()
	if snap.SubExportPath == "" {
		return
	}
	yamlBytes := RenderMihomoYAML(servers, SubRenderOptions{
		Host:             defaultSubHost,
		Port:             DefaultProxyPort(snap.SocksListen),
		ProxyAuthEnabled: snap.ProxyAuthEnabled,
		ProxyUsername:    snap.ProxyUsername,
		ProxyPassword:    snap.ProxyPassword,
	})
	if err := writeSubFileAtomic(snap.SubExportPath, yamlBytes, snap.ProxyAuthEnabled); err != nil {
		log.Printf("export subscription to %q failed: %v", snap.SubExportPath, err)
	}
}

func writeSubFileAtomic(path string, data []byte, hasSecrets bool) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create dir %s: %w", dir, err)
		}
	}
	mode := os.FileMode(0o644)
	if hasSecrets {
		mode = 0o600
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	return os.Rename(tmp, path)
}

// RenderMihomoYAML renders a valid Mihomo / Clash provider YAML document
// containing "飞连 · 自动优选" followed by one per-node SOCKS5 entry per
// CorpLink server.
func RenderMihomoYAML(servers []Server, opts SubRenderOptions) []byte {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = defaultSubHost
	}
	port := opts.Port
	if port <= 0 || port > 65535 {
		port = defaultSubPort
	}
	authEnabled := opts.ProxyAuthEnabled && opts.ProxyUsername != ""

	var sb strings.Builder
	sb.WriteString("proxies:\n")

	// Always include the auto-selected primary entry so Bowel never sees an
	// empty provider even before CorpLink login.
	writeProxyEntry(&sb, autoNodeName, host, port,
		authEnabled,
		opts.ProxyUsername,
		opts.ProxyPassword,
	)

	used := map[string]struct{}{
		autoNodeName: {},
	}

	for _, s := range servers {
		if s.ID <= 0 {
			continue
		}
		display := sanitizeSubNodeName(s.Name)
		if display == "" {
			display = sanitizeSubNodeName(s.EnName)
		}
		if display == "" {
			display = fmt.Sprintf("节点 %d", s.ID)
		}
		baseName := "飞连 · " + display
		name := baseName
		if _, dup := used[name]; dup {
			name = fmt.Sprintf("%s (#%d)", baseName, s.ID)
			for suffix := 2; ; suffix++ {
				if _, stillDup := used[name]; !stillDup {
					break
				}
				name = fmt.Sprintf("%s (#%d-%d)", baseName, s.ID, suffix)
			}
		}
		used[name] = struct{}{}

		nodeUser := fmt.Sprintf("%s%d", corplink.NodeUsernamePrefix, s.ID)
		nodePass := "corplink"
		if authEnabled {
			nodeUser = opts.ProxyUsername + "+" + nodeUser
			nodePass = opts.ProxyPassword
		}
		writeProxyEntry(&sb, name, host, port, true, nodeUser, nodePass)
	}

	return []byte(sb.String())
}

func writeProxyEntry(sb *strings.Builder, name, host string, port int, withAuth bool, username, password string) {
	sb.WriteString("  - name: ")
	sb.WriteString(yamlQuote(name))
	sb.WriteString("\n    type: socks5\n    server: ")
	sb.WriteString(yamlServerScalar(host))
	fmt.Fprintf(sb, "\n    port: %d\n    udp: false\n", port)
	if withAuth {
		sb.WriteString("    username: ")
		sb.WriteString(yamlQuote(username))
		sb.WriteString("\n    password: ")
		sb.WriteString(yamlQuote(password))
		sb.WriteString("\n")
	}
}

// bowelExcludeKeywords are terms matched by Bowel's built-in provider
// exclude-filter regex (for subscription traffic/expiry info nodes).
var bowelExcludeReplacements = []struct {
	needle string
	repl   string
}{
	{"剩余流量", "剩余 流量"},
	{"已用流量", "已用 流量"},
	{"套餐到期", "套餐 到期"},
	{"最新网址", "最新 网址"},
	{"备用网址", "备用 网址"},
	{"发布页", "发布 页"},
	{"官网", "官 网"},
}

var bowelExcludeASCII = []struct {
	needle string
	repl   string
}{
	{"traffic:", "traffic-"},
	{"expire:", "expire-"},
	{"remaining:", "remaining-"},
}

func sanitizeSubNodeName(raw string) string {
	// Flatten control characters / newlines into single spaces.
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if s == "" {
		return ""
	}
	for _, pair := range bowelExcludeReplacements {
		s = strings.ReplaceAll(s, pair.needle, pair.repl)
	}
	for _, pair := range bowelExcludeASCII {
		s = replaceFoldASCII(s, pair.needle, pair.repl)
	}
	return s
}

// replaceFoldASCII replaces all ASCII case-insensitive occurrences of lowercase
// ASCII needle in s with repl. Lowercasing only ASCII 'A'..'Z' guarantees a 1:1
// byte-index correspondence with s so multi-byte Unicode runes whose Unicode
// lowercase changes byte length (e.g. 'Ⱥ' -> 'ⱥ', 'İ' -> "i\u0307") can never
// corrupt UTF-8 or panic with out-of-range slice bounds.
func replaceFoldASCII(s, needle, repl string) string {
	lowerBytes := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lowerBytes[i] = c
	}
	lower := string(lowerBytes)
	nlen := len(needle)
	var out strings.Builder
	i := 0
	for {
		idx := strings.Index(lower[i:], needle)
		if idx < 0 {
			if i == 0 {
				return s
			}
			out.WriteString(s[i:])
			return out.String()
		}
		out.WriteString(s[i : i+idx])
		out.WriteString(repl)
		i += idx + nlen
	}
}

func yamlServerScalar(host string) string {
	if isPlainYAMLHost(host) {
		return host
	}
	return yamlQuote(host)
}

func isPlainYAMLHost(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// yamlQuote encodes s as a safe YAML 1.1/1.2 double-quoted scalar, preserving
// printable UTF-8 runes (such as CJK node names) verbatim while escaping
// quotes, backslashes, and control characters.
func yamlQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
