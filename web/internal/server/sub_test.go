package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"corplink-web/internal/corplink"
	"corplink-web/internal/vpnmgr"
)

type parsedSubProxy struct {
	Name     string
	Type     string
	Server   string
	Port     int
	UDP      string
	Username string
	Password string
	HasUser  bool
	HasPass  bool
}

// parseMihomoProxiesYAML strictly parses our rendered Mihomo YAML document so
// tests validate exact indentation, scalar quoting, and schema fields without
// pulling extra third-party dependencies into go.mod.
func parseMihomoProxiesYAML(t *testing.T, body string) []parsedSubProxy {
	t.Helper()
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(lines) == 0 || lines[0] != "proxies:" {
		t.Fatalf("expected top-level 'proxies:' header, got:\n%s", body)
	}
	var out []parsedSubProxy
	var cur *parsedSubProxy
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "  - ") {
			out = append(out, parsedSubProxy{})
			cur = &out[len(out)-1]
			line = "    " + strings.TrimPrefix(line, "  - ")
		}
		if cur == nil || !strings.HasPrefix(line, "    ") {
			t.Fatalf("line %d malformed indentation: %q\nfull:\n%s", i+1, line, body)
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "    "), ": ")
		if !ok {
			t.Fatalf("line %d missing ': ': %q", i+1, line)
		}
		unquote := func(raw string) string {
			if strings.HasPrefix(raw, `"`) {
				var s string
				if err := json.Unmarshal([]byte(raw), &s); err != nil {
					t.Fatalf("line %d invalid quoted scalar %q: %v", i+1, raw, err)
				}
				return s
			}
			return raw
		}
		switch k {
		case "name":
			cur.Name = unquote(v)
		case "type":
			cur.Type = unquote(v)
		case "server":
			cur.Server = unquote(v)
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("line %d invalid port %q: %v", i+1, v, err)
			}
			cur.Port = p
		case "udp":
			cur.UDP = v
		case "username":
			cur.HasUser = true
			cur.Username = unquote(v)
		case "password":
			cur.HasPass = true
			cur.Password = unquote(v)
		default:
			t.Fatalf("line %d unexpected key %q", i+1, k)
		}
	}
	return out
}

func newTestServer(t *testing.T, mod func(c *corplink.Config)) (*Server, *vpnmgr.Manager) {
	t.Helper()
	confPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := corplink.LoadConfig(confPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	conf.Mutate(func(c *corplink.Config) {
		c.CompanyName = "acme"
		c.SocksListen = "0.0.0.0:8989"
		if mod != nil {
			mod(c)
		}
	})
	mgr, err := vpnmgr.New(conf)
	if err != nil {
		t.Fatalf("vpnmgr.New: %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Shutdown(context.Background())
	})
	srv, err := New(mgr)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, mgr
}

func TestSubEndpointLoggedOutReturnsAutoNode(t *testing.T) {
	srv, _ := newTestServer(t, func(c *corplink.Config) {
		c.Server = "" // logged out
		c.SocksListen = "0.0.0.0:9999"
	})

	req := httptest.NewRequest(http.MethodGet, "/api/sub", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/yaml") {
		t.Fatalf("Content-Type = %q, want text/yaml", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="fu-corplink.yaml"` {
		t.Fatalf("Content-Disposition = %q, want attachment filename fu-corplink.yaml", cd)
	}

	proxies := parseMihomoProxiesYAML(t, rec.Body.String())
	if len(proxies) != 1 {
		t.Fatalf("expected 1 auto entry when logged out, got %d: %+v", len(proxies), proxies)
	}
	p := proxies[0]
	if p.Name != "飞连 · 自动优选" || p.Type != "socks5" || p.Server != "127.0.0.1" || p.Port != 9999 || p.UDP != "false" {
		t.Fatalf("unexpected auto entry: %+v", p)
	}
	if p.HasUser || p.HasPass {
		t.Fatalf("auto entry must omit username/password when proxy_auth_enabled=false: %+v", p)
	}
}

func TestSubEndpointMultiNodeDeduplicationQuotingAndQueryParams(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/vpn/list" {
			http.NotFound(w, r)
			return
		}
		nodes := []map[string]any{
			{"id": 1, "ip": "1.1.1.1", "api_port": 443, "vpn_port": 10001, "protocol_mode": 1, "name": `北京 "核心" 节点`, "en_name": "BJ-Core"},
			{"id": 2, "ip": "2.2.2.2", "api_port": 443, "vpn_port": 10002, "protocol_mode": 2, "name": `北京 "核心" 节点`, "en_name": "BJ-Core-2"},
			{"id": 3, "ip": "3.3.3.3", "api_port": 443, "vpn_port": 10003, "protocol_mode": 1, "name": "", "en_name": "SG-01"},
			{"id": 4, "ip": "4.4.4.4", "api_port": 443, "vpn_port": 10004, "protocol_mode": 1, "name": "官网办公节点", "en_name": "Office"},
			{"id": 5, "ip": "5.5.5.5", "api_port": 443, "vpn_port": 10005, "protocol_mode": 1, "name": "自动优选", "en_name": "Auto"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nodes})
	}))
	defer upstream.Close()

	srv, _ := newTestServer(t, func(c *corplink.Config) {
		c.Server = upstream.URL
	})

	req := httptest.NewRequest(http.MethodGet, "/api/sub?host=10.0.0.5&port=18989", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	proxies := parseMihomoProxiesYAML(t, rec.Body.String())
	if len(proxies) != 6 {
		t.Fatalf("expected 6 entries (auto + 5 nodes), got %d:\n%s", len(proxies), rec.Body.String())
	}

	// Verify Bowel exclude-filter never drops any emitted node name.
	bowelExclude := regexp.MustCompile(`(?i)剩余流量|已用流量|套餐到期|官网|最新网址|备用网址|发布页|traffic:|expire:|remaining:`)
	seenNames := map[string]bool{}
	for _, p := range proxies {
		if seenNames[p.Name] {
			t.Fatalf("duplicate node name %q", p.Name)
		}
		seenNames[p.Name] = true
		if bowelExclude.MatchString(p.Name) {
			t.Fatalf("node name %q matches Bowel exclude-filter!", p.Name)
		}
		if p.Type != "socks5" || p.Server != "10.0.0.5" || p.Port != 18989 || p.UDP != "false" {
			t.Fatalf("unexpected proxy fields: %+v", p)
		}
	}

	if proxies[1].Name != `飞连 · 北京 "核心" 节点` || proxies[1].Username != "corplink-node-1" || proxies[1].Password != "corplink" {
		t.Fatalf("node 1 mismatch: %+v", proxies[1])
	}
	if proxies[2].Name != `飞连 · 北京 "核心" 节点 (#2)` || proxies[2].Username != "corplink-node-2" {
		t.Fatalf("node 2 dedup mismatch: %+v", proxies[2])
	}
	if proxies[3].Name != "飞连 · SG-01" || proxies[3].Username != "corplink-node-3" {
		t.Fatalf("node 3 fallback EnName mismatch: %+v", proxies[3])
	}
	if proxies[5].Name != "飞连 · 自动优选 (#5)" || proxies[5].Username != "corplink-node-5" {
		t.Fatalf("node 5 collision with auto name mismatch: %+v", proxies[5])
	}

	// Invalid port -> 400
	badPort := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badPort, httptest.NewRequest(http.MethodGet, "/api/sub?port=abc", nil))
	if badPort.Code != http.StatusBadRequest {
		t.Fatalf("invalid port status = %d, want 400", badPort.Code)
	}

	// POST -> 405
	badMethod := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badMethod, httptest.NewRequest(http.MethodPost, "/api/sub", nil))
	if badMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", badMethod.Code)
	}
}

func TestSubEndpointProxyAuthEnabled(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nodes := []map[string]any{
			{"id": 7, "ip": "7.7.7.7", "api_port": 443, "vpn_port": 10007, "protocol_mode": 1, "name": "上海"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nodes})
	}))
	defer upstream.Close()

	srv, _ := newTestServer(t, func(c *corplink.Config) {
		c.Server = upstream.URL
		c.ProxyAuthEnabled = true
		c.ProxyUsername = "alice"
		c.ProxyPassword = `p"w\1`
	})

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	proxies := parseMihomoProxiesYAML(t, rec.Body.String())
	if len(proxies) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(proxies))
	}
	if !proxies[0].HasUser || proxies[0].Username != "alice" || proxies[0].Password != `p"w\1` {
		t.Fatalf("auto entry auth mismatch: %+v", proxies[0])
	}
	if proxies[1].Username != "alice+corplink-node-7" || proxies[1].Password != `p"w\1` {
		t.Fatalf("node 7 auth mismatch: %+v", proxies[1])
	}
}

func TestSubEndpointAdminAuthAndSubToken(t *testing.T) {
	srv, mgr := newTestServer(t, func(c *corplink.Config) {
		c.AdminAuthEnabled = true
		c.AdminUsername = "admin"
		c.AdminPassword = "pw"
		c.SubToken = "sub-secret-123"
	})

	// 1. Neither cookie nor token -> 401
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}

	// 2. Wrong token -> 401
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub?token=wrong", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// 3. Valid ?token=<sub_token> -> 200
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub?token=sub-secret-123", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", rec.Code)
	}

	// 4. Valid admin session cookie (without ?token=) -> 200
	sessToken, ok := mgr.Admin().Login("127.0.0.1", "admin", "pw")
	if !ok {
		t.Fatalf("admin login failed")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sub", nil)
	req.AddCookie(&http.Cookie{Name: adminCookieName, Value: sessToken})
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid admin cookie status = %d, want 200", rec.Code)
	}

	// 5. Empty SubToken configured -> ?token= must still be 401
	mgr.Config().Mutate(func(c *corplink.Config) { c.SubToken = "" })
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub?token=", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty sub_token status = %d, want 401", rec.Code)
	}
}

func TestSubEndpointCacheFallbackAndExportFile(t *testing.T) {
	var mode atomic.Int32 // 0 = ok, 1 = transient 500, 2 = logged out (code 101)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			nodes := []map[string]any{
				{"id": 11, "ip": "11.1.1.1", "api_port": 443, "vpn_port": 10011, "protocol_mode": 1, "name": "深圳"},
				{"id": 12, "ip": "12.1.1.1", "api_port": 443, "vpn_port": 10012, "protocol_mode": 2, "name": "杭州"},
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nodes})
		case 1:
			// Simulate transient network drop by hijacking/closing or invalid JSON (non-4xx/5xx? Wait:
			// client.request maps HTTP >= 400 to errLoggedOut, so simulate transient malformed response
			// or connection close for a blip).
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-json-transient-blip"))
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 101, "message": "session expired"})
		}
	}))
	defer upstream.Close()

	exportPath := filepath.Join(t.TempDir(), "sub", "corplink-provider.yaml")
	srv, _ := newTestServer(t, func(c *corplink.Config) {
		c.Server = upstream.URL
		c.SubExportPath = exportPath
	})

	// Initial fetch succeeds -> caches 2 nodes & atomically writes sub_export_path.
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("fetch 1 status = %d", rec1.Code)
	}
	if p1 := parseMihomoProxiesYAML(t, rec1.Body.String()); len(p1) != 3 {
		t.Fatalf("fetch 1 expected 3 entries, got %d", len(p1))
	}
	exported, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("expected sub_export_path file written: %v", err)
	}
	if string(exported) != rec1.Body.String() {
		t.Fatalf("exported file mismatch:\ngot:\n%s\nwant:\n%s", string(exported), rec1.Body.String())
	}

	// Transient upstream blip -> falls back to cached 2 nodes.
	mode.Store(1)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if p2 := parseMihomoProxiesYAML(t, rec2.Body.String()); len(p2) != 3 {
		t.Fatalf("transient blip should preserve 3 cached entries, got %d", len(p2))
	}

	// Explicit session logout (code 101) -> clears cache, emits only auto entry.
	mode.Store(2)
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if p3 := parseMihomoProxiesYAML(t, rec3.Body.String()); len(p3) != 1 {
		t.Fatalf("after logout expected only 1 auto entry, got %d", len(p3))
	}
}

// Regression test for Phase A finding #3: Unicode characters whose strings.ToLower
// byte length differs from the original (e.g. 'Ⱥ' 2->3 bytes, 'İ' 2->3 bytes)
// preceding ASCII exclude keywords must not panic or corrupt UTF-8.
func TestRenderMihomoYAMLUnicodeCaseLengthChangeDoesNotPanic(t *testing.T) {
	servers := []vpnmgr.Server{
		{ID: 1, Name: "Ⱥtraffic:10GB"},
		{ID: 2, Name: "ȺȺTRAFFIC:99"},
		{ID: 3, Name: "İEXPIRE:2026"},
		{ID: 4, Name: "ȺRemaining:5GB"},
	}
	raw := string(vpnmgr.RenderMihomoYAML(servers, vpnmgr.SubRenderOptions{
		Host: "127.0.0.1",
		Port: 8989,
	}))
	proxies := parseMihomoProxiesYAML(t, raw)
	if len(proxies) != 5 {
		t.Fatalf("expected 5 entries, got %d:\n%s", len(proxies), raw)
	}
	bowelExclude := regexp.MustCompile(`(?i)剩余流量|已用流量|套餐到期|官网|最新网址|备用网址|发布页|traffic:|expire:|remaining:`)
	for _, p := range proxies {
		if !utf8.ValidString(p.Name) {
			t.Fatalf("corrupted UTF-8 in name %q", p.Name)
		}
		if bowelExclude.MatchString(p.Name) {
			t.Fatalf("name %q still matches Bowel exclude-filter", p.Name)
		}
	}
	if proxies[1].Name != "飞连 · Ⱥtraffic-10GB" {
		t.Fatalf("node 1 = %q, want %q", proxies[1].Name, "飞连 · Ⱥtraffic-10GB")
	}
	if proxies[2].Name != "飞连 · ȺȺtraffic-99" {
		t.Fatalf("node 2 = %q, want %q", proxies[2].Name, "飞连 · ȺȺtraffic-99")
	}
	if proxies[3].Name != "飞连 · İexpire-2026" {
		t.Fatalf("node 3 = %q, want %q", proxies[3].Name, "飞连 · İexpire-2026")
	}
	if proxies[4].Name != "飞连 · Ⱥremaining-5GB" {
		t.Fatalf("node 4 = %q, want %q", proxies[4].Name, "飞连 · Ⱥremaining-5GB")
	}
}
