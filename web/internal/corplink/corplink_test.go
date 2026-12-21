package corplink

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFeilianV1EncryptPassword(t *testing.T) {
	got, err := feilianV1EncryptPassword("hunter2")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	again, _ := feilianV1EncryptPassword("hunter2")
	if got != again {
		t.Fatalf("non-deterministic output: %q != %q", got, again)
	}
	if len(got) != 32 {
		t.Fatalf("expected 32 hex chars, got %d (%q)", len(got), got)
	}
}

func TestGenerateKeypairRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(pub); err != nil {
		t.Fatalf("public key not base64: %v", err)
	}
	derived, err := PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived public key %q != generated %q", derived, pub)
	}
}

func TestHOTPKnownVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	want := []uint32{755224, 287082, 359152, 969429, 338314}
	for i, w := range want {
		if got := hotp(key, uint64(i), 6); got != w {
			t.Errorf("hotp(%d) = %06d, want %06d", i, got, w)
		}
	}
}

func TestSubtractCIDR(t *testing.T) {
	tests := []struct {
		outer, inner string
		want         []string
	}{
		{"10.0.0.0/24", "192.168.0.0/16", []string{"10.0.0.0/24"}},
		{"10.0.0.0/24", "10.0.0.0/24", nil},
		{"10.0.5.0/24", "10.0.0.0/16", nil},
	}
	for _, tc := range tests {
		got := subtractCIDR(tc.outer, tc.inner)
		if !equalStrs(got, tc.want) {
			t.Errorf("subtractCIDR(%q,%q) = %v, want %v", tc.outer, tc.inner, got, tc.want)
		}
	}

	host := subtractCIDR("0.0.0.0/0", "1.2.3.4/32")
	if len(host) != 32 {
		t.Errorf("default-route minus /32: got %d CIDRs, want 32", len(host))
	}
}

// TestRequestSigningUpstreamVectors verifies byte-for-byte parity with the
// reference test vectors in PinkD/corplink-rs/src/client.rs (#107).
func TestRequestSigningUpstreamVectors(t *testing.T) {
	var ones [32]byte
	for i := range ones {
		ones[i] = 0x11
	}
	hdr := encodeSignHeader(510, ones)
	if !strings.HasPrefix(hdr, "v1;") {
		t.Fatalf("missing v1; prefix: %q", hdr)
	}
	rawPB, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "v1;"))
	if err != nil {
		t.Fatalf("decode protobuf: %v", err)
	}
	wantHex := "080118fe032220" + strings.Repeat("11", 32)
	if gotHex := hex.EncodeToString(rawPB); gotHex != wantHex {
		t.Fatalf("encodeSignHeader hex = %s, want %s", gotHex, wantHex)
	}

	// Vector 2: ListVPN with UTF-8 raw cookie bytes ("device_name=测试")
	u1, _ := url.Parse("https://vpn.example.test/api/vpn/list?timestamp=123")
	got1, err := signRequest(apiListVPN, signInputs{
		companyName: "test",
		deviceID:    "test-device",
		method:      http.MethodGet,
		url:         u1,
		cookieBytes: []byte("device_name=测试"),
	})
	if err != nil {
		t.Fatalf("signRequest ListVPN: %v", err)
	}
	const want1 = "v1;CAEY/gMiIF1jPsy+5XZFVpEbSlT4/ZuHdSf0axAxYSyOZcVtuQrI"
	if got1 != want1 {
		t.Fatalf("ListVPN sign = %q, want %q", got1, want1)
	}

	// Vector 3: ConnectVPN with jwt-token in field 9
	u2, _ := url.Parse("https://node.example.test/vpn/conn?app_version=3.3.17&timestamp=123")
	got2, err := signRequest(apiConnectVPN, signInputs{
		companyName: "test",
		deviceID:    "test-device",
		method:      http.MethodPost,
		url:         u2,
		body:        []byte(`{"public_key":"synthetic","otp":""}`),
		jwtToken:    "synthetic.jwt.token",
	})
	if err != nil {
		t.Fatalf("signRequest ConnectVPN: %v", err)
	}
	const want2 = "v1;CAEYngQiIDiahoyaFjeRwMOTsnY/0g9Eq2Ku/nsOL5P9t3G1ZolJ"
	if got2 != want2 {
		t.Fatalf("ConnectVPN sign = %q, want %q", got2, want2)
	}

	// Missing jwt-token on ConnectVPN must fail fast.
	if _, err := signRequest(apiConnectVPN, signInputs{
		companyName: "test",
		deviceID:    "test-device",
		method:      http.MethodPost,
		url:         u2,
	}); err == nil {
		t.Fatalf("expected error when jwt-token missing on ConnectVPN")
	}
}

func TestListVPNURLMatchesOfficialLinuxShape(t *testing.T) {
	got := apiListVPN.renderURLAt("https://vpn.example.com/", 1760000000)
	for _, sub := range []string{
		"https://vpn.example.com/api/vpn/list?",
		"app_version=3.3.17",
		"build_number=8135",
		"client_source=FeiLian",
		"os=Linux",
		"timestamp=1760000000",
	} {
		if !strings.Contains(got, sub) {
			t.Errorf("renderURL missing %q: %s", sub, got)
		}
	}
}

func TestCookieJarRawUTF8AndMaxAgeDeletion(t *testing.T) {
	jarPath := filepath.Join(t.TempDir(), "cookies.json")
	jar := newPersistentJar(jarPath)
	u, _ := url.Parse("https://vpn.example.test")

	jar.set("vpn.example.test", "device_name", "测试终端")
	jar.SetCookies(u, []*http.Cookie{
		{Name: "csrf-token", Value: "tok123", MaxAge: 3600},
	})
	hdr := jar.cookieHeader("vpn.example.test")
	if hdr != "csrf-token=tok123; device_name=测试终端" {
		t.Fatalf("unexpected cookie header: %q", hdr)
	}

	// Reload from disk and verify persistence + Max-Age deletion.
	jar2 := newPersistentJar(jarPath)
	if got := jar2.cookieHeader("vpn.example.test"); got != hdr {
		t.Fatalf("reloaded cookie header %q != %q", got, hdr)
	}
	jar2.SetCookies(u, []*http.Cookie{
		{Name: "csrf-token", Value: "", MaxAge: -1},
	})
	if _, ok := jar2.get("vpn.example.test", "csrf-token"); ok {
		t.Fatalf("expected csrf-token deleted on MaxAge=-1")
	}
}

func TestBuildWgConfRouteControlsAndIPv6Handling(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	allowList := []string{"10.0.0.0/8", "172.16.0.0/12"}
	conf.Mutate(func(c *Config) {
		c.RouteMode = RouteModeSplit
		c.VPNAdditionalRoutes = []string{"172.20.0.0/16"}
		c.VPNAdditionalDomains = []string{"pub.example.com", "priv.intranet.example.test"}
		c.VPNAllowedRoutes = &allowList
		c.VPNDisallowedRoutes = []string{"10.99.0.0/16"}
	})
	client, err := NewClient(conf)
	if err != nil {
		t.Fatal(err)
	}

	node := VPNInfo{
		ID:           1,
		IP:           "2001:db8::9",
		VPNPort:      51820,
		ProtocolMode: 2,
	}
	info := &respWgInfo{
		IP:        "10.8.0.2",
		IPv6:      "", // No IPv6 tunnel address assigned!
		IPMask:    "24",
		PublicKey: conf.PublicKey,
		Setting: respWgExtraInfo{
			VPNMTU:        1420,
			VPNDNS:        "100.64.0.53",
			VPNDNSBackup:  "2001:db8::53", // IPv6 backup DNS must be skipped from AllowedIPs when IPv6==""
			VPNRouteSplit: []string{"10.0.0.0/8", "192.168.0.0/16"},
			V6RouteSplit:  []string{"fd00::/8"},
		},
	}

	resolver := func(_ context.Context, host string) ([]string, error) {
		if host == "pub.example.com" {
			return []string{"172.18.1.10", "2001:db8::10"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}

	wgConf, err := client.BuildWgConfWithResolver(context.Background(), node, info, resolver)
	if err != nil {
		t.Fatalf("BuildWgConfWithResolver: %v", err)
	}
	if wgConf.PeerAddress != "[2001:db8::9]:51820" {
		t.Fatalf("IPv6 PeerAddress not bracketed: %q", wgConf.PeerAddress)
	}
	if !equalStrs(wgConf.UnresolvedDomains, []string{"priv.intranet.example.test"}) {
		t.Fatalf("unexpected UnresolvedDomains: %v", wgConf.UnresolvedDomains)
	}

	// Verify:
	// - 192.168.0.0/16 excluded by vpn_allowed_routes
	// - fd00::/8 & 2001:db8::10 excluded because info.IPv6 == ""
	// - 172.20.0.0/16 & 172.18.1.10/32 retained
	// - 100.64.0.53/32 retained so in-tunnel DNS and health probe always work!
	has17220 := false
	hasPubDom := false
	hasDNS := false
	for _, r := range wgConf.AllowedIPs {
		if strings.HasPrefix(r, "192.168.") || strings.Contains(r, ":") {
			t.Fatalf("unexpected route %q in AllowedIPs: %v", r, wgConf.AllowedIPs)
		}
		if r == "172.20.0.0/16" {
			has17220 = true
		}
		if r == "172.18.1.10/32" {
			hasPubDom = true
		}
		if r == "100.64.0.53/32" {
			hasDNS = true
		}
	}
	if !has17220 || !hasPubDom || !hasDNS {
		t.Fatalf("missing expected routes in AllowedIPs: %v", wgConf.AllowedIPs)
	}

	// Phase 2 dynamic domain filtering for priv.intranet.example.test -> 172.22.5.8
	dyn := FilterDynamicDomainIPs(conf.Snapshot(), []string{"172.22.5.8", "192.168.1.9"}, false, wgConf.PeerIPs)
	if !equalStrs(dyn, []string{"172.22.5.8/32"}) {
		t.Fatalf("FilterDynamicDomainIPs = %v, want [172.22.5.8/32]", dyn)
	}
}

func TestFakeIPFilteredFromDomainRoutes(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	conf.Mutate(func(c *Config) {
		c.RouteMode = RouteModeSplit
		c.VPNAdditionalDomains = []string{"intranet.example.internal"}
	})
	client, err := NewClient(conf)
	if err != nil {
		t.Fatal(err)
	}
	node := VPNInfo{ID: 1, IP: "203.0.113.10", VPNPort: 80, ProtocolMode: 2}
	info := &respWgInfo{
		IP:        "10.1.1.4",
		IPMask:    "24",
		PublicKey: conf.PublicKey,
		Setting: respWgExtraInfo{
			VPNMTU:        1400,
			VPNDNS:        "10.1.1.1",
			VPNRouteSplit: []string{"10.0.0.0/8"},
		},
	}
	// Simulate host TUN Fake-IP DNS returning 198.18.1.15.
	fakeResolver := func(_ context.Context, _ string) ([]string, error) {
		return []string{"198.18.1.15"}, nil
	}
	wgConf, err := client.BuildWgConfWithResolver(context.Background(), node, info, fakeResolver)
	if err != nil {
		t.Fatalf("BuildWgConfWithResolver: %v", err)
	}
	for _, r := range wgConf.AllowedIPs {
		if strings.HasPrefix(r, "198.18.") {
			t.Fatalf("Fake-IP %q leaked into AllowedIPs", r)
		}
	}
	if !equalStrs(wgConf.UnresolvedDomains, []string{"intranet.example.internal"}) {
		t.Fatalf("expected Fake-IP domain to fall through to UnresolvedDomains, got %v", wgConf.UnresolvedDomains)
	}
}

func TestClientSignedListSelectAndConnectFlow(t *testing.T) {
	var nodePort uint16
	var gotListSign, gotConnSign, gotConnJWT string

	nodeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vpn/ping":
			http.SetCookie(w, &http.Cookie{Name: "vpn-token", Value: "node.jwt.tok", Path: "/"})
			_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
		case "/vpn/conn":
			gotConnSign = r.Header.Get("sign")
			gotConnJWT = r.Header.Get("jwt-token")
			_, _ = w.Write([]byte(`{"code":0,"data":{"ip":"10.8.0.5","ipv6":"","ip_mask":"24","public_key":"cGVlcg==","mode":1,"setting":{"vpn_mtu":1400,"vpn_dns":"10.8.0.1","vpn_route_full":["0.0.0.0/0"],"vpn_route_split":["10.0.0.0/8"]}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nodeSrv.Close()
	_, pStr, _ := net.SplitHostPort(nodeSrv.Listener.Addr().String())
	pInt, _ := strconv.Atoi(pStr)
	nodePort = uint16(pInt)

	ctrlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/vpn/list":
			gotListSign = r.Header.Get("sign")
			if r.Header.Get("jwt-token") != "" {
				t.Errorf("unexpected jwt-token on /api/vpn/list")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": []VPNInfo{
					{ID: 7, EnName: "mx-node-1", Name: "MX1", IP: "127.0.0.1", APIPort: nodePort, VPNPort: 51820, ProtocolMode: 2},
				},
			})
		case "/api/tpslogin/token/check":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "pending-tok") {
				_, _ = w.Write([]byte(`{"code":3040,"message":"用户未登录"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"url":"otpauth://totp/feilian?secret=JBSWY3DPEHPK3PXP"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrlSrv.Close()

	// Verify vpnEndpointURL strips any path/query/fragment from conf.Server and brackets IPv6.
	epURL, err := vpnEndpointURL("https://vpn.example.com/subpath?ignore=1#frag", "2001:db8::1", 8443)
	if err != nil || epURL.String() != "https://[2001:db8::1]:8443" {
		t.Fatalf("vpnEndpointURL = %v, err=%v", epURL, err)
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	conf.Mutate(func(c *Config) {
		c.CompanyName = "acme"
		c.Server = ctrlSrv.URL
	})
	client, err := NewClient(conf)
	if err != nil {
		t.Fatal(err)
	}
	client.SetServer(conf.Snapshot().Server)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Verify TPS pending vs success + OTP extraction.
	if _, pending, err := client.CheckTpsToken(ctx, "pending-tok", "lark"); err != nil || !pending {
		t.Fatalf("expected pending=true, got pending=%v err=%v", pending, err)
	}
	if _, pending, err := client.CheckTpsToken(ctx, "ok-tok", "lark"); err != nil || pending {
		t.Fatalf("expected TPS success, got pending=%v err=%v", pending, err)
	}
	if !client.HasOTPSecret() {
		t.Fatalf("expected TOTP secret extracted from TPS login URL")
	}

	vpns, err := client.ListVPN(ctx)
	if err != nil {
		t.Fatalf("ListVPN: %v", err)
	}
	if !strings.HasPrefix(gotListSign, "v1;") {
		t.Fatalf("missing v1 sign on ListVPN: %q", gotListSign)
	}
	selected, err := client.SelectVPN(ctx, vpns)
	if err != nil || selected.ID != 7 {
		t.Fatalf("SelectVPN: %v, %+v", err, selected)
	}
	info, err := client.FetchPeerInfo(ctx, "")
	if err != nil {
		t.Fatalf("FetchPeerInfo: %v", err)
	}
	if gotConnJWT != "node.jwt.tok" {
		t.Fatalf("ConnectVPN jwt-token = %q, want node.jwt.tok", gotConnJWT)
	}
	if !strings.HasPrefix(gotConnSign, "v1;") {
		t.Fatalf("missing v1 sign on ConnectVPN: %q", gotConnSign)
	}
	if info.IP != "10.8.0.5" {
		t.Fatalf("unexpected peer info IP: %q", info.IP)
	}
}

func TestLoadConfigGeneratesUniqueRandomDeviceID(t *testing.T) {
	dir := t.TempDir()
	c1, err := LoadConfig(filepath.Join(dir, "c1.json"))
	if err != nil {
		t.Fatalf("LoadConfig c1: %v", err)
	}
	c2, err := LoadConfig(filepath.Join(dir, "c2.json"))
	if err != nil {
		t.Fatalf("LoadConfig c2: %v", err)
	}
	s1, s2 := c1.Snapshot(), c2.Snapshot()
	if len(s1.DeviceID) != 32 || len(s2.DeviceID) != 32 {
		t.Fatalf("expected 32-hex device_id, got %q and %q", s1.DeviceID, s2.DeviceID)
	}
	if _, err := hex.DecodeString(s1.DeviceID); err != nil {
		t.Fatalf("device_id %q is not valid hex: %v", s1.DeviceID, err)
	}
	if s1.DeviceID == LegacyDefaultDeviceID || s2.DeviceID == LegacyDefaultDeviceID {
		t.Fatalf("fresh config must not reuse LegacyDefaultDeviceID (%s)", LegacyDefaultDeviceID)
	}
	if s1.DeviceID == s2.DeviceID {
		t.Fatalf("two fresh configs generated identical device_id %q", s1.DeviceID)
	}
	if !strings.HasPrefix(s1.DeviceName, defaultDeviceNamePrefix+"-") || s1.DeviceName == s2.DeviceName {
		t.Fatalf("expected unique default device_name, got %q and %q", s1.DeviceName, s2.DeviceName)
	}

	// Reloading preserves the persisted identity.
	c1Reload, err := LoadConfig(filepath.Join(dir, "c1.json"))
	if err != nil {
		t.Fatalf("reload c1: %v", err)
	}
	if got := c1Reload.Snapshot().DeviceID; got != s1.DeviceID {
		t.Fatalf("reloaded device_id = %q, want %q", got, s1.DeviceID)
	}
}

func TestResetDeviceIdentityPreservesCustomName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	conf, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	conf.Mutate(func(c *Config) {
		c.DeviceID = LegacyDefaultDeviceID
		c.DeviceName = "DollarOS"
	})
	if !conf.HasLegacyDefaultDeviceID() {
		t.Fatalf("expected HasLegacyDefaultDeviceID=true")
	}

	id1, name1, err := conf.ResetDeviceIdentity()
	if err != nil {
		t.Fatalf("ResetDeviceIdentity #1: %v", err)
	}
	if id1 == LegacyDefaultDeviceID || len(id1) != 32 {
		t.Fatalf("unexpected rotated id %q", id1)
	}
	if name1 != "DollarOS-"+id1[:8] {
		t.Fatalf("expected refreshed default name, got %q", name1)
	}

	// Custom user-configured device_name must be preserved on rotation.
	conf.Mutate(func(c *Config) {
		c.DeviceName = "tao-macbook"
	})
	id2, name2, err := conf.ResetDeviceIdentity()
	if err != nil {
		t.Fatalf("ResetDeviceIdentity #2: %v", err)
	}
	if id2 == id1 {
		t.Fatalf("expected fresh id on second reset, got %q", id2)
	}
	if name2 != "tao-macbook" {
		t.Fatalf("custom device_name clobbered: got %q, want tao-macbook", name2)
	}
}

func TestClientSessionDetectionAndClearCookies(t *testing.T) {
	dir := t.TempDir()
	conf, err := LoadConfig(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	conf.Mutate(func(c *Config) {
		c.Server = "https://corp.example.test"
	})
	client, err := NewClient(conf)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if client.HasSession() {
		t.Fatalf("expected HasSession=false when only device cookies exist")
	}

	u, _ := url.Parse("https://corp.example.test")
	client.jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "tok-123", Path: "/"}})
	if !client.HasSession() {
		t.Fatalf("expected HasSession=true after session cookie set")
	}

	client.ClearCookies()
	if client.HasSession() {
		t.Fatalf("expected HasSession=false after ClearCookies")
	}
	snap := conf.Snapshot()
	gotID, ok := client.jar.get("corp.example.test", "device_id")
	if !ok || gotID != snap.DeviceID {
		t.Fatalf("device_id cookie missing after ClearCookies: got %q (ok=%v), want %q", gotID, ok, snap.DeviceID)
	}
}

func equalStrs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}
