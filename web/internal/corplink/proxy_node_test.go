package corplink

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseProxyNodeUsername(t *testing.T) {
	cases := []struct {
		raw      string
		wantUser string
		wantNode int
	}{
		{"corplink-node-42", "", 42},
		{"corplink-node-1", "", 1},
		{"alice+corplink-node-42", "alice", 42},
		{"team+alice+corplink-node-7", "team+alice", 7},
		{"alice", "alice", 0},
		{"", "", 0},
		{"corplink-node-0", "corplink-node-0", 0},
		{"corplink-node--5", "corplink-node--5", 0},
		{"corplink-node-+5", "corplink-node-+5", 0},
		{"corplink-node-abc", "corplink-node-abc", 0},
		{"alice+corplink-node-0", "alice+corplink-node-0", 0},
		{"alice+corplink-node-xyz", "alice+corplink-node-xyz", 0},
	}
	for _, c := range cases {
		gotUser, gotNode := ParseProxyNodeUsername(c.raw)
		if gotUser != c.wantUser || gotNode != c.wantNode {
			t.Errorf("ParseProxyNodeUsername(%q) = (%q, %d), want (%q, %d)",
				c.raw, gotUser, gotNode, c.wantUser, c.wantNode)
		}
	}
}

type recordingNodeRouter struct {
	mu      sync.Mutex
	lookups []struct {
		nodeID int
		host   string
	}
	dials []struct {
		nodeID int
		addr   string
	}
	resolveIP string
	onConn    func(nodeID int, addr string, serverConn net.Conn)
}

func (r *recordingNodeRouter) LookupHostForNode(ctx context.Context, nodeID int, host string) ([]string, error) {
	r.mu.Lock()
	r.lookups = append(r.lookups, struct {
		nodeID int
		host   string
	}{nodeID: nodeID, host: host})
	ip := r.resolveIP
	r.mu.Unlock()
	if ip == "" {
		ip = "10.20.30.40"
	}
	return []string{ip}, nil
}

func (r *recordingNodeRouter) DialForNode(ctx context.Context, nodeID int, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dials = append(r.dials, struct {
		nodeID int
		addr   string
	}{nodeID: nodeID, addr: addr})
	cb := r.onConn
	r.mu.Unlock()

	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		if cb != nil {
			cb(nodeID, addr, c2)
			return
		}
		_, _ = io.Copy(c2, c2)
	}()
	return c1, nil
}

func startTestProxy(t *testing.T, router NodeRouter, auth *ProxyAuth) (*MixedProxy, string) {
	t.Helper()
	p := NewMixedProxyWithRouter(router, auth)
	if err := p.ListenAndServe("127.0.0.1:0"); err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	t.Cleanup(p.Close)
	return p, p.Addr()
}

func socks5ConnectDomain(t *testing.T, conn net.Conn, host string, port uint16) byte {
	t.Helper()
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, []byte(host)...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], port)
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write socks5 connect: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		t.Fatalf("read socks5 reply: %v", err)
	}
	return rep[1]
}

func writeRFC1929Auth(t *testing.T, conn net.Conn, user, pass string) byte {
	t.Helper()
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, []byte(user)...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, []byte(pass)...)
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write rfc1929 auth: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("read rfc1929 resp: %v", err)
	}
	if resp[0] != 0x01 {
		t.Fatalf("unexpected rfc1929 ver: 0x%02x", resp[0])
	}
	return resp[1]
}

// Critical RFC 1929 behavior: when proxy_auth_enabled is false and the client
// offers method 0x02 (even alongside 0x00, as mihomo does), the proxy MUST
// select 0x02 so mihomo transmits "corplink-node-<id>". Clients offering only
// 0x00 continue to get 0x00 (nodeID=0).
func TestSOCKS5Negotiates0x02WhenAuthDisabled(t *testing.T) {
	router := &recordingNodeRouter{resolveIP: "10.88.1.9"}
	_, addr := startTestProxy(t, router, nil)

	t.Run("client offers 0x00 and 0x02 selects 0x02 and routes to nodeID", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()

		// Greeting offering both 0x00 (NO AUTH) and 0x02 (USER/PASS)
		if _, err := c.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			t.Fatalf("read method selection: %v", err)
		}
		if sel[0] != 0x05 || sel[1] != 0x02 {
			t.Fatalf("expected server to select 0x02 when offered, got [0x%02x, 0x%02x]", sel[0], sel[1])
		}

		if status := writeRFC1929Auth(t, c, "corplink-node-42", "anything"); status != 0x00 {
			t.Fatalf("expected auth status 0x00 with auth disabled, got 0x%02x", status)
		}

		targetHost := "py-rule-engine.int-ack-prod.financifyx.com"
		if rep := socks5ConnectDomain(t, c, targetHost, 80); rep != 0x00 {
			t.Fatalf("expected socks5 connect succeeded (0x00), got 0x%02x", rep)
		}

		// Verify echo through routed pipe
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		var echo [4]byte
		if _, err := io.ReadFull(c, echo[:]); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if string(echo[:]) != "ping" {
			t.Fatalf("echo = %q, want ping", string(echo[:]))
		}

		router.mu.Lock()
		defer router.mu.Unlock()
		if len(router.lookups) == 0 || router.lookups[0].nodeID != 42 || router.lookups[0].host != targetHost {
			t.Fatalf("unexpected lookups: %+v", router.lookups)
		}
		if len(router.dials) == 0 || router.dials[0].nodeID != 42 || router.dials[0].addr != "10.88.1.9:80" {
			t.Fatalf("unexpected dials: %+v", router.dials)
		}
	})

	t.Run("client offering only 0x00 gets 0x00 and nodeID 0", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()

		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			t.Fatalf("read method selection: %v", err)
		}
		if sel[0] != 0x05 || sel[1] != 0x00 {
			t.Fatalf("expected 0x00 when client only offers 0x00, got [0x%02x, 0x%02x]", sel[0], sel[1])
		}
		if rep := socks5ConnectDomain(t, c, "10.1.2.3", 443); rep != 0x00 {
			t.Fatalf("expected connect succeeded, got 0x%02x", rep)
		}

		router.mu.Lock()
		last := router.dials[len(router.dials)-1]
		router.mu.Unlock()
		if last.nodeID != 0 || last.addr != "10.1.2.3:443" {
			t.Fatalf("unexpected dial for 0x00 client: %+v", last)
		}
	})
}

func TestSOCKS5StrictAuthWithNodeRouting(t *testing.T) {
	router := &recordingNodeRouter{}
	_, addr := startTestProxy(t, router, &ProxyAuth{Username: "alice", Password: "secret"})

	t.Run("rejects 0x00 only", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			t.Fatalf("read sel: %v", err)
		}
		if sel[1] != 0xff {
			t.Fatalf("expected 0xff no acceptable methods, got 0x%02x", sel[1])
		}
	})

	badCases := []struct {
		name string
		user string
		pass string
	}{
		{"missing base username", "corplink-node-9", "secret"},
		{"wrong password", "alice+corplink-node-9", "wrong"},
		{"wrong base username", "bob+corplink-node-9", "secret"},
	}
	for _, bc := range badCases {
		t.Run(bc.name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer c.Close()
			_, _ = c.Write([]byte{0x05, 0x01, 0x02})
			var sel [2]byte
			_, _ = io.ReadFull(c, sel[:])
			if sel[1] != 0x02 {
				t.Fatalf("expected 0x02, got 0x%02x", sel[1])
			}
			if status := writeRFC1929Auth(t, c, bc.user, bc.pass); status == 0x00 {
				t.Fatalf("expected auth rejection for %s/%s, got 0x00", bc.user, bc.pass)
			}
		})
	}

	t.Run("accepts user+corplink-node-id with matching password", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x02})
		var sel [2]byte
		_, _ = io.ReadFull(c, sel[:])
		if sel[1] != 0x02 {
			t.Fatalf("expected 0x02, got 0x%02x", sel[1])
		}
		if status := writeRFC1929Auth(t, c, "alice+corplink-node-9", "secret"); status != 0x00 {
			t.Fatalf("expected auth success, got 0x%02x", status)
		}
		if rep := socks5ConnectDomain(t, c, "10.2.3.4", 8080); rep != 0x00 {
			t.Fatalf("expected connect ok, got 0x%02x", rep)
		}
		router.mu.Lock()
		last := router.dials[len(router.dials)-1]
		router.mu.Unlock()
		if last.nodeID != 9 || last.addr != "10.2.3.4:8080" {
			t.Fatalf("expected dial to node 9, got %+v", last)
		}
	})
}

func TestHTTPProxyBasicNodeRoutingAndAuth(t *testing.T) {
	t.Run("auth disabled parses corplink-node-id on CONNECT and plain HTTP forward", func(t *testing.T) {
		router := &recordingNodeRouter{
			resolveIP: "10.77.0.5",
			onConn: func(nodeID int, addr string, serverConn net.Conn) {
				br := bufio.NewReader(serverConn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body := fmt.Sprintf("node=%d host=%s", nodeID, req.Host)
				fmt.Fprintf(serverConn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			},
		}
		_, addr := startTestProxy(t, router, nil)

		// Plain HTTP forward to internal domain with per-node Basic username
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()

		cred := base64.StdEncoding.EncodeToString([]byte("corplink-node-16:corplink"))
		rawReq := "GET http://py-rule-engine.int-ack-prod.financifyx.com/health HTTP/1.1\r\n" +
			"Host: py-rule-engine.int-ack-prod.financifyx.com\r\n" +
			"Proxy-Authorization: Basic " + cred + "\r\n" +
			"Connection: close\r\n\r\n"
		if _, err := c.Write([]byte(rawReq)); err != nil {
			t.Fatalf("write req: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), "node=16") {
			t.Fatalf("unexpected response: %d %q", resp.StatusCode, string(body))
		}

		// HTTPS CONNECT with per-node Basic username
		router.mu.Lock()
		router.onConn = nil // raw echo
		router.mu.Unlock()
		c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c2.Close()
		cred2 := base64.StdEncoding.EncodeToString([]byte("corplink-node-25:x"))
		_, _ = fmt.Fprintf(c2, "CONNECT 10.9.9.9:443 HTTP/1.1\r\nHost: 10.9.9.9:443\r\nProxy-Authorization: Basic %s\r\n\r\n", cred2)
		line, err := bufio.NewReader(c2).ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("expected 200 Connection Established, got %q (err=%v)", line, err)
		}
		router.mu.Lock()
		last := router.dials[len(router.dials)-1]
		router.mu.Unlock()
		if last.nodeID != 25 || last.addr != "10.9.9.9:443" {
			t.Fatalf("expected CONNECT routed to node 25, got %+v", last)
		}
	})

	t.Run("auth enabled enforces base username and password strictly", func(t *testing.T) {
		router := &recordingNodeRouter{}
		_, addr := startTestProxy(t, router, &ProxyAuth{Username: "alice", Password: "secret"})

		sendConnect := func(basicCred string) string {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer c.Close()
			var hdr string
			if basicCred != "" {
				hdr = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(basicCred)) + "\r\n"
			}
			_, _ = fmt.Fprintf(c, "CONNECT 10.9.9.9:443 HTTP/1.1\r\nHost: 10.9.9.9:443\r\n%s\r\n", hdr)
			line, _ := bufio.NewReader(c).ReadString('\n')
			return line
		}

		if got := sendConnect(""); !strings.Contains(got, "407") {
			t.Fatalf("missing auth: want 407, got %q", got)
		}
		if got := sendConnect("corplink-node-15:secret"); !strings.Contains(got, "407") {
			t.Fatalf("missing base user: want 407, got %q", got)
		}
		if got := sendConnect("alice+corplink-node-15:wrong"); !strings.Contains(got, "407") {
			t.Fatalf("wrong password: want 407, got %q", got)
		}
		if got := sendConnect("alice+corplink-node-15:secret"); !strings.Contains(got, "200") {
			t.Fatalf("valid auth+node: want 200, got %q", got)
		}
		router.mu.Lock()
		last := router.dials[len(router.dials)-1]
		router.mu.Unlock()
		if last.nodeID != 15 {
			t.Fatalf("expected nodeID 15, got %d", last.nodeID)
		}
	})
}

func TestClientFetchPeerInfoForNodePreservesPrimaryVPNBase(t *testing.T) {
	type nodeTracker struct {
		mu         sync.Mutex
		pingHits   int
		connTokens []string
		reportHits int
	}

	makeNodeServer := func(token, assignedIP string, tr *nodeTracker) (*httptest.Server, string, uint16) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/vpn/ping":
				tr.mu.Lock()
				tr.pingHits++
				tr.mu.Unlock()
				http.SetCookie(w, &http.Cookie{Name: "vpn-token", Value: token, Path: "/"})
				_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
			case "/vpn/conn":
				tr.mu.Lock()
				tr.connTokens = append(tr.connTokens, r.Header.Get("jwt-token"))
				tr.mu.Unlock()
				if r.Header.Get("sign") == "" {
					t.Errorf("missing sign header on /vpn/conn")
				}
				resp := map[string]any{
					"code": 0,
					"data": map[string]any{
						"ip":         assignedIP,
						"ip_mask":    "24",
						"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
						"setting": map[string]any{
							"vpn_mtu":        1420,
							"vpn_dns":        "10.0.0.53",
							"vpn_route_full": []string{"0.0.0.0/0"},
						},
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
			case "/vpn/report":
				tr.mu.Lock()
				tr.reportHits++
				tr.mu.Unlock()
				_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		p, _ := strconv.Atoi(u.Port())
		return srv, u.Hostname(), uint16(p)
	}

	tr1 := &nodeTracker{}
	tr2 := &nodeTracker{}
	_, host1, port1 := makeNodeServer("tok-node-1", "10.10.1.2", tr1)
	_, host2, port2 := makeNodeServer("tok-node-2", "10.10.2.2", tr2)

	ctrlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	t.Cleanup(ctrlSrv.Close)

	confPath := filepath.Join(t.TempDir(), "config.json")
	conf, err := LoadConfig(confPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	conf.Mutate(func(c *Config) {
		c.CompanyName = "acme"
		c.Server = ctrlSrv.URL
	})
	client, err := NewClient(conf)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	node1 := VPNInfo{ID: 1, IP: host1, APIPort: port1, VPNPort: 10001, ProtocolMode: 1, Name: "Primary"}
	node2 := VPNInfo{ID: 2, IP: host2, APIPort: port2, VPNPort: 10002, ProtocolMode: 1, Name: "Secondary"}

	// Select primary node1 -> sets c.vpnBase to node1.
	selected, err := client.SelectVPN(context.Background(), []VPNInfo{node1})
	if err != nil || selected.ID != 1 {
		t.Fatalf("SelectVPN node1: err=%v selected=%+v", err, selected)
	}
	info1, err := client.FetchPeerInfo(context.Background(), "")
	if err != nil || info1.IP != "10.10.1.2" {
		t.Fatalf("FetchPeerInfo node1: err=%v info=%+v", err, info1)
	}

	// Fetch peer info for secondary node2 WITHOUT mutating c.vpnBase.
	info2, err := client.FetchPeerInfoForNode(context.Background(), node2, "")
	if err != nil || info2.IP != "10.10.2.2" {
		t.Fatalf("FetchPeerInfoForNode node2: err=%v info=%+v", err, info2)
	}

	// Primary ReportDevice MUST still hit node1, NOT node2!
	if err := client.ReportDevice(context.Background(), "10.10.1.2/24", "Full", false); err != nil {
		t.Fatalf("ReportDevice primary: %v", err)
	}
	// Secondary ReportDeviceForNode hits node2.
	if err := client.ReportDeviceForNode(context.Background(), node2, "10.10.2.2/24", "Full", true); err != nil {
		t.Fatalf("ReportDeviceForNode secondary: %v", err)
	}

	if tr1.reportHits != 1 {
		t.Fatalf("primary node1 reportHits = %d, want 1", tr1.reportHits)
	}
	if tr2.reportHits != 1 {
		t.Fatalf("secondary node2 reportHits = %d, want 1", tr2.reportHits)
	}
	if tr2.pingHits != 1 {
		t.Fatalf("secondary node2 pingHits = %d, want 1", tr2.pingHits)
	}
	if len(tr1.connTokens) != 1 || tr1.connTokens[0] != "tok-node-1" {
		t.Fatalf("node1 jwt-tokens = %v, want [tok-node-1]", tr1.connTokens)
	}
	if len(tr2.connTokens) != 1 || tr2.connTokens[0] != "tok-node-2" {
		t.Fatalf("node2 jwt-tokens = %v, want [tok-node-2]", tr2.connTokens)
	}
}
