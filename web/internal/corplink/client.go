package corplink

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const vpnProbeTimeout = 10 * time.Second

// errLoggedOut signals that the server reported the session as logged out and
// the caller should reset state and (optionally) retry after re-login.
type errLoggedOut struct{ msg string }

func (e *errLoggedOut) Error() string { return "operation failed because of logout: " + e.msg }

// IsLoggedOut reports whether err indicates a server-side session logout.
func IsLoggedOut(err error) bool {
	var e *errLoggedOut
	return errors.As(err, &e)
}

// Client speaks the corplink protocol for a single configured account.
type Client struct {
	conf    *Config
	hc      *http.Client
	probeHC *http.Client
	jar     *persistentJar

	mu            sync.Mutex
	timeOffsetSec int    // server clock skew, from the Date header
	vpnBase       string // current VPN-node base url for data-plane calls
}

// NewClient builds a client from config, loading any persisted cookie jar and
// seeding the device cookies. Note: hc.Jar is intentionally nil so request()
// controls raw Cookie header bytes deterministically for request signing.
func NewClient(conf *Config) (*Client, error) {
	jar := newPersistentJar(conf.CookieFile())

	c := &Client{
		conf: conf,
		jar:  jar,
	}
	tr := &http.Transport{
		Proxy: c.proxyFunc,
		// the corplink gateway presents a cert signed by its own CA
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	c.hc = &http.Client{
		Timeout:       15 * time.Second,
		Transport:     tr,
		CheckRedirect: noRedirect,
	}
	c.probeHC = &http.Client{
		Timeout:       vpnProbeTimeout,
		Transport:     tr,
		CheckRedirect: noRedirect,
	}
	if snap := conf.Snapshot(); snap.Server != "" {
		c.seedDeviceCookies(snap.Server, snap.DeviceID, snap.DeviceName)
	}
	return c, nil
}

func (c *Client) proxyFunc(*http.Request) (*url.URL, error) {
	up := c.conf.UpstreamProxyConfig()
	if up == nil || !up.Enabled() {
		return nil, nil
	}
	return up.ProxyURL(), nil
}

// SetUpstreamProxy parses raw and stores it atomically on the shared config so
// both API calls and subsequent WireGuard tunnels pick it up safely.
func (c *Client) SetUpstreamProxy(raw string) error {
	cfg, err := ParseUpstreamProxy(raw)
	if err != nil {
		return err
	}
	c.conf.setUpstreamProxyConfig(cfg)
	return nil
}

// UpstreamProxy returns the active upstream proxy config (may be nil).
func (c *Client) UpstreamProxy() *UpstreamProxyConfig {
	return c.conf.UpstreamProxyConfig()
}

// SetServer sets (or changes) the company server base url and seeds the device
// cookies for it.
func (c *Client) SetServer(server string) {
	var devID, devName string
	c.conf.Mutate(func(cfg *Config) {
		cfg.Server = server
		devID = cfg.DeviceID
		devName = cfg.DeviceName
	})
	c.seedDeviceCookies(server, devID, devName)
}

func (c *Client) seedDeviceCookies(server, deviceID, deviceName string) {
	host, err := hostOf(server)
	if err != nil {
		return
	}
	if deviceID != "" {
		c.jar.set(host, "device_id", deviceID)
	}
	if deviceName != "" {
		c.jar.set(host, "device_name", deviceName)
	}
}

// SyncDeviceCookies writes the config's current device_id and device_name
// cookies onto the configured company server host.
func (c *Client) SyncDeviceCookies() {
	snap := c.conf.Snapshot()
	if snap.Server == "" {
		return
	}
	c.seedDeviceCookies(snap.Server, snap.DeviceID, snap.DeviceName)
}

// HasSession reports whether the cookie jar holds any unexpired server-issued
// session cookie (other than the locally seeded device_id/device_name cookies)
// for the configured company server.
func (c *Client) HasSession() bool {
	server := c.conf.Snapshot().Server
	if server == "" {
		return false
	}
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" {
		return false
	}
	for _, ck := range c.jar.Cookies(u) {
		if ck.Name != "device_id" && ck.Name != "device_name" && ck.Value != "" {
			return true
		}
	}
	return false
}

// ClearCookies wipes all persisted cookies and re-seeds the current device_id
// and device_name cookies for the configured company server.
func (c *Client) ClearCookies() {
	c.jar.clear()
	c.SyncDeviceCookies()
}

func hostOf(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("no host in url %q", rawURL)
	}
	return u.Hostname(), nil
}

// request issues an API call, attaches deterministic cookies / csrf-token /
// jwt-token / v1 request signature headers, and decodes the standard envelope.
func (c *Client) request(ctx context.Context, api apiName, body map[string]any, out any) (*rawResp, error) {
	return c.requestWithBase(ctx, api, "", body, out)
}

// requestWithBase is like request, but when baseOverride is non-empty uses it
// directly instead of c.vpnBase or conf.Server. This lets per-node data-plane
// calls target a specific node endpoint without mutating c.vpnBase.
func (c *Client) requestWithBase(ctx context.Context, api apiName, baseOverride string, body map[string]any, out any) (*rawResp, error) {
	snap := c.conf.Snapshot()
	base := baseOverride
	if base == "" {
		base = snap.Server
		if api.isVPNScoped() {
			c.mu.Lock()
			base = c.vpnBase
			c.mu.Unlock()
		}
	}
	if base == "" {
		return nil, fmt.Errorf("server url missing for %s", api)
	}
	reqURL := api.renderURL(base)
	parsedURL, err := url.Parse(reqURL)
	if err != nil {
		return nil, fmt.Errorf("invalid url for %s: %w", api, err)
	}

	var bodyBytes []byte
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("serialize body for %s: %w", api, err)
		}
	}

	host := parsedURL.Hostname()
	cookieHdr := c.jar.cookieHeader(host)
	csrfToken, _ := c.jar.get(host, "csrf-token")

	// Official /vpn/conn sends signing field 9 as jwt-token (read once so the
	// signed value and transmitted header never diverge).
	jwtToken := ""
	if api == apiConnectVPN {
		tok, ok := c.jar.get(host, "vpn-token")
		if !ok || tok == "" {
			return nil, fmt.Errorf("vpn-token cookie missing; required for connect request signing")
		}
		jwtToken = tok
	}

	signHdr, err := signRequest(api, signInputs{
		companyName: snap.CompanyName,
		deviceID:    snap.DeviceID,
		method:      method,
		url:         parsedURL,
		body:        bodyBytes,
		cookieBytes: []byte(cookieHdr),
		csrfToken:   csrfToken,
		jwtToken:    jwtToken,
	})
	if err != nil {
		return nil, err
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookieHdr != "" {
		req.Header["Cookie"] = []string{cookieHdr}
	}
	if csrfToken != "" {
		req.Header.Set("csrf-token", csrfToken)
	}
	if jwtToken != "" {
		req.Header.Set("jwt-token", jwtToken)
	}
	if signHdr != "" {
		req.Header.Set("sign", signHdr)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s failed: %w", api, err)
	}
	defer resp.Body.Close()

	c.jar.SetCookies(parsedURL, resp.Cookies())
	c.parseTimeOffset(resp)

	if resp.StatusCode >= 400 {
		return nil, &errLoggedOut{msg: fmt.Sprintf("bad resp code: %s", resp.Status)}
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response for %s: %w", api, err)
	}
	// Endpoints like /api/logout reply with a redirect / empty body.
	if len(bytes.TrimSpace(data)) == 0 {
		return &rawResp{Code: 0}, nil
	}
	var raw rawResp
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse envelope for %s: %s: %w", api, string(data), err)
	}
	if raw.Code == 0 && out != nil && len(raw.Data) > 0 {
		if err := json.Unmarshal(raw.Data, out); err != nil {
			return nil, fmt.Errorf("parse data for %s: %w", api, err)
		}
	}
	return &raw, nil
}

// parseTimeOffset records the difference between server and local time from the
// HTTP Date header, so TOTP codes can be corrected for clock skew.
func (c *Client) parseTimeOffset(resp *http.Response) {
	dateStr := resp.Header.Get("Date")
	if dateStr == "" {
		return
	}
	serverTime, err := http.ParseTime(dateStr)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.timeOffsetSec = int(serverTime.Sub(time.Now()).Seconds())
	c.mu.Unlock()
}

// GetCompany resolves a company code to its server domain (and zh/en names).
func GetCompany(ctx context.Context, code string) (*respCompany, error) {
	return GetCompanyWithProxy(ctx, code, nil)
}

// GetCompanyWithProxy is like GetCompany but routes the dispatch lookup through
// the given upstream proxy.
func GetCompanyWithProxy(ctx context.Context, code string, proxy *UpstreamProxyConfig) (*respCompany, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	if proxy != nil && proxy.Enabled() {
		if u := proxy.ProxyURL(); u != nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	hc := &http.Client{Timeout: 15 * time.Second, Transport: tr}
	buf, _ := json.Marshal(map[string]any{"code": code})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, URLGetCompany, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	httpResp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get company: %w", err)
	}
	defer httpResp.Body.Close()
	var envelope resp[respCompany]
	if err := json.NewDecoder(httpResp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("parse company resp: %w", err)
	}
	if envelope.Code != 0 || envelope.Data == nil {
		msg := envelope.Message
		if msg == "" {
			msg = "failed to fetch company info"
		}
		return nil, errors.New(msg)
	}
	return envelope.Data, nil
}

// --- Login methods -------------------------------------------------------

// LoginMethods is the set of available login options surfaced to the UI.
type LoginMethods struct {
	LoginOrders     []string         `json:"login_orders"`
	LoginEnableLDAP bool             `json:"login_enable_ldap"`
	LoginEnable     bool             `json:"login_enable"`
	TPS             []TpsLoginOption `json:"tps"`
}

// TpsLoginOption is a third-party SSO login option.
type TpsLoginOption struct {
	Alias    string `json:"alias"`
	LoginURL string `json:"login_url"`
	Token    string `json:"token"`
}

// GetLoginMethods fetches the enabled login methods plus any SSO options.
func (c *Client) GetLoginMethods(ctx context.Context) (*LoginMethods, error) {
	var lm respLoginMethod
	if _, err := c.request(ctx, apiLoginMethod, nil, &lm); err != nil {
		return nil, err
	}
	out := &LoginMethods{
		LoginOrders:     lm.LoginOrders,
		LoginEnableLDAP: lm.LoginEnableLDAP,
		LoginEnable:     lm.LoginEnable,
	}
	var tps []respTpsLoginMethod
	if _, err := c.request(ctx, apiTpsLoginMethod, nil, &tps); err == nil {
		for _, t := range tps {
			out.TPS = append(out.TPS, TpsLoginOption{Alias: t.Alias, LoginURL: t.LoginURL, Token: t.Token})
		}
	}
	return out, nil
}

// LoginWithPassword performs a password login for feilian, feilian_v1, or ldap.
// accountType (when non-empty) overrides the feilian_v1 account_type ("userid"
// by default, e.g. "email").
func (c *Client) LoginWithPassword(ctx context.Context, username, password, platform string, accountType ...string) error {
	if platform == "" {
		platform = PlatformCorplink
	}
	accType := ""
	if len(accountType) > 0 {
		accType = strings.TrimSpace(accountType[0])
	}
	c.conf.Mutate(func(cfg *Config) {
		cfg.Username = username
		cfg.Platform = platform
		if accType != "" {
			cfg.AccountType = accType
		}
	})

	if platform == PlatformCorplinkV1 {
		return c.loginV1(ctx, username, password)
	}

	// Match corplink-rs: pre-login /api/lookup seeds expected session state on
	// deployments that enforce lookup-before-login.
	_, _ = c.request(ctx, apiCorplinkLoginMethod, map[string]any{
		"forget_password": false,
		"user_name":       username,
	}, nil)

	body := map[string]any{"user_name": username}
	switch platform {
	case PlatformLDAP:
		body["platform"] = PlatformLDAP
		body["password"] = password
	case PlatformCorplink:
		if len(password) != 64 {
			password = sha256Hex(password)
		}
		body["password"] = password
	default:
		return fmt.Errorf("invalid platform %q", platform)
	}

	var login respLogin
	raw, err := c.request(ctx, apiLoginPassword, body, &login)
	if err != nil {
		return err
	}
	if raw.Code != 0 {
		return errors.New(orDefault(raw.Message, "login with password failed"))
	}
	return c.finalizeLoginWithURL(ctx, login.URL)
}

// loginV1 performs the newer feilian v1 login with an AES-encrypted password.
func (c *Client) loginV1(ctx context.Context, username, password string) error {
	if password == "" {
		return fmt.Errorf("platform feilian_v1 requires a password")
	}
	enc, err := feilianV1EncryptPassword(password)
	if err != nil {
		return err
	}
	body := map[string]any{
		"login_scene":  PlatformCorplink,
		"account_type": c.conf.AccountTypeOrDefault(),
		"account":      username,
		"password":     enc,
	}
	var v1 respLoginV1
	raw, err := c.request(ctx, apiLoginPasswordV1, body, &v1)
	if err != nil {
		return err
	}
	if raw.Code != 0 {
		return errors.New(orDefault(raw.Message, "v1 login failed"))
	}
	if v1.Result != "success" {
		return fmt.Errorf("v1 login returned unexpected result: %s", v1.Result)
	}
	return c.finalizeLoginWithURL(ctx, "")
}

// RequestEmailCode asks the server to send a login code to the user's email.
func (c *Client) RequestEmailCode(ctx context.Context, username string) error {
	c.conf.Mutate(func(cfg *Config) { cfg.Username = username })
	body := map[string]any{
		"forget_password": false,
		"code_type":       "email",
		"user_name":       username,
	}
	_, err := c.request(ctx, apiRequestEmailCode, body, nil)
	return err
}

// LoginWithEmail verifies an emailed login code.
func (c *Client) LoginWithEmail(ctx context.Context, username, code string) error {
	c.conf.Mutate(func(cfg *Config) { cfg.Username = username })
	body := map[string]any{
		"forget_password": false,
		"code_type":       "email",
		"code":            code,
	}
	var login respLogin
	raw, err := c.request(ctx, apiLoginEmail, body, &login)
	if err != nil {
		return err
	}
	if raw.Code != 0 {
		return fmt.Errorf("failed to login with email code: %s", orDefault(raw.Message, "unknown error"))
	}
	return c.finalizeLoginWithURL(ctx, login.URL)
}

// CheckTpsToken checks a third-party SSO login token once.
// Returns (redirectURL, pending, err): pending is true ONLY when the server
// reports code 3040 or "用户未登录" (awaiting browser approval); any other
// non-zero code (e.g. invalidated/expired ticket) returns a real error.
func (c *Client) CheckTpsToken(ctx context.Context, token string, alias ...string) (string, bool, error) {
	body := map[string]any{"token": token}
	var login respLogin
	raw, err := c.request(ctx, apiTpsTokenCheck, body, &login)
	if err != nil {
		return "", false, err
	}
	if raw.Code != 0 {
		if raw.Code == 3040 || raw.Message == "用户未登录" {
			return "", true, nil
		}
		return "", false, errors.New(orDefault(raw.Message, fmt.Sprintf("tps token check failed (code %d)", raw.Code)))
	}
	if len(alias) > 0 && strings.TrimSpace(alias[0]) != "" {
		p := strings.TrimSpace(alias[0])
		c.conf.Mutate(func(cfg *Config) { cfg.Platform = p })
	}
	if err := c.finalizeLoginWithURL(ctx, login.URL); err != nil {
		return "", false, err
	}
	return login.URL, false, nil
}

// finalizeLoginWithURL extracts a TOTP secret from loginURL if present, or
// best-effort fetches /api/v2/p/otp, and persists the config.
func (c *Client) finalizeLoginWithURL(ctx context.Context, loginURL string) error {
	secret := ""
	if loginURL != "" {
		secret = otpSecretFromURI(loginURL)
	}
	if secret == "" {
		if uri, err := c.requestOtpURI(ctx); err == nil && uri != "" {
			secret = otpSecretFromURI(uri)
		}
	}
	if secret != "" {
		c.conf.Mutate(func(cfg *Config) { cfg.Code = secret })
	}
	return c.conf.Save()
}

// requestOtpURI fetches the otpauth uri carrying the TOTP secret.
func (c *Client) requestOtpURI(ctx context.Context) (string, error) {
	var otp respOtp
	raw, err := c.request(ctx, apiOtp, map[string]any{}, &otp)
	if err != nil {
		return "", err
	}
	if raw.Code != 0 {
		return "", errors.New(orDefault(raw.Message, "request otp failed"))
	}
	return otp.URL, nil
}

func otpSecretFromURI(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	return u.Query().Get("secret")
}

// genOTP generates the current 6-digit TOTP code, corrected for server clock
// skew. Returns an empty string when no secret is configured.
func (c *Client) genOTP() (string, error) {
	code := c.conf.Snapshot().Code
	if code == "" {
		return "", nil
	}
	key, err := b32Decode(strings.ToUpper(code))
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}
	c.mu.Lock()
	offset := c.timeOffsetSec / totpTimeStep
	c.mu.Unlock()
	slot := totpOffset(key, offset)
	return fmt.Sprintf("%06d", slot.code), nil
}

// HasOTPSecret reports whether a TOTP secret is configured.
func (c *Client) HasOTPSecret() bool { return c.conf.Snapshot().Code != "" }

// --- VPN nodes & endpoint discovery --------------------------------------

type vpnProbeResult struct {
	latencyMS int64
	cookies   []*http.Cookie
}

// vpnEndpointURL constructs https://<host>:<apiPort> from the server URL's
// scheme without inheriting any path, query, or fragment from conf.Server.
func vpnEndpointURL(serverRaw, host string, apiPort uint16) (*url.URL, error) {
	if serverRaw == "" {
		return nil, fmt.Errorf("server url is required to configure vpn endpoint")
	}
	serverURL, err := url.Parse(serverRaw)
	if err != nil || serverURL.Scheme == "" || serverURL.Hostname() == "" {
		return nil, fmt.Errorf("invalid server url %q", serverRaw)
	}
	cleanHost := strings.TrimSpace(host)
	if strings.HasPrefix(cleanHost, "[") && strings.HasSuffix(cleanHost, "]") {
		cleanHost = cleanHost[1 : len(cleanHost)-1]
	}
	if cleanHost == "" {
		return nil, fmt.Errorf("empty vpn endpoint host")
	}
	return &url.URL{
		Scheme: serverURL.Scheme,
		Host:   net.JoinHostPort(cleanHost, strconv.Itoa(int(apiPort))),
	}, nil
}

// ListVPN fetches the available VPN nodes, filtered to supported protocols.
func (c *Client) ListVPN(ctx context.Context) ([]VPNInfo, error) {
	var vpns []VPNInfo
	raw, err := c.request(ctx, apiListVPN, nil, &vpns)
	if err != nil {
		return nil, err
	}
	switch raw.Code {
	case 0:
		filtered := vpns[:0]
		for _, v := range vpns {
			if v.ProtocolMode == 1 || v.ProtocolMode == 2 {
				v.LatencyMS = 0
				filtered = append(filtered, v)
			}
		}
		return filtered, nil
	case 101:
		return nil, c.loggedOut(orDefault(raw.Message, "logout required"))
	default:
		return nil, fmt.Errorf("list vpn failed with code %d: %s", raw.Code, raw.Message)
	}
}

// pingNode probes a candidate VPN node without mutating c.vpnBase or c.jar, so
// multiple nodes can be probed in true parallel without polluting cookie state.
func (c *Client) pingNode(ctx context.Context, host string, apiPort uint16) (*vpnProbeResult, error) {
	snap := c.conf.Snapshot()
	endpointURL, err := vpnEndpointURL(snap.Server, host, apiPort)
	if err != nil {
		return nil, err
	}
	serverHost, err := hostOf(snap.Server)
	if err != nil {
		return nil, err
	}
	cookieHdr := c.jar.cookieHeader(serverHost)

	pctx, cancel := context.WithTimeout(ctx, vpnProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, apiPingVPN.renderURL(endpointURL.String()), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if cookieHdr != "" {
		req.Header["Cookie"] = []string{cookieHdr}
	}

	started := time.Now()
	resp, err := c.probeHC.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vpn probe request failed: %w", err)
	}
	defer resp.Body.Close()

	respCookies := resp.Cookies()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read vpn probe body: %w", err)
	}
	latency := time.Since(started).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vpn probe returned HTTP %s", resp.Status)
	}
	var raw rawResp
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse vpn probe response: %w", err)
	}
	if raw.Code != 0 {
		return nil, fmt.Errorf("ping vpn failed with code %d: %s", raw.Code, raw.Message)
	}
	return &vpnProbeResult{
		latencyMS: latency,
		cookies:   respCookies,
	}, nil
}

// ProbeLatencies pings every node concurrently (bounded worker pool, lock-free
// per probe) and fills in LatencyMS (-1 on timeout/error).
func (c *Client) ProbeLatencies(ctx context.Context, vpns []VPNInfo) []VPNInfo {
	type result struct {
		idx     int
		latency int64
	}
	results := make(chan result, len(vpns))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range vpns {
		wg.Add(1)
		go func(idx int, v VPNInfo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := c.pingNode(ctx, v.IP, v.APIPort)
			latency := int64(-1)
			if err == nil {
				latency = res.latencyMS
			}
			results <- result{idx: idx, latency: latency}
		}(i, vpns[i])
	}
	go func() { wg.Wait(); close(results) }()
	for r := range results {
		vpns[r.idx].LatencyMS = r.latency
	}
	return vpns
}

// prepareVPNEndpoint copies unexpired control-plane cookies from conf.Server
// onto the selected VPN node host and sets c.vpnBase for subsequent data-plane
// calls.
func (c *Client) prepareVPNEndpoint(host string, apiPort uint16) (*url.URL, error) {
	serverRaw := c.conf.Snapshot().Server
	endpointURL, err := vpnEndpointURL(serverRaw, host, apiPort)
	if err != nil {
		return nil, err
	}
	srcHost, err := hostOf(serverRaw)
	if err != nil {
		return nil, err
	}
	c.jar.copyHost(srcHost, endpointURL.Hostname())
	c.mu.Lock()
	c.vpnBase = strings.TrimRight(endpointURL.String(), "/")
	c.mu.Unlock()
	return endpointURL, nil
}

// FetchPeerInfo performs the signed WireGuard handshake exchange with the
// active node, sending our configured public key, OTP, and jwt-token header.
func (c *Client) FetchPeerInfo(ctx context.Context, otpOverride string) (*respWgInfo, error) {
	return c.fetchPeerInfoWithBase(ctx, "", "", otpOverride)
}

// FetchPeerInfoWithKey is like FetchPeerInfo but uses an explicit WireGuard
// public key (e.g. an ephemeral per-tunnel keypair for true make-before-break
// rotation). When pubKey is empty it falls back to conf.PublicKey.
func (c *Client) FetchPeerInfoWithKey(ctx context.Context, pubKey, otpOverride string) (*respWgInfo, error) {
	return c.fetchPeerInfoWithBase(ctx, "", pubKey, otpOverride)
}

// FetchPeerInfoForNode probes node via /vpn/ping (capturing its node-issued
// vpn-token cookie), copies control-plane session cookies onto the node host,
// and executes the signed /vpn/conn handshake against that specific node
// WITHOUT mutating c.vpnBase (so primary-tunnel ReportDevice calls are never
// redirected onto a secondary node). Callers should serialize concurrent calls.
func (c *Client) FetchPeerInfoForNode(ctx context.Context, node VPNInfo, otpOverride string) (*respWgInfo, error) {
	return c.FetchPeerInfoForNodeWithKey(ctx, node, "", otpOverride)
}

// FetchPeerInfoForNodeWithKey is like FetchPeerInfoForNode with an explicit
// per-tunnel WireGuard public key (falling back to conf.PublicKey if empty).
func (c *Client) FetchPeerInfoForNodeWithKey(ctx context.Context, node VPNInfo, pubKey, otpOverride string) (*respWgInfo, error) {
	serverRaw := c.conf.Snapshot().Server
	endpointURL, err := vpnEndpointURL(serverRaw, node.IP, node.APIPort)
	if err != nil {
		return nil, err
	}
	srcHost, err := hostOf(serverRaw)
	if err != nil {
		return nil, err
	}

	pingRes, pingErr := c.pingNode(ctx, node.IP, node.APIPort)
	c.jar.copyHost(srcHost, endpointURL.Hostname())
	if pingRes != nil && len(pingRes.cookies) > 0 {
		c.jar.SetCookies(endpointURL, pingRes.cookies)
	}

	base := strings.TrimRight(endpointURL.String(), "/")
	info, err := c.fetchPeerInfoWithBase(ctx, base, pubKey, otpOverride)
	if err != nil && pingErr != nil && strings.Contains(err.Error(), "vpn-token cookie missing") {
		return nil, fmt.Errorf("%w (node ping failed: %v)", err, pingErr)
	}
	return info, err
}

func (c *Client) fetchPeerInfoWithBase(ctx context.Context, baseOverride, pubKeyOverride, otpOverride string) (*respWgInfo, error) {
	otp := otpOverride
	if otp == "" {
		var err error
		if otp, err = c.genOTP(); err != nil {
			return nil, err
		}
	}
	pubKey := pubKeyOverride
	if pubKey == "" {
		pubKey = c.conf.Snapshot().PublicKey
	}
	body := map[string]any{
		"public_key": pubKey,
		"otp":        otp,
	}
	var info respWgInfo
	raw, err := c.requestWithBase(ctx, apiConnectVPN, baseOverride, body, &info)
	if err != nil {
		return nil, err
	}
	switch raw.Code {
	case 0:
		return &info, nil
	case 101:
		return nil, c.loggedOut(orDefault(raw.Message, "logout required"))
	default:
		return nil, fmt.Errorf("fetch peer info failed with code %d: %s", raw.Code, raw.Message)
	}
}

// activateNode prepares the data-plane base and merges any probe Set-Cookie
// headers returned by the selected node (such as node-issued vpn-token).
func (c *Client) activateNode(v VPNInfo, probeCookies []*http.Cookie) error {
	endpointURL, err := c.prepareVPNEndpoint(v.IP, v.APIPort)
	if err != nil {
		return err
	}
	if len(probeCookies) > 0 {
		c.jar.SetCookies(endpointURL, probeCookies)
	}
	return nil
}

// ReportDevice sends a connect (type 100) or disconnect (type 101) status
// report to the active primary node for the given tunnel address / mode.
func (c *Client) ReportDevice(ctx context.Context, address, mode string, disconnect bool) error {
	return c.reportDeviceWithBase(ctx, "", "", address, mode, disconnect)
}

// ReportDeviceWithKey is like ReportDevice using the session's WireGuard public
// key (falling back to conf.PublicKey when pubKey is empty).
func (c *Client) ReportDeviceWithKey(ctx context.Context, pubKey, address, mode string, disconnect bool) error {
	return c.reportDeviceWithBase(ctx, "", pubKey, address, mode, disconnect)
}

// ReportDeviceForNode sends a connect or disconnect status report to a specific
// VPN node endpoint without touching c.vpnBase.
func (c *Client) ReportDeviceForNode(ctx context.Context, node VPNInfo, address, mode string, disconnect bool) error {
	return c.ReportDeviceForNodeWithKey(ctx, node, "", address, mode, disconnect)
}

// ReportDeviceForNodeWithKey is like ReportDeviceForNode with an explicit
// session WireGuard public key.
func (c *Client) ReportDeviceForNodeWithKey(ctx context.Context, node VPNInfo, pubKey, address, mode string, disconnect bool) error {
	endpointURL, err := vpnEndpointURL(c.conf.Snapshot().Server, node.IP, node.APIPort)
	if err != nil {
		return err
	}
	return c.reportDeviceWithBase(ctx, strings.TrimRight(endpointURL.String(), "/"), pubKey, address, mode, disconnect)
}

func (c *Client) reportDeviceWithBase(ctx context.Context, baseOverride, pubKeyOverride, address, mode string, disconnect bool) error {
	reportType := "100"
	api := apiKeepAliveVPN
	if disconnect {
		reportType = "101"
		api = apiDisconnectVPN
	}
	pubKey := pubKeyOverride
	if pubKey == "" {
		pubKey = c.conf.Snapshot().PublicKey
	}
	body := map[string]any{
		"ip":         address,
		"public_key": pubKey,
		"mode":       mode,
		"type":       reportType,
	}
	raw, err := c.requestWithBase(ctx, api, baseOverride, body, nil)
	if err != nil {
		return err
	}
	if raw.Code != 0 {
		return fmt.Errorf("report device failed with code %d: %s", raw.Code, raw.Message)
	}
	return nil
}

// Logout signs out the current terminal (best-effort) and clears cookies.
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.request(ctx, apiLogout, nil, nil)
	c.ClearCookies()
	return err
}

// LogoutGraceful performs terminal logout on shutdown when using feilian_v1 so
// server-side concurrent terminal slots are released cleanly.
func (c *Client) LogoutGraceful(ctx context.Context) {
	snap := c.conf.Snapshot()
	if snap.Platform != PlatformCorplinkV1 || snap.Server == "" {
		return
	}
	if _, err := c.request(ctx, apiLogout, nil, nil); err != nil {
		log.Printf("feilian_v1 graceful logout failed: %v", err)
		return
	}
	c.jar.clear()
}

func (c *Client) loggedOut(msg string) error { return &errLoggedOut{msg: msg} }

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
