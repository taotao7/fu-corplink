package corplink

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// Route modes select which route list returned by the server is applied to the
// tunnel. "full" mimics a global tunnel (server-supplied full routes), "split"
// only routes the intranet ranges the server advertises.
const (
	RouteModeFull  = "full"
	RouteModeSplit = "split"
)

// Login platforms understood by the upstream corplink/feilian backend.
const (
	PlatformLDAP       = "ldap"
	PlatformCorplink   = "feilian"
	PlatformCorplinkV1 = "feilian_v1"
	PlatformOIDC       = "OIDC"
	PlatformLark       = "lark"
)

// VPN node selection strategies.
const (
	StrategyDefault = "default"
	StrategyLatency = "latency"
)

const (
	defaultDeviceNamePrefix = "DollarOS"
	// LegacyDefaultDeviceID is md5("DollarOS"), produced by earlier builds that
	// derived device_id deterministically from the fixed default device name.
	// Every default deployment shared this ID and kicked each other on the
	// CorpLink gateway even across different user accounts.
	LegacyDefaultDeviceID = "689d0ce0db60b6900c45cfd93f74f2c8"
	defaultSocksListen    = "0.0.0.0:8989"
	defaultAccountType    = "userid"
	cookieFileSuffix      = "cookies.json"
)

// Config is the on-disk configuration. It is shared between the corplink client
// (which uses the upstream-facing fields) and the web control panel (which
// exposes the operator-facing proxy/admin fields). It is persisted as pretty
// JSON next to the binary's working directory.
type Config struct {
	// identity / upstream
	CompanyName string `json:"company_name"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	Platform    string `json:"platform,omitempty"`
	AccountType string `json:"account_type,omitempty"`
	PollTPSAuth bool   `json:"poll_tps_auth,omitempty"`
	Code        string `json:"code,omitempty"` // base32 TOTP secret
	Server      string `json:"server,omitempty"`

	// device
	DeviceName     string `json:"device_name,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	AndroidRelease string `json:"android_release,omitempty"`
	SecurityPatch  string `json:"security_patch,omitempty"`

	// wireguard keypair (base64, standard encoding)
	PublicKey  string `json:"public_key,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`

	// node selection & route policy
	VPNServerID          int       `json:"vpn_server_id"`
	VPNServerName        string    `json:"vpn_server_name,omitempty"`
	VPNSelectStrategy    string    `json:"vpn_select_strategy,omitempty"`
	RouteMode            string    `json:"route_mode,omitempty"`
	VPNAdditionalRoutes  []string  `json:"vpn_additional_routes,omitempty"`
	VPNAdditionalDomains []string  `json:"vpn_additional_domains,omitempty"`
	VPNAllowedRoutes     *[]string `json:"vpn_allowed_routes,omitempty"`
	VPNDisallowedRoutes  []string  `json:"vpn_disallowed_routes,omitempty"`
	ForceProtocol        string    `json:"force_protocol,omitempty"`

	// proxy (data plane) — the mixed HTTP/SOCKS5 listener
	SocksListen      string `json:"socks_listen,omitempty"`
	SocksUDPEnabled  bool   `json:"socks_udp_enabled,omitempty"`
	ProxyAuthEnabled bool   `json:"proxy_auth_enabled,omitempty"`
	ProxyUsername    string `json:"proxy_username,omitempty"`
	ProxyPassword    string `json:"proxy_password,omitempty"`

	// UpstreamProxy routes ALL of fu-corplink's own egress — the corplink API
	// calls, DNS resolution and the WireGuard transport (TCP via CONNECT /
	// SOCKS5) — through an upstream HTTP/SOCKS5 proxy.
	UpstreamProxy string `json:"upstream_proxy,omitempty"`

	// admin (control plane auth gate)
	AdminAuthEnabled bool   `json:"admin_auth_enabled,omitempty"`
	AdminUsername    string `json:"admin_username,omitempty"`
	AdminPassword    string `json:"admin_password,omitempty"`

	// subscription export (Bowel / Mihomo / Clash provider)
	SubToken      string `json:"sub_token,omitempty"`
	SubExportPath string `json:"sub_export_path,omitempty"`

	// misc
	StrictMode bool `json:"strict_mode,omitempty"`

	// runtime-only, never serialized
	upstreamProxy atomic.Pointer[UpstreamProxyConfig]
	path          string
	mu            sync.Mutex
}

// ConfigSnapshot is a value copy of Config's serializable fields safe to read
// without holding Config.mu.
type ConfigSnapshot struct {
	CompanyName          string
	Username             string
	Password             string
	Platform             string
	AccountType          string
	PollTPSAuth          bool
	Code                 string
	Server               string
	DeviceName           string
	DeviceID             string
	AndroidRelease       string
	SecurityPatch        string
	PublicKey            string
	PrivateKey           string
	VPNServerID          int
	VPNServerName        string
	VPNSelectStrategy    string
	RouteMode            string
	VPNAdditionalRoutes  []string
	VPNAdditionalDomains []string
	VPNAllowedRoutes     *[]string
	VPNDisallowedRoutes  []string
	ForceProtocol        string
	SocksListen          string
	SocksUDPEnabled      bool
	ProxyAuthEnabled     bool
	ProxyUsername        string
	ProxyPassword        string
	UpstreamProxy        string
	AdminAuthEnabled     bool
	AdminUsername        string
	AdminPassword        string
	SubToken             string
	SubExportPath        string
	StrictMode           bool
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringsPtr(in *[]string) *[]string {
	if in == nil {
		return nil
	}
	cp := make([]string, len(*in))
	copy(cp, *in)
	return &cp
}

// Snapshot returns an immutable copy of all configuration fields under lock.
func (c *Config) Snapshot() ConfigSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ConfigSnapshot{
		CompanyName:          c.CompanyName,
		Username:             c.Username,
		Password:             c.Password,
		Platform:             c.Platform,
		AccountType:          c.AccountType,
		PollTPSAuth:          c.PollTPSAuth,
		Code:                 c.Code,
		Server:               c.Server,
		DeviceName:           c.DeviceName,
		DeviceID:             c.DeviceID,
		AndroidRelease:       c.AndroidRelease,
		SecurityPatch:        c.SecurityPatch,
		PublicKey:            c.PublicKey,
		PrivateKey:           c.PrivateKey,
		VPNServerID:          c.VPNServerID,
		VPNServerName:        c.VPNServerName,
		VPNSelectStrategy:    c.VPNSelectStrategy,
		RouteMode:            c.RouteMode,
		VPNAdditionalRoutes:  cloneStrings(c.VPNAdditionalRoutes),
		VPNAdditionalDomains: cloneStrings(c.VPNAdditionalDomains),
		VPNAllowedRoutes:     cloneStringsPtr(c.VPNAllowedRoutes),
		VPNDisallowedRoutes:  cloneStrings(c.VPNDisallowedRoutes),
		ForceProtocol:        c.ForceProtocol,
		SocksListen:          c.SocksListen,
		SocksUDPEnabled:      c.SocksUDPEnabled,
		ProxyAuthEnabled:     c.ProxyAuthEnabled,
		ProxyUsername:        c.ProxyUsername,
		ProxyPassword:        c.ProxyPassword,
		UpstreamProxy:        c.UpstreamProxy,
		AdminAuthEnabled:     c.AdminAuthEnabled,
		AdminUsername:        c.AdminUsername,
		AdminPassword:        c.AdminPassword,
		SubToken:             c.SubToken,
		SubExportPath:        c.SubExportPath,
		StrictMode:           c.StrictMode,
	}
}

// RouteModeOrDefault returns the configured route mode or the default ("full").
func (s ConfigSnapshot) RouteModeOrDefault() string {
	if s.RouteMode == RouteModeSplit {
		return RouteModeSplit
	}
	return RouteModeFull
}

// AccountTypeOrDefault returns the configured feilian_v1 account_type or "userid".
func (s ConfigSnapshot) AccountTypeOrDefault() string {
	if t := strings.TrimSpace(s.AccountType); t != "" {
		return t
	}
	return defaultAccountType
}

// Mutate runs fn while holding c.mu.
func (c *Config) Mutate(fn func(c *Config)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(c)
}

// LoadConfig reads the config from file, applying defaults and persisting back
// any generated fields (device id, wireguard keypair, default proxy listen).
// A missing or empty file is treated as a fresh config.
func LoadConfig(path string) (*Config, error) {
	c := &Config{path: path}
	data, err := os.ReadFile(path)
	switch {
	case err == nil && len(strings.TrimSpace(string(data))) > 0:
		if err := json.Unmarshal(data, c); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		c.path = path
	case err != nil && !os.IsNotExist(err):
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	changed, err := c.ensureDefaults()
	if err != nil {
		return nil, err
	}
	if changed {
		if err := c.Save(); err != nil {
			return nil, err
		}
	}
	if c.UpstreamProxy != "" {
		if up, perr := ParseUpstreamProxy(c.UpstreamProxy); perr == nil {
			c.upstreamProxy.Store(up)
		}
	}
	return c, nil
}

func generateDeviceID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate device_id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func defaultDeviceNameForID(deviceID string) string {
	if len(deviceID) >= 8 {
		return defaultDeviceNamePrefix + "-" + deviceID[:8]
	}
	return defaultDeviceNamePrefix
}

// HasLegacyDefaultDeviceID reports whether the config still uses the shared
// deterministic device_id md5("DollarOS") from earlier builds.
func (c *Config) HasLegacyDefaultDeviceID() bool {
	return c.Snapshot().DeviceID == LegacyDefaultDeviceID
}

// ResetDeviceIdentity assigns a fresh random device_id (and refreshes the
// default DollarOS device_name, while preserving any custom user-chosen name)
// and persists the config when backed by a file path.
func (c *Config) ResetDeviceIdentity() (string, string, error) {
	newID, err := generateDeviceID()
	if err != nil {
		return "", "", err
	}
	var newName, path string
	c.mu.Lock()
	c.DeviceID = newID
	if c.DeviceName == "" || c.DeviceName == defaultDeviceNamePrefix || strings.HasPrefix(c.DeviceName, defaultDeviceNamePrefix+"-") {
		c.DeviceName = defaultDeviceNameForID(newID)
	}
	newName = c.DeviceName
	path = c.path
	c.mu.Unlock()
	if path != "" {
		if err := c.Save(); err != nil {
			return "", "", err
		}
	}
	return newID, newName, nil
}

// ensureDefaults fills in any missing generated fields and reports whether the
// config was modified (and therefore needs persisting).
func (c *Config) ensureDefaults() (bool, error) {
	changed := false
	if c.DeviceID == "" {
		id, err := generateDeviceID()
		if err != nil {
			return changed, err
		}
		c.DeviceID = id
		changed = true
	}
	if c.DeviceName == "" {
		c.DeviceName = defaultDeviceNameForID(c.DeviceID)
		changed = true
	}
	c.initAndroidDevice(&changed)
	if c.SocksListen == "" {
		c.SocksListen = defaultSocksListen
		changed = true
	}
	if c.RouteMode == "" {
		c.RouteMode = RouteModeFull
		changed = true
	}
	if c.VPNSelectStrategy == "" {
		c.VPNSelectStrategy = StrategyDefault
		changed = true
	}
	switch {
	case c.PrivateKey != "" && c.PublicKey == "":
		pub, err := PublicKeyFromPrivate(c.PrivateKey)
		if err != nil {
			return changed, err
		}
		c.PublicKey = pub
		changed = true
	case c.PrivateKey == "":
		pub, priv, err := GenerateKeypair()
		if err != nil {
			return changed, err
		}
		c.PublicKey, c.PrivateKey = pub, priv
		changed = true
	}
	return changed, nil
}

func (c *Config) initAndroidDevice(changed *bool) {
	if c.AndroidRelease == "" {
		c.AndroidRelease = androidModels[0].release
		*changed = true
	}
	if c.SecurityPatch == "" {
		c.SecurityPatch = androidPatchDates[0]
		*changed = true
	}
}

// Validate checks the minimal required fields for the client to operate.
func (c *Config) Validate() error {
	snap := c.Snapshot()
	if snap.PrivateKey == "" || snap.PublicKey == "" {
		return fmt.Errorf("wireguard keypair missing")
	}
	return nil
}

// Save persists the config atomically as pretty JSON.
func (c *Config) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return fmt.Errorf("config file path missing")
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("serialize config: %w", err)
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write config %s: %w", tmp, err)
	}
	return os.Rename(tmp, c.path)
}

// Path returns the config file path.
func (c *Config) Path() string { return c.path }

// UpstreamProxyConfig returns the parsed upstream proxy (may be nil).
func (c *Config) UpstreamProxyConfig() *UpstreamProxyConfig { return c.upstreamProxy.Load() }

// setUpstreamProxyConfig atomically stores the parsed upstream proxy.
func (c *Config) setUpstreamProxyConfig(up *UpstreamProxyConfig) {
	c.upstreamProxy.Store(up)
}

// CookieFile returns the sibling cookie jar path used to persist the session.
func (c *Config) CookieFile() string {
	dir := filepath.Dir(c.path)
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "corplink_"+cookieFileSuffix)
}

// RouteModeOrDefault returns the configured route mode or the default.
func (c *Config) RouteModeOrDefault() string {
	return c.Snapshot().RouteModeOrDefault()
}

// AccountTypeOrDefault returns the configured feilian_v1 account_type or "userid".
func (c *Config) AccountTypeOrDefault() string {
	return c.Snapshot().AccountTypeOrDefault()
}
