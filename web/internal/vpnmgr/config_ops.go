package vpnmgr

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"strings"

	"corplink-web/internal/corplink"
)

// CompanyInfo is returned to the UI after resolving a company code.
type CompanyInfo struct {
	CompanyName string `json:"company_name"`
	ZhName      string `json:"zh_name"`
	EnName      string `json:"en_name"`
	Server      string `json:"server"`
}

// SetCompany resolves a company code to its server and persists it, seeding the
// client for subsequent login calls.
func (m *Manager) SetCompany(ctx context.Context, code string) (*CompanyInfo, error) {
	info, err := corplink.GetCompanyWithProxy(ctx, code, m.client.UpstreamProxy())
	if err != nil {
		return nil, err
	}
	server := info.Domain
	if server == "" {
		return nil, fmt.Errorf("company %q has no server domain", code)
	}
	m.conf.Mutate(func(cfg *corplink.Config) {
		cfg.CompanyName = code
	})
	m.client.SetServer(server)
	if err := m.conf.Save(); err != nil {
		return nil, err
	}
	return &CompanyInfo{
		CompanyName: code,
		ZhName:      info.ZhName,
		EnName:      info.EnName,
		Server:      server,
	}, nil
}

// ConfigView is the operator-editable subset of config exposed to the UI.
type ConfigView struct {
	SocksListen          string    `json:"socks_listen"`
	VPNServerID          int       `json:"vpn_server_id"`
	VPNServerName        string    `json:"vpn_server_name"`
	VPNSelectStrategy    string    `json:"vpn_select_strategy"`
	RouteMode            string    `json:"route_mode"`
	VPNAdditionalRoutes  []string  `json:"vpn_additional_routes"`
	VPNAdditionalDomains []string  `json:"vpn_additional_domains"`
	VPNAllowedRoutes     *[]string `json:"vpn_allowed_routes"`
	VPNDisallowedRoutes  []string  `json:"vpn_disallowed_routes"`
	ForceProtocol        string    `json:"force_protocol"`
	UpstreamProxy        string    `json:"upstream_proxy"`
	AccountType          string    `json:"account_type"`
	PollTPSAuth          bool      `json:"poll_tps_auth"`
	SubToken             string    `json:"sub_token"`
	SubExportPath        string    `json:"sub_export_path"`
	AdminAuthEnabled     bool      `json:"admin_auth_enabled"`
	CompanyName          string    `json:"company_name"`
	Username             string    `json:"username"`
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// ConfigView returns the current editable config.
func (m *Manager) ConfigView() ConfigView {
	snap := m.conf.Snapshot()
	return ConfigView{
		SocksListen:          snap.SocksListen,
		VPNServerID:          snap.VPNServerID,
		VPNServerName:        snap.VPNServerName,
		VPNSelectStrategy:    snap.VPNSelectStrategy,
		RouteMode:            snap.RouteModeOrDefault(),
		VPNAdditionalRoutes:  nonNilStrings(snap.VPNAdditionalRoutes),
		VPNAdditionalDomains: nonNilStrings(snap.VPNAdditionalDomains),
		VPNAllowedRoutes:     snap.VPNAllowedRoutes,
		VPNDisallowedRoutes:  nonNilStrings(snap.VPNDisallowedRoutes),
		ForceProtocol:        snap.ForceProtocol,
		UpstreamProxy:        snap.UpstreamProxy,
		AccountType:          snap.AccountTypeOrDefault(),
		PollTPSAuth:          snap.PollTPSAuth,
		SubToken:             snap.SubToken,
		SubExportPath:        snap.SubExportPath,
		AdminAuthEnabled:     snap.AdminAuthEnabled,
		CompanyName:          snap.CompanyName,
		Username:             snap.Username,
	}
}

// ConfigUpdate carries optional config fields to update (nil = leave unchanged).
type ConfigUpdate struct {
	SocksListen          *string   `json:"socks_listen"`
	VPNServerID          *int      `json:"vpn_server_id"`
	VPNServerName        *string   `json:"vpn_server_name"`
	VPNSelectStrategy    *string   `json:"vpn_select_strategy"`
	RouteMode            *string   `json:"route_mode"`
	VPNAdditionalRoutes  *[]string `json:"vpn_additional_routes"`
	VPNAdditionalDomains *[]string `json:"vpn_additional_domains"`
	// ClearAllowedRoutes resets vpn_allowed_routes back to nil (allow all)
	// when sent from the UI, while VPNAllowedRoutes = &[]string{} sets an
	// explicit empty allowlist (allow none).
	ClearAllowedRoutes  bool      `json:"clear_allowed_routes"`
	VPNAllowedRoutes    *[]string `json:"vpn_allowed_routes"`
	VPNDisallowedRoutes *[]string `json:"vpn_disallowed_routes"`
	ForceProtocol       *string   `json:"force_protocol"`
	UpstreamProxy       *string   `json:"upstream_proxy"`
	AccountType         *string   `json:"account_type"`
	PollTPSAuth         *bool     `json:"poll_tps_auth"`
	SubToken            *string   `json:"sub_token"`
	SubExportPath       *string   `json:"sub_export_path"`
}

func validateCIDRList(field string, list []string) ([]string, error) {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q in %s: %w", s, field, err)
		}
		out = append(out, p.Masked().String())
	}
	return out, nil
}

func cleanDomainList(list []string) []string {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// UpdateConfig validates and applies a partial config update and persists it.
func (m *Manager) UpdateConfig(u ConfigUpdate) error {
	var addRoutes []string
	if u.VPNAdditionalRoutes != nil {
		var err error
		if addRoutes, err = validateCIDRList("vpn_additional_routes", *u.VPNAdditionalRoutes); err != nil {
			return err
		}
	}
	var allowRoutes *[]string
	if !u.ClearAllowedRoutes && u.VPNAllowedRoutes != nil {
		cleaned, err := validateCIDRList("vpn_allowed_routes", *u.VPNAllowedRoutes)
		if err != nil {
			return err
		}
		allowRoutes = &cleaned
	}
	var disallowRoutes []string
	if u.VPNDisallowedRoutes != nil {
		var err error
		if disallowRoutes, err = validateCIDRList("vpn_disallowed_routes", *u.VPNDisallowedRoutes); err != nil {
			return err
		}
	}
	if u.UpstreamProxy != nil {
		trimmed := strings.TrimSpace(*u.UpstreamProxy)
		if err := m.client.SetUpstreamProxy(trimmed); err != nil {
			return err
		}
	}

	m.conf.Mutate(func(cfg *corplink.Config) {
		if u.SocksListen != nil && strings.TrimSpace(*u.SocksListen) != "" {
			cfg.SocksListen = strings.TrimSpace(*u.SocksListen)
		}
		if u.VPNServerID != nil {
			cfg.VPNServerID = *u.VPNServerID
		}
		if u.VPNServerName != nil {
			cfg.VPNServerName = strings.TrimSpace(*u.VPNServerName)
		}
		if u.VPNSelectStrategy != nil {
			switch *u.VPNSelectStrategy {
			case corplink.StrategyDefault, corplink.StrategyLatency:
				cfg.VPNSelectStrategy = *u.VPNSelectStrategy
			}
		}
		if u.RouteMode != nil {
			switch *u.RouteMode {
			case corplink.RouteModeFull, corplink.RouteModeSplit:
				cfg.RouteMode = *u.RouteMode
			}
		}
		if u.VPNAdditionalRoutes != nil {
			cfg.VPNAdditionalRoutes = addRoutes
		}
		if u.VPNAdditionalDomains != nil {
			cfg.VPNAdditionalDomains = cleanDomainList(*u.VPNAdditionalDomains)
		}
		if u.ClearAllowedRoutes {
			cfg.VPNAllowedRoutes = nil
		} else if u.VPNAllowedRoutes != nil {
			cfg.VPNAllowedRoutes = allowRoutes
		}
		if u.VPNDisallowedRoutes != nil {
			cfg.VPNDisallowedRoutes = disallowRoutes
		}
		if u.ForceProtocol != nil {
			fp := strings.ToLower(strings.TrimSpace(*u.ForceProtocol))
			switch fp {
			case "", "udp", "tcp":
				cfg.ForceProtocol = fp
			}
		}
		if u.UpstreamProxy != nil {
			cfg.UpstreamProxy = strings.TrimSpace(*u.UpstreamProxy)
		}
		if u.AccountType != nil {
			cfg.AccountType = strings.TrimSpace(*u.AccountType)
		}
		if u.PollTPSAuth != nil {
			cfg.PollTPSAuth = *u.PollTPSAuth
		}
		if u.SubToken != nil {
			cfg.SubToken = strings.TrimSpace(*u.SubToken)
		}
		if u.SubExportPath != nil {
			cfg.SubExportPath = strings.TrimSpace(*u.SubExportPath)
		}
	})
	if err := m.conf.Save(); err != nil {
		return err
	}
	if u.SocksListen != nil {
		m.mu.Lock()
		running := m.proxy != nil
		m.mu.Unlock()
		if running {
			if err := m.StartProxy(); err != nil {
				log.Printf("rebind proxy after socks_listen update failed: %v", err)
			}
		}
	}
	if m.conf.Snapshot().SubExportPath != "" {
		if err := m.ExportSubscriptionFile(context.Background()); err != nil {
			log.Printf("export subscription file failed: %v", err)
		}
	}
	return nil
}
