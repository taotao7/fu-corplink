package server

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
)

// handleSub serves a Mihomo / Clash YAML proxy-provider containing "飞连 · 自动优选"
// plus one per-node SOCKS5 entry for each CorpLink VPN server.
//
// Auth policy:
//   - When admin_auth_enabled is false: open without cookie or token.
//   - When admin_auth_enabled is true: requires either a valid admin session
//     cookie OR a matching ?token=<sub_token> query parameter.
func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET required")
		return
	}

	if !s.authorizeSubRequest(r) {
		writeErr(w, http.StatusUnauthorized, "admin authentication or valid subscription token required")
		return
	}

	q := r.URL.Query()
	host := strings.TrimSpace(q.Get("host"))
	port := 0
	if rawPort := strings.TrimSpace(q.Get("port")); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		port = p
	}

	ctx, cancel := s.ctx(r)
	defer cancel()
	data, err := s.mgr.RenderSubscription(ctx, host, port)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="fu-corplink.yaml"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) authorizeSubRequest(r *http.Request) bool {
	if !s.mgr.Admin().Enabled() {
		return true
	}
	if c, err := r.Cookie(adminCookieName); err == nil && s.mgr.Admin().CheckSession(c.Value) {
		return true
	}
	expected := s.mgr.Config().Snapshot().SubToken
	if expected == "" {
		return false
	}
	got := r.URL.Query().Get("token")
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}
