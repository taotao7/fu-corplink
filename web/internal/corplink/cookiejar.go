package corplink

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// storedCookie is the persisted form of a cookie.
type storedCookie struct {
	Name    string    `json:"name"`
	Value   string    `json:"value"`
	Host    string    `json:"host"`
	Path    string    `json:"path"`
	Expires time.Time `json:"expires,omitempty"`
}

func (c storedCookie) expiredAt(now time.Time) bool {
	return !c.Expires.IsZero() && !c.Expires.After(now)
}

// persistentJar persists cookies to a JSON file, supports copying unexpired
// cookies across hosts (to carry the authenticated session to a VPN node), and
// renders deterministic raw Cookie header bytes without net/http's ASCII
// sanitization so non-ASCII cookies (e.g. UTF-8 device_name) match request
// signing byte-for-byte.
type persistentJar struct {
	mu   sync.Mutex
	path string
	// host -> name -> cookie
	store map[string]map[string]storedCookie
}

var _ http.CookieJar = (*persistentJar)(nil)

func newPersistentJar(path string) *persistentJar {
	j := &persistentJar{path: path, store: map[string]map[string]storedCookie{}}
	j.load()
	return j
}

func (j *persistentJar) load() {
	data, err := os.ReadFile(j.path)
	if err != nil {
		return
	}
	var flat []storedCookie
	if err := json.Unmarshal(data, &flat); err != nil {
		return
	}
	now := time.Now()
	for _, c := range flat {
		if !c.expiredAt(now) {
			j.setLocked(c)
		}
	}
}

func (j *persistentJar) persistLocked() {
	if j.path == "" {
		return
	}
	now := time.Now()
	flat := make([]storedCookie, 0)
	hosts := make([]string, 0, len(j.store))
	for h := range j.store {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		byName := j.store[h]
		names := make([]string, 0, len(byName))
		for n := range byName {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			c := byName[n]
			if !c.expiredAt(now) {
				flat = append(flat, c)
			}
		}
	}
	data, err := json.MarshalIndent(flat, "", "  ")
	if err != nil {
		return
	}
	tmp := j.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, j.path)
}

func (j *persistentJar) setLocked(c storedCookie) {
	if c.Path == "" {
		c.Path = "/"
	}
	if j.store[c.Host] == nil {
		j.store[c.Host] = map[string]storedCookie{}
	}
	j.store[c.Host][c.Name] = c
}

func (j *persistentJar) deleteLocked(host, name string) {
	if byName, ok := j.store[host]; ok {
		delete(byName, name)
		if len(byName) == 0 {
			delete(j.store, host)
		}
	}
}

// SetCookies implements http.CookieJar, honoring RFC 6265 Max-Age deletion and
// expiry semantics.
func (j *persistentJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}
	host := u.Hostname()
	now := time.Now()

	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		if c.MaxAge < 0 {
			j.deleteLocked(host, c.Name)
			continue
		}
		expires := c.Expires
		if c.MaxAge > 0 {
			expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		sc := storedCookie{
			Name:    c.Name,
			Value:   c.Value,
			Host:    host,
			Path:    c.Path,
			Expires: expires,
		}
		if sc.expiredAt(now) {
			j.deleteLocked(host, c.Name)
			continue
		}
		j.setLocked(sc)
	}
	j.persistLocked()
}

// Cookies implements http.CookieJar in deterministic name order.
func (j *persistentJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	byName := j.store[u.Hostname()]
	if len(byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(byName))
	for name, c := range byName {
		if !c.expiredAt(now) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]*http.Cookie, 0, len(names))
	for _, name := range names {
		c := byName[name]
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value, Path: c.Path})
	}
	return out
}

// cookieHeader renders the raw "Cookie" request header value for host in
// deterministic name order, preserving UTF-8 bytes verbatim.
func (j *persistentJar) cookieHeader(host string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	byName := j.store[host]
	if len(byName) == 0 {
		return ""
	}
	names := make([]string, 0, len(byName))
	for name, c := range byName {
		if !c.expiredAt(now) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		c := byName[name]
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// set inserts or replaces a single session cookie for a host.
func (j *persistentJar) set(host, name, value string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.setLocked(storedCookie{Name: name, Value: value, Host: host, Path: "/"})
	j.persistLocked()
}

// get returns the value of an unexpired cookie for a host.
func (j *persistentJar) get(host, name string) (string, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if byName, ok := j.store[host]; ok {
		if c, ok := byName[name]; ok && !c.expiredAt(time.Now()) {
			return c.Value, true
		}
	}
	return "", false
}

// copyHost copies all unexpired cookies from src onto dst without persisting yet
// (caller may merge probe Set-Cookie headers before saving, or call copyAndPersist).
func (j *persistentJar) copyHost(src, dst string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range j.store[src] {
		if c.expiredAt(now) {
			continue
		}
		c.Host = dst
		j.setLocked(c)
	}
	j.persistLocked()
}

// clear removes all stored cookies (used on logout).
func (j *persistentJar) clear() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.store = map[string]map[string]storedCookie{}
	j.persistLocked()
}
