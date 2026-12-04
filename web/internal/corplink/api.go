package corplink

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// URLGetCompany resolves a company code to its server domain. This endpoint
// lives on the shared corplink/volcengine host, not the per-company server.
const URLGetCompany = "https://corplink.volcengine.cn/api/match"

// Client identity constants matching upstream PinkD/corplink-rs v0.5.6+.
// Auth/session endpoints keep the Android query shape while ListVPN and
// ConnectVPN use the signed official Linux 3.3.17 query shape.
const (
	apiOS               = "Android"
	apiOSVersion        = "2"
	corplinkAppVersion  = "3.3.17"
	corplinkBuildNumber = "8135"
	userAgent           = "CorpLink/3.3.17 (linux; Linux; en)"
)

// apiName enumerates the per-company API endpoints.
type apiName int

const (
	apiLoginMethod apiName = iota
	apiTpsLoginMethod
	apiTpsTokenCheck
	apiCorplinkLoginMethod
	apiRequestEmailCode
	apiLoginEmail
	apiLoginPassword
	apiLoginPasswordV1
	apiListVPN
	apiPingVPN
	apiConnectVPN
	apiKeepAliveVPN
	apiDisconnectVPN
	apiOtp
	apiLogout
)

// apiTemplates maps each endpoint to its URL template. {{url}} is the server
// base (or VPN node base for the data-plane endpoints).
var apiTemplates = map[apiName]string{
	apiLoginMethod:         "{{url}}/api/login/setting?os={{os}}&os_version={{version}}",
	apiTpsLoginMethod:      "{{url}}/api/tpslogin/link?os={{os}}&os_version={{version}}",
	apiTpsTokenCheck:       "{{url}}/api/tpslogin/token/check?os={{os}}&os_version={{version}}",
	apiCorplinkLoginMethod: "{{url}}/api/lookup?os={{os}}&os_version={{version}}",
	apiRequestEmailCode:    "{{url}}/api/login/code/send?os={{os}}&os_version={{version}}",
	apiLoginEmail:          "{{url}}/api/login/code/verify?os={{os}}&os_version={{version}}",
	apiLoginPassword:       "{{url}}/api/login?os={{os}}&os_version={{version}}",
	apiLoginPasswordV1:     "{{url}}/api/v1/login?os={{os}}&os_version={{version}}&client_source=FeiLian",
	apiListVPN:             "{{url}}/api/vpn/list?app_version={{app_version}}&brand={{brand}}&build_number={{build_number}}&client_source={{client_source}}&language={{language}}&model={{model}}&os={{os}}&os_release={{os_release}}&os_version={{version}}&soc={{soc}}&timestamp={{timestamp}}",
	apiPingVPN:             "{{url}}/vpn/ping?os={{os}}&os_version={{version}}",
	apiConnectVPN:          "{{url}}/vpn/conn?app_version={{app_version}}&brand={{brand}}&build_number={{build_number}}&client_source={{client_source}}&language={{language}}&model={{model}}&os={{os}}&os_release={{os_release}}&os_version={{version}}&soc={{soc}}&timestamp={{timestamp}}",
	apiKeepAliveVPN:        "{{url}}/vpn/report?os={{os}}&os_version={{version}}",
	apiDisconnectVPN:       "{{url}}/vpn/report?os={{os}}&os_version={{version}}",
	apiOtp:                 "{{url}}/api/v2/p/otp?os={{os}}&os_version={{version}}",
	apiLogout:              "{{url}}/api/logout?os={{os}}&os_version={{version}}&logout_all=false",
}

// isVPNScoped reports whether the endpoint is served by the chosen VPN node
// (data-plane) rather than the company server (control-plane).
func (a apiName) isVPNScoped() bool {
	switch a {
	case apiPingVPN, apiConnectVPN, apiKeepAliveVPN, apiDisconnectVPN:
		return true
	default:
		return false
	}
}

// renderURL substitutes the template variables for the given base url.
func (a apiName) renderURL(base string) string {
	return a.renderURLAt(base, time.Now().Unix())
}

func (a apiName) renderURLAt(base string, unixSec int64) string {
	trimmed := strings.TrimRight(base, "/")
	switch a {
	case apiListVPN, apiConnectVPN:
		r := strings.NewReplacer(
			"{{url}}", trimmed,
			"{{app_version}}", encodeWhatwgQueryVal(corplinkAppVersion),
			"{{brand}}", "",
			"{{build_number}}", encodeWhatwgQueryVal(corplinkBuildNumber),
			"{{client_source}}", "FeiLian",
			"{{language}}", "en",
			"{{model}}", "",
			"{{os}}", "Linux",
			"{{os_release}}", encodeWhatwgQueryVal(linuxOSRelease()),
			"{{version}}", encodeWhatwgQueryVal(linuxOSVersion()),
			"{{soc}}", encodeWhatwgQueryVal(cpuSOC()),
			"{{timestamp}}", strconv.FormatInt(unixSec, 10),
		)
		return r.Replace(apiTemplates[a])
	default:
		r := strings.NewReplacer(
			"{{url}}", trimmed,
			"{{os}}", apiOS,
			"{{version}}", apiOSVersion,
		)
		return r.Replace(apiTemplates[a])
	}
}

// encodeWhatwgQueryVal percent-encodes characters that WHATWG URL::parse
// escapes inside a query component (spaces -> %20, controls, #, ", <, >) while
// preserving slashes and parentheses as corplink-rs's url crate does.
func encodeWhatwgQueryVal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '#' || ch == '<' || ch == '>' || ch == '%' || ch == '&' || ch == '+' {
			fmt.Fprintf(&b, "%%%02X", ch)
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func rustOSConst() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	default:
		return runtime.GOOS
	}
}

func linuxOSRelease() string {
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if val, ok := strings.CutPrefix(line, "ID="); ok {
					return strings.Trim(strings.TrimSpace(val), `"`)
				}
			}
		}
		return "linux"
	}
	return rustOSConst()
}

func linuxOSVersion() string {
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if val, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					return strings.Trim(strings.TrimSpace(val), `"`)
				}
			}
		}
		return "Linux"
	}
	return rustOSConst()
}

func cpuSOC() string {
	switch runtime.GOARCH {
	case "arm64":
		return "aarch64"
	case "amd64":
		return "x86_64"
	default:
		return runtime.GOARCH
	}
}

func (a apiName) String() string {
	if t, ok := apiTemplates[a]; ok {
		return fmt.Sprintf("api(%s)", t)
	}
	return "api(unknown)"
}
