package corplink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/url"
)

const (
	signRootKeyVersion uint64 = 1
	signHashOutputSize        = 32

	signParamsListVPN    uint64 = 510 // bits 1..8
	signParamsConnectVPN uint64 = 542 // bits 1..4, 9 (jwt-token)
)

var signSecret = []byte("TOK@@AoNfRIX+3bla%")

func signingInputParams(api apiName) (uint64, bool) {
	switch api {
	case apiListVPN:
		return signParamsListVPN, true
	case apiConnectVPN:
		return signParamsConnectVPN, true
	default:
		return 0, false
	}
}

// hkdfSHA256 derives a 32-byte key using RFC 5869 HKDF-SHA256, matching
// corplink-rs hkdf_sha256(SIGN_SECRET, &[], info, 32).
func hkdfSHA256(secret, salt, info []byte) [signHashOutputSize]byte {
	var zeroSalt [sha256.Size]byte
	if len(salt) == 0 {
		salt = zeroSalt[:]
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write(info)
	expand.Write([]byte{1})

	var out [signHashOutputSize]byte
	copy(out[:], expand.Sum(nil))
	return out
}

func hmacSHA256(key, data []byte) [signHashOutputSize]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	var out [signHashOutputSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// encodeSignHeader encodes the request signature into the "v1;<base64(protobuf)>"
// wire format expected by CorpLink 3.3.x gateways:
//   - field 1 (varint): root key version (1)
//   - field 3 (varint): signing_input_params bitmask
//   - field 4 (bytes):  32-byte HMAC-SHA256 digest
func encodeSignHeader(signingParams uint64, digest [signHashOutputSize]byte) string {
	buf := make([]byte, 0, 40)
	buf = append(buf, (1<<3)|0)
	buf = binary.AppendUvarint(buf, signRootKeyVersion)
	buf = append(buf, (3<<3)|0)
	buf = binary.AppendUvarint(buf, signingParams)
	buf = append(buf, (4<<3)|2)
	buf = binary.AppendUvarint(buf, uint64(len(digest)))
	buf = append(buf, digest[:]...)
	return "v1;" + base64.StdEncoding.EncodeToString(buf)
}

type signInputs struct {
	companyName string
	deviceID    string
	method      string
	url         *url.URL
	body        []byte
	cookieBytes []byte
	csrfToken   string
	jwtToken    string
}

// signRequest builds the "sign" header for endpoints that require request
// signing, or returns ("", nil) for unsigned endpoints.
func signRequest(api apiName, in signInputs) (string, error) {
	params, ok := signingInputParams(api)
	if !ok {
		return "", nil
	}
	if in.deviceID == "" {
		return "", fmt.Errorf("device_id missing in config; required for request signing")
	}
	vpnToken := ""
	if api == apiConnectVPN {
		if in.jwtToken == "" {
			return "", fmt.Errorf("jwt-token header missing; required for connect request signing")
		}
		vpnToken = in.jwtToken
	}

	info := []byte(in.companyName + "|" + in.deviceID)
	key := hkdfSHA256(signSecret, nil, info)

	var bodyHash []byte
	if len(in.body) > 0 {
		sum := sha256.Sum256(in.body)
		bodyHash = sum[:]
	}

	fields := [10][]byte{
		nil,
		[]byte(in.method),
		[]byte(in.url.EscapedPath()),
		[]byte(in.url.RawQuery),
		bodyHash,
		in.cookieBytes,
		nil,
		[]byte(in.csrfToken),
		nil,
		[]byte(vpnToken),
	}

	var canonical []byte
	for idx := 1; idx < len(fields); idx++ {
		if (params & (1 << idx)) != 0 {
			canonical = append(canonical, fields[idx]...)
		}
	}

	digest := hmacSHA256(key[:], canonical)
	return encodeSignHeader(params, digest), nil
}
