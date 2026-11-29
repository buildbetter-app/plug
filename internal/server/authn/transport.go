package authn

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// TransportMode selects how an HTTP listener establishes the request scheme.
// An empty mode preserves the historical direct HTTP/TLS behavior.
type TransportMode string

const (
	TransportNativeTLS    TransportMode = "native-tls"
	TransportTrustedProxy TransportMode = "trusted-proxy"
)

// TransportConfig is the authenticated HTTP transport policy. The composition
// package validates the complete config before opening storage and supplies
// parsed proxy prefixes here.
type TransportConfig struct {
	Mode           TransportMode
	TrustedProxies []netip.Prefix
}

// EffectiveRequest contains the request authority after applying the selected
// transport policy. ClientIP is the forwarded client address only when the
// immediate TCP peer matched a configured trusted proxy. Otherwise it is the
// socket peer address.
type EffectiveRequest struct {
	Scheme       string
	Host         string
	ClientIP     netip.Addr
	SocketPeer   netip.Addr
	TrustedProxy bool
}

type effectiveRequestKey struct{}

// PrepareRequest applies the configured transport policy to r. It is safe to
// call more than once. The effective host is reflected in the request Host
// field so existing handlers use one authority, while the effective scheme
// and client address remain available through the accessors below.
func (a *Authenticator) PrepareRequest(r *http.Request) *http.Request {
	if r == nil {
		return nil
	}
	if _, ok := r.Context().Value(effectiveRequestKey{}).(EffectiveRequest); ok {
		return r
	}
	info := effectiveRequest(r, a.transport)
	ctx := context.WithValue(r.Context(), effectiveRequestKey{}, info)
	prepared := r.WithContext(ctx)
	if info.TrustedProxy {
		prepared.Host = info.Host
	}
	*r = *prepared
	return r
}

// EffectiveRequestFor returns the metadata installed by PrepareRequest. A
// request created outside a network listener still gets the historical values.
func EffectiveRequestFor(r *http.Request) EffectiveRequest {
	if r == nil {
		return EffectiveRequest{Scheme: "http"}
	}
	if info, ok := r.Context().Value(effectiveRequestKey{}).(EffectiveRequest); ok {
		return info
	}
	peer, _ := peerIP(r.RemoteAddr)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return EffectiveRequest{Scheme: scheme, Host: r.Host, ClientIP: peer, SocketPeer: peer}
}

// EffectiveScheme is the scheme used by Host/Origin and URL checks.
func EffectiveScheme(r *http.Request) string { return EffectiveRequestFor(r).Scheme }

// EffectiveHost is the authority used by Host/Origin checks.
func EffectiveHost(r *http.Request) string { return EffectiveRequestFor(r).Host }

// EffectiveClientIP is the client address used by transport posture checks.
func EffectiveClientIP(r *http.Request) netip.Addr { return EffectiveRequestFor(r).ClientIP }

func effectiveRequest(r *http.Request, config TransportConfig) EffectiveRequest {
	peer, _ := peerIP(r.RemoteAddr)
	result := EffectiveRequest{Scheme: "http", Host: r.Host, ClientIP: peer, SocketPeer: peer}
	if r.TLS != nil {
		result.Scheme = "https"
	}
	if config.Mode != TransportTrustedProxy || !peer.IsValid() || !trustedPeer(peer, config.TrustedProxies) {
		return result
	}
	result.TrustedProxy = true
	forwarded := forwardedFields(r.Header)
	if proto := validScheme(forwarded["proto"]); proto != "" {
		result.Scheme = proto
	} else if proto := validScheme(firstForwardedValue(r.Header, "X-Forwarded-Proto")); proto != "" {
		result.Scheme = proto
	}
	if host := validAuthority(forwarded["host"]); host != "" {
		result.Host = host
	} else if host := validAuthority(firstForwardedValue(r.Header, "X-Forwarded-Host")); host != "" {
		result.Host = host
	}
	if client := validForwardedIP(forwarded["for"]); client.IsValid() {
		result.ClientIP = client
	} else if client := validForwardedIP(firstForwardedValue(r.Header, "X-Forwarded-For")); client.IsValid() {
		result.ClientIP = client
	}
	return result
}

func trustedPeer(peer netip.Addr, prefixes []netip.Prefix) bool {
	peer = peer.Unmap()
	for _, prefix := range prefixes {
		prefix = normalizePrefix(prefix)
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	addr := prefix.Addr()
	if addr.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}

func validScheme(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "http" || value == "https" {
		return value
	}
	return ""
}

func validAuthority(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	if _, _, err := authority(value); err != nil {
		return ""
	}
	return value
}

func validForwardedIP(value string) netip.Addr {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}
	}
	if strings.HasPrefix(value, "[") {
		if end := strings.IndexByte(value, ']'); end >= 0 {
			value = value[1:end]
		}
	} else if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSpace(value)
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func firstForwardedValue(header http.Header, name string) string {
	values := header.Values(name)
	if len(values) == 0 {
		return ""
	}
	value := strings.TrimSpace(strings.Split(values[0], ",")[0])
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	return value
}

// forwardedFields takes the first standard Forwarded element. It accepts the
// first occurrence of each parameter and ignores malformed parameter values.
func forwardedFields(header http.Header) map[string]string {
	result := make(map[string]string)
	value := firstForwardedElement(header.Values("Forwarded"))
	for _, parameter := range splitForwarded(value, ';') {
		key, raw, ok := strings.Cut(parameter, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !ok || key == "" || raw == "" {
			continue
		}
		raw = strings.TrimSpace(raw)
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			unquoted, err := strconv.Unquote(raw)
			if err != nil {
				continue
			}
			raw = unquoted
		}
		if _, exists := result[key]; !exists {
			result[key] = raw
		}
	}
	return result
}

func firstForwardedElement(values []string) string {
	for _, value := range values {
		parts := splitForwarded(value, ',')
		if len(parts) != 0 && strings.TrimSpace(parts[0]) != "" {
			return parts[0]
		}
	}
	return ""
}

func splitForwarded(value string, separator byte) []string {
	var result []string
	start := 0
	quoted := false
	escaped := false
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			if quoted {
				escaped = !escaped
			}
		case '"':
			if !escaped {
				quoted = !quoted
			}
			escaped = false
		default:
			escaped = false
		}
		if value[i] == separator && !quoted {
			result = append(result, value[start:i])
			start = i + 1
		}
	}
	return append(result, value[start:])
}
