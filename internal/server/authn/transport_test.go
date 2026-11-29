package authn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestTrustedProxyEffectiveRequestPrecedence(t *testing.T) {
	a, err := New(Config{Transport: TransportConfig{Mode: TransportTrustedProxy, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	r.RemoteAddr = "192.0.2.10:4444"
	r.Header.Set("Forwarded", `for=198.51.100.7;proto=https;host=ledger.example`)
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Header.Set("X-Forwarded-Host", "spoof.invalid")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	a.PrepareRequest(r)
	got := EffectiveRequestFor(r)
	if got.Scheme != "https" || got.Host != "ledger.example" || got.ClientIP.String() != "198.51.100.7" || !got.TrustedProxy {
		t.Fatalf("effective request=%+v", got)
	}
}

func TestTrustedProxyIgnoresHeadersFromUntrustedPeer(t *testing.T) {
	a, err := New(Config{Transport: TransportConfig{Mode: TransportTrustedProxy, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	r.RemoteAddr = "198.51.100.2:4444"
	r.Header.Set("Forwarded", `for=127.0.0.1;proto=https;host=localhost`)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "localhost")
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	a.PrepareRequest(r)
	got := EffectiveRequestFor(r)
	if got.Scheme != "http" || got.Host != "backend.invalid" || got.ClientIP.String() != "198.51.100.2" || got.TrustedProxy {
		t.Fatalf("spoofed effective request=%+v", got)
	}
}

func TestTrustedProxyNormalizesIPv4MappedPeers(t *testing.T) {
	a, err := New(Config{Transport: TransportConfig{
		Mode:           TransportTrustedProxy,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	trusted := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	trusted.RemoteAddr = "[::ffff:192.0.2.10]:4444"
	trusted.Header.Set("Forwarded", "for=198.51.100.7;proto=https;host=ledger.example")
	a.PrepareRequest(trusted)
	if got := EffectiveRequestFor(trusted); !got.TrustedProxy || got.Scheme != "https" || got.Host != "ledger.example" {
		t.Fatalf("mapped trusted peer was not normalized: %+v", got)
	}

	untrusted := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	untrusted.RemoteAddr = "[::ffff:198.51.100.2]:4444"
	untrusted.Header.Set("Forwarded", "for=127.0.0.1;proto=https;host=localhost")
	a.PrepareRequest(untrusted)
	if got := EffectiveRequestFor(untrusted); got.TrustedProxy || got.Scheme != "http" || got.Host != "backend.invalid" {
		t.Fatalf("mapped untrusted peer was admitted: %+v", got)
	}
}

func TestLegacyRequestsIgnoreForwardedHeaders(t *testing.T) {
	a, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://localhost/rpc/v1", nil)
	r.RemoteAddr = "127.0.0.1:4444"
	r.Header.Set("Forwarded", `for=198.51.100.7;proto=https;host=ledger.example`)
	a.PrepareRequest(r)
	got := EffectiveRequestFor(r)
	if got.Scheme != "http" || got.Host != "localhost" || got.ClientIP.String() != "127.0.0.1" || got.TrustedProxy {
		t.Fatalf("legacy effective request=%+v", got)
	}
}

func TestTrustedProxyAdmissionUsesEffectiveHTTPSOrigin(t *testing.T) {
	a, err := New(Config{
		Provider: providerFunc(func(context.Context, string) (model.PrincipalRef, error) {
			return model.PrincipalRef{Kind: "user", ID: "user:test"}, nil
		}),
		Transport: TransportConfig{Mode: TransportTrustedProxy, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	r.RemoteAddr = "192.0.2.10:4444"
	r.Header.Set("Plug-RPC", "1")
	r.Header.Set("Authorization", "Bearer token")
	r.Header.Set("Origin", "https://ledger.example")
	r.Header.Set("Forwarded", "for=198.51.100.7;proto=https;host=ledger.example")
	identity, err := a.AdmitHTTP(r)
	if err != nil || identity.Principal().ID != "user:test" {
		t.Fatalf("trusted proxy admission identity=%+v err=%v", identity.Principal(), err)
	}

	spoof := httptest.NewRequest(http.MethodPost, "http://backend.invalid/rpc/v1", nil)
	spoof.RemoteAddr = "198.51.100.2:4444"
	spoof.Header = r.Header.Clone()
	identity, err = a.AdmitHTTP(spoof)
	if err == nil || identity.Principal().ID != "" {
		t.Fatalf("untrusted proxy spoof was admitted identity=%+v err=%v", identity.Principal(), err)
	}
}
