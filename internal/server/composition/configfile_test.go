package composition

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseConfigSupportsFlatAndNestedAliases(t *testing.T) {
	config, err := ParseConfig([]byte("storage:\n  driver: sqlite\n  dsn: '/tmp/plug.db#durable'\nserver:\n  listen: 127.0.0.1:0\n  project: demo\n  ui: false\nauth:\n  mode: anonymous\n"))
	if err != nil {
		t.Fatal(err)
	}
	if config.Driver != "sqlite" || config.DSN != "/tmp/plug.db#durable" || config.Address != "127.0.0.1:0" || config.Project != "demo" || config.UI || config.AuthMode != "anonymous" {
		t.Fatalf("parsed config=%+v", config)
	}
	flat, err := ParseConfig([]byte("driver: memory\naddress: 127.0.0.1:0\nproject: local\nui: true\n"))
	if err != nil || flat.Driver != "memory" || flat.Project != "local" || !flat.UI {
		t.Fatalf("flat config=%+v err=%v", flat, err)
	}
	if flat.Ontology != nil {
		t.Fatalf("standalone YAML unexpectedly installed ontology source: %+v", flat.Ontology)
	}

	quoted, err := ParseConfig([]byte("driver: \"memory\"\naddress: 127.0.0.1:0\nproject: \"true\"\nui: false\n"))
	if err != nil || quoted.Driver != "memory" || quoted.Project != "true" {
		t.Fatalf("quoted config=%+v err=%v", quoted, err)
	}
}

func TestTypedDefaultScopeRequiresBothTypeAndID(t *testing.T) {
	c, err := ParseConfig([]byte("defaultScope:\n  type: group\n  id: scope-one\n"))
	if err != nil || c.DefaultScope == nil || c.DefaultScope.Type != "group" || c.DefaultScope.ID != "scope-one" {
		t.Fatalf("typed default: %+v, %v", c.DefaultScope, err)
	}
	for _, invalid := range []string{"defaultScope: team", "defaultScope:\n  type: group", "defaultScope:\n  id: scope-one"} {
		if _, err := ParseConfig([]byte(invalid)); err == nil {
			t.Fatalf("accepted incomplete default scope: %q", invalid)
		}
	}
}

func TestParseConfigRejectsUnknownDuplicateAndMalformedValues(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{"unknown", "unknown_value: true\n", "unsupported config key"},
		{"duplicate alias", "listen: 127.0.0.1:0\naddress: 127.0.0.1:1\n", "duplicate config key"},
		{"duplicate nested alias", "driver: sqlite\nstorage:\n  driver: sqlite\n", "duplicate config key"},
		{"duplicate section", "storage:\n  driver: memory\nstorage:\n  dsn: ignored\n", "duplicate config section"},
		{"empty section", "storage:\n", "config section"},
		{"bad bool", "ui: maybe\n", "must be true or false"},
		{"quoted bool", "ui: \"true\"\n", "must be true or false"},
		{"retired flat key enabled", "rollback_window: true\n", "unsupported config key"},
		{"retired flat key disabled", "rollback_window: false\n", "unsupported config key"},
		{"retired nested key enabled", "server:\n  rollbackWindow: true\n", "unsupported config key"},
		{"retired nested key disabled", "server:\n  rollbackWindow: false\n", "unsupported config key"},
		{"retired nested snake case key", "server:\n  rollback_window: false\n", "unsupported config key"},
		{"retired flat camel case key", "rollbackWindow: false\n", "unsupported config key"},
		{"bad indentation", "driver: memory\n  dsn: secret\n", "invalid indentation"},
		{"flow value", "storage: {driver: sqlite}\n", "unsupported config key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(test.data))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v want %q", err, test.want)
			}
			if strings.Contains(err.Error(), "secret") || (test.name == "flow value" && strings.Contains(err.Error(), "sqlite")) {
				t.Fatalf("config value leaked in error: %v", err)
			}
		})
	}
}

func TestParseConfigRefusesUnsafeAnonymousListenerAndInvalidStorage(t *testing.T) {
	for _, data := range []string{
		"listen: 0.0.0.0:0\n",
		"listen: :0\n",
		"listen: example.invalid:0\n",
		"listen: 127.0.0.1:999999999999999999999999\n",
		"driver: memory\ndsn: secret\n",
		"driver: sqlite\n",
		"driver: postgres\n",
		"driver: unknown\n",
	} {
		_, err := ParseConfig([]byte(data))
		if err == nil {
			t.Fatalf("accepted invalid config %q", data)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("DSN leaked in error: %v", err)
		}
	}
}

func TestParseConfigSelectsOnlyProtectedInstalledOntologyIdentity(t *testing.T) {
	for _, data := range []string{
		"ontology:\n  source: ontology/b03-runtime\n",
		"ontology.source: ontology/b03-runtime\n",
	} {
		config, err := ParseConfig([]byte(data))
		if err != nil || config.Ontology == nil || config.Ontology.Source == nil {
			t.Fatalf("installed source config=%+v err=%v", config, err)
		}
		ref, err := config.Ontology.Source(config.Project)
		if err != nil || ref.ID != "ontology/b03-runtime" || !ref.Branch.IsZero() {
			t.Fatalf("installed source ref=%+v err=%v", ref, err)
		}
		if config.Ontology.Authorizer != nil || config.Ontology.ValidatingPre != nil || config.Ontology.EventContext != nil {
			t.Fatal("configuration manufactured trusted plugin capabilities")
		}
	}
	for _, data := range []string{
		"ontology:\n  source: bead/not-ontology\n",
		"ontology.source: ''\n",
		"ontology.source: 'ontology/with space'\n",
		"ontology.source: true\n",
		"ontology.source: ontology/one\nontology:\n  source: ontology/two\n",
		"ontology:\n  authorizer: allow\n",
	} {
		if _, err := ParseConfig([]byte(data)); err == nil {
			t.Fatalf("accepted invalid installed source configuration %q", data)
		}
	}
}

func TestParseConfigValidatesTransportModesAndAuthGuardrail(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"missing mode", "transport:\n  trusted_proxies: [192.0.2.0/24]\n", "transport mode"},
		{"trusted empty", "auth.mode: authenticated\ntransport:\n  mode: trusted-proxy\n  trusted_proxies: []\n", "malformed config value"},
		{"trusted invalid CIDR", "auth.mode: authenticated\ntransport:\n  mode: trusted-proxy\n  trusted_proxies: [not-a-cidr]\n", "valid CIDRs"},
		{"native missing cert", "auth.mode: authenticated\ntransport:\n  mode: native-tls\n", "cert_file"},
		{"anonymous guardrail", "transport:\n  mode: trusted-proxy\n  trusted_proxies: [192.0.2.0/24]\n", "requires auth.mode authenticated"},
		{"unknown mode", "auth.mode: authenticated\ntransport:\n  mode: plain\n  trusted_proxies: [192.0.2.0/24]\n", "native-tls or trusted-proxy"},
		{"explicit empty mode", "auth.mode: authenticated\ntransport:\n  mode: \"\"\n", "transport mode must be native-tls or trusted-proxy"},
		{"empty transport section", "auth.mode: authenticated\ntransport:\n", "transport mode must be native-tls or trusted-proxy"},
		{"empty transport map", "auth.mode: authenticated\ntransport: {}\n", "transport mode must be native-tls or trusted-proxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%v want %q", err, tc.want)
			}
		})
	}
}

func TestNormalizeTransportLoadsGeneratedCertificateAndEnforcesTLS12(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"ledger.example"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"ledger.example"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := normalizeTransport(&TransportConfig{Mode: "native-tls", CertFile: certPath, KeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	if config.TLS == nil || config.TLS.MinVersion != tls.VersionTLS12 || len(config.TLS.Certificates) != 1 {
		t.Fatalf("loaded TLS config=%+v", config.TLS)
	}
}
