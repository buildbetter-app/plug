package scoperehearsal

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestStockServerResolvesNodeOverAuthenticatedHTTPS(t *testing.T) {
	const dns = "plug.example.test"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ledger, migration, _ := migratedShadow(t, 1)
	store := openSQLite(t, ledger)
	// The public OIDC issuer owns issuance. Exercise the deployed restart
	// boundary with the same digest-only storage image as an issued session.
	var id [16]byte
	var secret [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	sessionID := hex.EncodeToString(id[:])
	bearer := "plg_s_" + sessionID + "_" + base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256([]byte(bearer))
	now := time.Now()
	err := store.(driver.CoreSessionStore).PutCoreSession(ctx, driver.CoreSessionRecord{
		ID: sessionID, TokenDigest: digest[:], Principal: model.PrincipalRef{Kind: "user", ID: "user:reader"}, ExpiresAt: now.Add(time.Minute),
	}, now, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	configDir := filepath.Join(dir, ".plug")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(configDir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{dns}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("fixture certificate")
	}
	write("cert.pem", certPEM)
	write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}))
	write("issuer.json", []byte(`{"issuer":"https://idp.example.test","clientId":"plug","redirectUri":"https://plug.example.test/callback","authorizationEndpoint":"https://idp.example.test/authorize","tokenEndpoint":"https://idp.example.test/token","jwksUrl":"https://idp.example.test/keys","users":{"sub":"user:reader"}}`))
	ip := privateBackend(t)
	write("config.yaml", fmt.Appendf(nil, "driver: sqlite\ndsn: %s\nlisten: '%s'\nauthority: %s\nproject: Current\nontology.source: ontology/test\nauth.mode: authenticated\nauth.oidc_file: issuer.json\ntls.cert_file: cert.pem\ntls.key_file: key.pem\n", ledger, net.JoinHostPort(ip, "0"), dns))
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("PLUG_BINARY"))
	cmd := exec.CommandContext(ctx, binary, "server")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		if err := cmd.Wait(); err != nil {
			t.Errorf("standalone server exit: %v, %s", err, stderr.String())
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	const prefix = "plug server listening on https://"
	if err != nil || !strings.HasPrefix(line, prefix) {
		t.Fatalf("missing HTTPS startup announcement: %q %v", line, err)
	}
	backend := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	if host, _, err := net.SplitHostPort(backend); err != nil || host != ip {
		t.Fatalf("unexpected bound address %q", backend)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != dns+":443" {
				return nil, fmt.Errorf("unexpected endpoint %q", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", backend)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const origin = "https://" + dns
	for _, tc := range []struct {
		path, token, host, wantLink string
		marked                      bool
		status                      int
	}{
		{"current-team", "", dns, "", false, 200},
		{"current-team", "", dns, "", true, 401},
		{"current-team", "invalid", dns, "", true, 401},
		{"missing", bearer, dns, "", true, 404},
		{"current-team", bearer, "other.example.test", "", true, 404},
		{"current-team", bearer, dns, origin + "/scope-now", true, 200},
		{"scope-now", bearer, dns, origin + "/scope-now", true, 200},
		{fmt.Sprintf("current-team?rev=%d", migration.Commitment.Revision), bearer, dns, fmt.Sprintf("%s/scope-now?rev=%d", origin, migration.Commitment.Revision), true, 200},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/"+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		req.Header.Set("Origin", origin)
		if tc.marked {
			req.Header.Set("Plug-RPC", "1")
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.StatusCode != tc.status {
			t.Fatalf("GET %s marker=%t status=%d expected=%d body=%s err=%v", tc.path, tc.marked, res.StatusCode, tc.status, body, err)
		}
		want := ""
		if tc.wantLink != "" {
			want = "<" + tc.wantLink + ">; rel=\"canonical\""
			if !json.Valid(body) || !bytes.Contains(body, []byte(`"scope-now"`)) {
				t.Fatalf("missing resolved node: %s", body)
			}
		} else if bytes.Contains(body, []byte("scope-now")) {
			t.Fatal("canonical ID disclosed")
		}
		if got := res.Header.Get("Link"); got != want {
			t.Fatalf("GET %s link %q expected %q", tc.path, got, want)
		}
	}
}

func privateBackend(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().IsPrivate() {
			return prefix.Addr().String()
		}
	}
	t.Fatal("stock DNS listener fixture requires a private non-loopback interface")
	return ""
}
