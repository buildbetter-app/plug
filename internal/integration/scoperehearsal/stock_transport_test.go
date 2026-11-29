package scoperehearsal

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStockServerRefusesTransportConfigurationBeforeOpeningLedger(t *testing.T) {
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("PLUG_BINARY"))
	for _, tc := range []struct{ name, config, reason string }{
		{"certificate", "tls.cert_file: server.pem", "unsupported config key \"tls.cert_file\""},
		{"private_key", "tls.key_file: server.key", "unsupported config key \"tls.key_file\""},
		{"tls_section", "tls:\n  cert_file: server.pem\n  key_file: server.key", "unsupported config section \"tls\""},
		{"oidc_settings", "auth:\n  mode: authenticated\n  oidc_file: provider.json", "unsupported config key \"auth.oidc_file\""},
		{"authenticated_mode", "auth.mode: authenticated", "requires an authentication provider"},
		{"non_loopback", "auth.mode: anonymous", "anonymous server must bind a loopback address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configDir := filepath.Join(dir, ".plug")
			if err := os.Mkdir(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(dir, "ledger.db")
			config := "driver: sqlite\ndsn: " + db + "\nlisten: 192.0.2.1:0\nauthority: plug.example.test\n" + tc.config + "\n"
			if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "server")
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(output), tc.reason) {
				t.Fatalf("stock config admission: %s (exit %v), want %s", output, err, tc.reason)
			}
			if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("database touched during config refusal: %v", err)
			}
		})
	}
}
