package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The child is the consumer's own test process, solely to observe a fatal
// manifest refusal. It never impersonates bd or supplies a capable exporter.
func TestPublicBeadsPreparedSourcePinRefusals(t *testing.T) {
	const probe = "PLUG_ROUNDTRIP_SOURCE_PIN_REFUSAL_PROBE"
	if os.Getenv(probe) == "1" {
		deliveredPublicBeads(t)
		return
	}
	if !*publicSourceRuntime {
		t.Fatal("source-pin regression requires the explicit public runtime target")
	}
	versionKey := publicNativeProtocolVersionKey(t)
	deliveredPublicBeads(t)
	original, err := os.ReadFile(os.Getenv("PLUG_PUBLIC_BEADS_MANIFEST"))
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		path  []string
		value string
	}{
		{"source-commit", []string{"source", "beads", "commit"}, strings.Repeat("0", 40)},
		{"source-tree", []string{"source", "beads", "tree"}, strings.Repeat("0", 40)},
		{"version-commit", []string{"resolution", versionKey, "commit"}, strings.Repeat("0", 40)},
		{"version-build", []string{"resolution", versionKey, "build"}, "unadmitted-build"},
		{"profile", []string{"schema"}, "unadmitted-public-profile"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var manifest map[string]any
			decoder := json.NewDecoder(bytes.NewReader(original))
			decoder.UseNumber()
			if err := decoder.Decode(&manifest); err != nil {
				t.Fatal(err)
			}
			node := manifest
			for _, key := range test.path[:len(test.path)-1] {
				next, ok := node[key].(map[string]any)
				if !ok {
					t.Fatalf("delivered manifest lacks source-pin field %v", test.path)
				}
				node = next
			}
			key := test.path[len(test.path)-1]
			if value, ok := node[key].(string); !ok || value == "" || value == test.value {
				t.Fatalf("source-pin mutation did not change its intended field: %v", test.path)
			}
			node[key] = test.value
			changed, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "refused-manifest.json")
			if err := os.WriteFile(path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PLUG_PUBLIC_BEADS_MANIFEST", path)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestPublicBeadsPreparedSourcePinRefusals$", "-test.v", "-public-source-runtime")
			cmd.Env = append(os.Environ(), probe+"=1")
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(output, []byte("prepared public artifact identity does not match its manifest")) {
				t.Fatalf("consumer source-pin guard did not refuse %v: %v\n%s", test.path, err, output)
			}
			t.Logf("PUBLIC_BEADS_SOURCE_PIN_REFUSAL field=%s original_sha256=%s changed_sha256=%s exit=%d", strings.Join(test.path, "."), hash(original), hash(changed), exit.ExitCode())
		})
	}
}

// These expected wire values come from existing independent protocol data.
// Bind complete source bytes; never discover expectations from runtime output.
func publicNativeProtocolVersionKey(t *testing.T) string {
	t.Helper()
	data := publicNativeProtocolInput(t,
		"tools/roundtrip/testdata/public-companion-profile.json",
		"9389b60ccf64dd755a16b00367318b78866455cb0c1493a0b0c0532e1a6aae40")
	var profile struct {
		Schema     string `json:"schema"`
		VersionKey string `json:"version_key"`
	}
	if err := json.Unmarshal(data, &profile); err != nil || profile.Schema != "plug-public-companion/1" || strings.TrimSpace(profile.VersionKey) == "" {
		t.Fatal("pinned public companion protocol data is invalid")
	}
	return profile.VersionKey
}
