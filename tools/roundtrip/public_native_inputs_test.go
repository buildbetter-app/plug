package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func publicNativeProtocolExporterLabel(t *testing.T) string {
	t.Helper()
	data := publicNativeProtocolInput(t,
		"tools/roundtrip/testdata/public-companion-profile.json",
		"9389b60ccf64dd755a16b00367318b78866455cb0c1493a0b0c0532e1a6aae40")
	var profile struct {
		Schema   string                 `json:"schema"`
		Exporter struct{ Label string } `json:"exporter"`
	}
	if err := json.Unmarshal(data, &profile); err != nil || profile.Schema != "plug-public-companion/1" || strings.TrimSpace(profile.Exporter.Label) == "" {
		t.Fatal("pinned public companion exporter label is invalid")
	}
	return profile.Exporter.Label
}

func publicNativeProtocolInput(t *testing.T, name, wantSHA256 string) []byte {
	t.Helper()
	root, workspace := os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || workspace == "" || workspace == "." || workspace == ".." || strings.ContainsAny(workspace, "/\\") || !filepath.IsLocal(name) || filepath.ToSlash(filepath.Clean(name)) != name {
		t.Fatal("declared protocol input requires valid Bazel runfiles roots and a local source path")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		t.Fatal("Bazel runfiles root is unavailable")
	}
	data, err := os.ReadFile(filepath.Join(root, workspace, filepath.FromSlash(name)))
	if err != nil || hash(data) != wantSHA256 {
		t.Fatalf("declared protocol input is unavailable or changed: %s", name)
	}
	return data
}
