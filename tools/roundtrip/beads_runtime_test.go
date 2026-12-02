package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

var publicSourceRuntime = flag.Bool("public-source-runtime", false, "Require the independently delivered public Beads artifact")

func TestPublicSourceRuntime(t *testing.T) {
	if !*publicSourceRuntime {
		t.Fatal("public source runtime target requires -public-source-runtime")
	}
	deliveredPublicBeads(t)
	TestHarnessGenuinePublicCompleteAndPartialProducerControls(t)
	TestPublicPostgresPartialSnapshotImport(t)
}

const beadsCommit = "682ca798dab448803ea9b74f7da3715c21d8c3ae"
const beadsTree = "9d026de307ee915953b247cf42758d0c53303574"

func deliveredPublicBeads(t *testing.T) {
	t.Helper()
	options := struct{ Binary, SHA256, BuildRun string }{Binary: os.Getenv("PLUG_PUBLIC_BEADS_BINARY"), SHA256: os.Getenv("PLUG_PUBLIC_BEADS_SHA256"), BuildRun: os.Getenv("PLUG_PUBLIC_BEADS_BUILD_RUN")}
	manifest := os.Getenv("PLUG_PUBLIC_BEADS_MANIFEST")
	for name, value := range map[string]string{"PLUG_PUBLIC_BEADS_BINARY": options.Binary, "PLUG_PUBLIC_BEADS_SHA256": options.SHA256, "PLUG_PUBLIC_BEADS_BUILD_RUN": options.BuildRun, "PLUG_PUBLIC_BEADS_MANIFEST": manifest} {
		if value == "" {
			t.Fatalf("required delivered public artifact evidence is missing: %s", name)
		}
	}
	if !filepath.IsAbs(options.Binary) || !filepath.IsAbs(manifest) {
		t.Fatal("public artifact paths must be prepared absolute paths")
	}
	if build, err := strconv.ParseUint(options.BuildRun, 10, 64); err != nil || build == 0 || strconv.FormatUint(build, 10) != options.BuildRun {
		t.Fatal("public artifact build run must be an immutable decimal run ID")
	}
	for _, c := range options.SHA256 {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatal("public artifact digest must be lower-case SHA256")
		}
	}
	if len(options.SHA256) != 64 {
		t.Fatal("public artifact digest must be lower-case SHA256")
	}
	data, err := os.ReadFile(manifest)
	if err != nil || len(data) > 1<<20 {
		t.Fatal("verified public artifact manifest is unavailable or invalid")
	}
	// External manifest wire names are source-controlled protocol data.
	profileData, err := os.ReadFile("testdata/public-companion-profile.json")
	var profile struct {
		Schema   string `json:"schema"`
		Exporter struct {
			TargetKey string `json:"target_key"`
			Label     string `json:"label"`
			Binary    string `json:"binary"`
		} `json:"exporter"`
		VersionKey string `json:"version_key"`
	}
	if err != nil || json.Unmarshal(profileData, &profile) != nil || profile.Schema == "" || profile.Exporter.TargetKey == "" || profile.Exporter.Label == "" || profile.Exporter.Binary == "" || profile.VersionKey == "" {
		t.Fatal("public companion protocol data is unavailable or invalid")
	}
	var identity struct {
		Schema string `json:"schema"`
		Source map[string]struct {
			Commit string `json:"commit"`
			Tree   string `json:"tree"`
		} `json:"source"`
		Targets map[string]struct {
			Label  string `json:"label"`
			Binary string `json:"binary"`
		} `json:"targets"`
		Artifacts map[string]struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
			Mode   string `json:"mode"`
		} `json:"artifacts"`
		Build struct {
			Run string `json:"run_id"`
		} `json:"build"`
		Resolution map[string]json.RawMessage `json:"resolution"`
	}
	if err := json.Unmarshal(data, &identity); err != nil {
		t.Fatalf("verified public artifact manifest is invalid: %v", err)
	}
	artifact := identity.Artifacts[profile.Exporter.Binary]
	target := identity.Targets[profile.Exporter.TargetKey]
	var version struct {
		Commit string `json:"commit"`
		Build  string `json:"build"`
	}
	if err := json.Unmarshal(identity.Resolution[profile.VersionKey], &version); err != nil {
		t.Fatalf("verified public artifact version is invalid: %v", err)
	}
	if identity.Schema != profile.Schema || identity.Source["beads"].Commit != beadsCommit || identity.Source["beads"].Tree != beadsTree || target.Label != profile.Exporter.Label || target.Binary != profile.Exporter.Binary || artifact.SHA256 != options.SHA256 || artifact.Mode != "0o755" || artifact.Size <= 0 || identity.Build.Run != options.BuildRun || version.Commit != beadsCommit || version.Build != "public-"+beadsCommit {
		t.Fatal("prepared public artifact identity does not match its manifest")
	}
	info, err := os.Lstat(options.Binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o755 || info.Size() != artifact.Size {
		t.Fatal("prepared public executable mode or size does not match its manifest")
	}
	binary, err := os.ReadFile(options.Binary)
	if err != nil || hash(binary) != options.SHA256 {
		t.Fatal("prepared public executable bytes do not match the manifest")
	}
	t.Logf("PUBLIC_BEADS_ARTIFACT build_run=%s binary_sha256=%s manifest_sha256=%s", options.BuildRun, options.SHA256, hash(data))
}
