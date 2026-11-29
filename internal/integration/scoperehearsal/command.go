package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

type specification struct {
	OntologyID string                `json:"ontologyId"`
	Candidate  json.RawMessage       `json:"candidate"`
	Membership scopemigration.Config `json:"membership"`
}

type report struct {
	Commitment            scopemigration.Commitment `json:"commitment"`
	Scopes                int                       `json:"scopes"`
	Memberships           int                       `json:"memberships"`
	RetainedHistorySHA256 string                    `json:"retainedHistorySHA256"`
	Timings               map[string]time.Duration  `json:"timingsNanoseconds"`
}

func Run(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("scope-rehearsal", flag.ContinueOnError)
	backup := flags.String("sqlite-backup", "", "existing SQLite backup to read")
	specFile := flags.String("spec", "", "migration specification JSON")
	output := flags.String("out", "", "new directory for the shadow database, plan and verified report")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *backup == "" || *specFile == "" || *output == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: scope-rehearsal -sqlite-backup FILE -spec FILE -out NEW_DIRECTORY")
	}
	var spec specification
	raw, err := os.ReadFile(*specFile)
	if err != nil {
		return err
	}
	decode := json.NewDecoder(bytes.NewReader(raw))
	decode.DisallowUnknownFields()
	if err := decode.Decode(&spec); err != nil {
		return fmt.Errorf("invalid specification: %w", err)
	}
	if decode.Decode(new(any)) != io.EOF || spec.OntologyID == "" || len(spec.Candidate) == 0 {
		return fmt.Errorf("specification requires one candidate ontology and its protected source ID")
	}
	info, err := os.Stat(*backup)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("expected an existing SQLite backup file")
	}
	// Creating the directory is the exclusive claim. Nothing in an existing
	// directory, including the input backup, can become a write target.
	if err := os.Mkdir(*output, 0700); err != nil {
		return err
	}
	shadow := filepath.Join(*output, "shadow.sqlite")
	start := time.Now()
	const copyDB = `
from pathlib import Path
import sqlite3, sys
uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
src = sqlite3.connect(uri, uri=True)
try:
    with open(sys.argv[2], "xb"):
        pass
    dst = sqlite3.connect(sys.argv[2])
    try:
        src.backup(dst)
    finally:
        dst.close()
finally:
    src.close()
`
	command := exec.CommandContext(ctx, "python3", "-c", copyDB, *backup, shadow)
	if result, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("SQLite backup: %w: %s", err, result)
	}
	copyTime := time.Since(start)
	openStore := func(ctx context.Context) (driver.Store, error) {
		return (sqlite.Driver{}).Open(ctx, driver.Config{DSN: shadow})
	}
	result, plan, err := rehearse(ctx, openStore, spec)
	if err != nil {
		return err
	}
	result.Timings["sqlite_backup"] = copyTime
	if err := writeJSON(filepath.Join(*output, "plan.json"), plan); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*output, "report.json"), result); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func writeJSON(path string, value any) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".report-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := json.NewEncoder(temp).Encode(value); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
