package converterroundtrip

import (
	"archive/tar"
	"bytes"
	"io"
	"sort"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// This disposable admitted fixture has distinct physical source IDs. The
// existing equal-ID fixture remains a separate anomalous-source refusal test.
func distinctSourceFixture(t *testing.T, ephemeral bool) []byte {
	t.Helper()
	base := jointSourceFixture(t)
	return rewriteData(t, func(members map[string][]byte) {
		reader := tar.NewReader(bytes.NewReader(base))
		for {
			header, err := reader.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			members[header.Name], err = io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
		}
		var manifest dumpformat.Manifest
		decode(t, members["manifest.json"], &manifest)
		for _, kind := range manifest.Kinds {
			var rows []dumpformat.Record
			for _, line := range bytes.Split(bytes.TrimSpace(members[kind.File]), []byte{'\n'}) {
				if len(line) == 0 {
					continue
				}
				var row dumpformat.Record
				decode(t, line, &row)
				fields := row.Source.Fields
				switch row.Source.Table {
				case dumpformat.EphemeralEntityTable:
					fields["id"], fields["ephemeral"] = "demo-9", ephemeral
				case dumpformat.EphemeralCommentTable, dumpformat.EphemeralLabelTable:
					fields["issue_id"] = "demo-9"
				case dumpformat.EphemeralChildCounterTable:
					fields["parent_id"] = "demo-9"
				case dumpformat.EphemeralDependencyTable:
					fields["issue_id"], row.Body["from"] = "demo-9", "demo-9"
				case dumpformat.DurableDependencyTable:
					if row.Body["target_kind"] == dumpformat.EphemeralDependencyTargetField {
						fields[dumpformat.EphemeralDependencyTargetField], row.Body["to"] = "demo-9", "demo-9"
					}
				}
				if row.Kind == "beads-archive" {
					row.ID = row.Source.Table + "/" + digestBytes(encode(t, fields))
				}
				rows = append(rows, row)
			}
			sort.Slice(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if kind.Name == "edge" {
					return driver.CompareSourceEdgeKeys(driver.SourceEdgeKey{Project: a.Project, Table: a.Source.Table, ID: a.ID}, driver.SourceEdgeKey{Project: b.Project, Table: b.Source.Table, ID: b.ID}) < 0
				}
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				return a.ID < b.ID
			})
			members[kind.File] = nil
			for _, row := range rows {
				members[kind.File] = append(members[kind.File], encode(t, row)...)
			}
		}
	})
}

func distinctSourceProfile(t *testing.T, data []byte, store driver.Store, lease driver.ActiveLease, ephemeral bool) driver.RestoreImportProfile {
	t.Helper()
	return jointProfileWithPlan(t, data, store, lease, func(plan *driver.SourcePlanePlanV1) {
		key := driver.SourceEntityKey{Project: "demo", Plane: dumpformat.EphemeralEntityTable, ID: "demo-9"}
		plan.Runs[0].Members = []driver.SourceEntityKey{key}
		for i := range plan.Entities {
			entity := &plan.Entities[i]
			if entity.TargetKind == "workflow:item" {
				entity.Route.ActiveTargetID = entity.TargetID
				entity.Route.DurableTargetID = ""
			} else {
				entity.Route.ActiveTargetID = ""
			}
		}
		plan.Dispositions[0].Ephemeral = ephemeral
		for i := range plan.Origins {
			if plan.Origins[i].Owner != nil {
				owner := key
				plan.Origins[i].Owner = &owner
			}
		}
	})
}
