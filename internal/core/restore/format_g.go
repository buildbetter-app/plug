package restore

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func isEdition2OntologyBody(body []byte) bool {
	var probe struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(body, &probe) == nil && probe.Format == edition2.Format
}

func validateFormatGOntologyBody(body []byte) (*edition2.Envelope, error) {
	env, err := edition2.CompileEnvelopeG(body)
	if err != nil {
		return nil, err
	}
	if _, problems := ontology.CompileEdition2G(env); len(problems) != 0 {
		return nil, fmt.Errorf("%s: %s", problems[0].Path, problems[0].Message)
	}
	return env, nil
}

func validateFormatGRestoreRecords(records []driver.Record) error {
	if err := dumpformat.ValidateFormatGRecords(records); err != nil {
		return err
	}
	for _, rec := range records {
		if rec.Kind == "ontology" && isEdition2OntologyBody(rec.Body) {
			if _, err := validateFormatGOntologyBody(rec.Body); err != nil {
				return fmt.Errorf("invalid Format-G ontology record %q: %w", rec.Ref.ID, err)
			}
		}
	}
	return nil
}

func validateNativeRestoreRecordsFormatG(records []driver.Record) error {
	if err := validateFormatGRestoreRecords(records); err != nil {
		return err
	}
	var env *edition2.Envelope
	var ontologyCount int
	for _, rec := range records {
		if rec.Kind != "ontology" {
			continue
		}
		ontologyCount++
		if isEdition2OntologyBody(rec.Body) {
			if ontologyCount > 1 {
				return fmt.Errorf("multiple protected ontology sources without a selected source identity")
			}
			compiled, err := validateFormatGOntologyBody(rec.Body)
			if err != nil {
				return err
			}
			env = compiled
		}
	}
	if env == nil {
		return service.ValidateNativeRestoreRecords(records)
	}
	// Validate memory records via existing service validator and beads against
	// the compiled Edition-2 Format-G envelope.
	var nonBead []driver.Record
	for _, rec := range records {
		switch rec.Kind {
		case "ontology", "migration":
			continue
		case "bead":
			doc, err := pipeline.DecodeDocument(rec.Body)
			if err != nil {
				return fmt.Errorf("native record bead/%s: %w", rec.Ref.ID, err)
			}
			if err := doc.CheckNodeRevision(rec.Revision); err != nil {
				return fmt.Errorf("native record bead/%s: %w", rec.Ref.ID, err)
			}
			if doc.ID != rec.Ref.ID {
				return fmt.Errorf("native record bead/%s: document ID differs from record reference", rec.Ref.ID)
			}
			cat := env.EffectiveForScope(doc.Project)
			if cat == nil {
				return fmt.Errorf("native record bead/%s: missing effective Format-G catalog", rec.Ref.ID)
			}
			typ, ok := cat.Types[doc.Type]
			if !ok {
				return fmt.Errorf("native record bead/%s: unknown type %q", rec.Ref.ID, doc.Type)
			}
			wf, ok := cat.Workflows[typ.Workflow]
			if !ok {
				return fmt.Errorf("native record bead/%s: unknown workflow %q", rec.Ref.ID, typ.Workflow)
			}
			status, _ := doc.Fields["status"].(string)
			if status == "" || !slices.Contains(wf.Statuses, status) {
				return fmt.Errorf("native record bead/%s: invalid status %q for workflow %q", rec.Ref.ID, status, typ.Workflow)
			}
		default:
			nonBead = append(nonBead, rec)
		}
	}
	if len(nonBead) > 0 {
		return service.ValidateNativeRestoreRecords(nonBead)
	}
	return nil
}

// computeReboundFormatGMarkerDigest computes the Format-G edition marker digest
// after rebinding its Incarnation to the newly restored incarnation, so any
// accompanying GenesisReceipt can update its FormatGMarkerDigest consistently
// regardless of record ordering.
func computeReboundFormatGMarkerDigest(ctx context.Context, records []driver.Record, streamed *dumpformat.NativeHeadStream, incarnation string) (string, error) {
	var markerDigest string
	inspect := func(record driver.Record) error {
		if record.Kind != gedition.MarkerRecordKind || !record.Ref.IsID() || !record.Ref.Branch.IsZero() || record.Ref.ID != gedition.MarkerID {
			return nil
		}
		m, err := gedition.DecodeMarkerGOnly(record.Body)
		if err != nil {
			return err
		}
		m.Incarnation = incarnation
		d, err := m.Digest()
		if err != nil {
			return err
		}
		markerDigest = d
		return nil
	}
	if streamed != nil {
		if err := visitNativeStreamRecords(ctx, streamed, dumpformat.MaxNativeHeadArchiveBytes, func(record driver.Record, _ uint64) error {
			return inspect(record)
		}); err != nil {
			return "", err
		}
		return markerDigest, nil
	}
	for _, rec := range records {
		if err := inspect(rec); err != nil {
			return "", err
		}
	}
	return markerDigest, nil
}

// rebindFormatGRecord rebinds the Format-G edition marker (and genesis receipt
// when present) to the newly restored incarnation while keeping immutable
// historical switch manifests, section chunks, and dual-key replay aliases intact.
func rebindFormatGRecord(record *driver.Record, incarnation, reboundMarkerDigest string) error {
	if record == nil || record.Kind != gedition.MarkerRecordKind || !record.Ref.IsID() || !record.Ref.Branch.IsZero() {
		return nil
	}
	switch record.Ref.ID {
	case gedition.MarkerID:
		m, err := gedition.DecodeMarkerGOnly(record.Body)
		if err != nil {
			return err
		}
		m.Incarnation = incarnation
		body, err := gedition.EncodeMarker(*m)
		if err != nil {
			return err
		}
		record.Body = body
	case gedition.GenesisReceiptID:
		gr, err := gedition.DecodeGenesisReceipt(record.Body)
		if err != nil {
			return err
		}
		gr.Incarnation = incarnation
		if reboundMarkerDigest != "" {
			gr.FormatGMarkerDigest = reboundMarkerDigest
		}
		digest, err := gr.ComputeGenesisDigest()
		if err != nil {
			return err
		}
		gr.GenesisDigest = digest
		body, err := gedition.EncodeGenesisReceipt(*gr)
		if err != nil {
			return err
		}
		record.Body = body
	}
	return nil
}
