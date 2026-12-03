package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// ValidateNativeRestoreRecords applies ordinary final-image field rules to
// beads and structural persisted-image rules to memories in a native restore.
// Native restore is a direct storage publication path, so it cannot rely on the
// ordinary Writer callbacks to perform this check after a transaction opens.
//
// The protected ontology record, when present, is compiled first and supplies
// the effective type/status/field definitions for the restored projects. The
// restore request has no configured source locator, so multiple protected
// sources are ambiguous and must be refused. An archive without one uses the
// built-in ontology, matching the ordinary no-plugin writer. The error names
// the offending record so the restore boundary can expose a typed,
// state-preserving refusal.
func ValidateNativeRestoreRecords(records []driver.Record) error {
	_, err := validateNativeRestoreRecords(records, false)
	return err
}

// ValidateMarkedNativeRestoreRecords checks the record image after the
// restore layer has verified its cutover. This checks the authored ontology
// and returns its compiled edge rules for admitting the workflow checkpoint.
func ValidateMarkedNativeRestoreRecords(records []driver.Record) (workflow.EdgeValidator, error) {
	return validateNativeRestoreRecords(records, true)
}

func validateNativeRestoreRecords(records []driver.Record, marked bool) (workflow.EdgeValidator, error) {
	base := ontology.Default()
	hasEdgeKinds := base.HasEdgeKinds()
	resolve := func(string) ontology.Effective { return base }
	var sourceID string
	for _, record := range records {
		if record.Kind != "ontology" {
			continue
		}
		if !protectedOntologyRef(record.Ref) {
			return nil, nativeRestoreRecordError(record, fmt.Errorf("invalid protected branch-zero ontology identity"))
		}
		if sourceID != "" {
			return nil, nativeRestoreRecordError(record, fmt.Errorf("multiple protected ontology sources (%s and %s) without a selected source identity", sourceID, record.Ref.ID))
		}
		sourceID = record.Ref.ID
		source, err := DecodeOntologySource(record.Body)
		if err != nil {
			return nil, nativeRestoreRecordError(record, fmt.Errorf("invalid ontology source: %w", err))
		}
		compile := source.Compile
		if marked {
			compile = source.Candidate
		}
		snapshot, problems := compile(record.Revision)
		if len(problems) != 0 {
			return nil, nativeRestoreRecordError(record, fmt.Errorf("ontology source does not compile: %s", problems[0].Message))
		}
		resolve = snapshot.Effective
		hasEdgeKinds = snapshot.HasEdgeKinds()
	}

	for _, record := range records {
		var err error
		switch record.Kind {
		case "bead":
			var doc pipeline.Document
			doc, err = decodeDocument(record.Body)
			if err != nil {
				break
			}
			if err = doc.CheckNodeRevision(record.Revision); err != nil {
				break
			}
			effective := resolve(doc.Project).ForStoredRevision(record.Revision)
			if err = violationsError(effective.CheckInputEncoding(doc.Fields)); err != nil {
				break
			}
			if doc.ID != record.Ref.ID {
				err = failure("invalid_params", "document ID differs from record reference")
				break
			}
			if err = pipeline.ValidateDocumentEdges(doc, effective); err != nil {
				break
			}
			if effective.Edition2Mode() {
				err = restoreValidateG(effective, doc)
				break
			}
			// Normalize a detached image so omitted historical defaults validate
			// without changing archived bytes. Restoring an existing lifecycle
			// status does not represent a create or a status transition.
			normalized, violations := ontology.Defaults(effective, nodeState(effective, doc))
			if len(violations) == 0 {
				violations = ontology.Validate(effective, &normalized, &normalized, "bead.update", ontology.GuardFacts{})
			}
			err = violationsError(violations)
		case "memory":
			var doc pipeline.MemoryDocument
			// Restore preserves an existing memory image, including legacy
			// empty content. The ordinary creation-time content rule does not
			// apply, but the stored content member must still be a string.
			var shape struct {
				Content *string `json:"content"`
			}
			if json.Unmarshal(record.Body, &shape) != nil || shape.Content == nil {
				err = failure("invalid_params", "memory content must be a string")
			} else {
				doc, err = pipeline.DecodeMemoryDocument(record.Body)
			}
			if err == nil {
				err = memoryRef(record.Ref)
			}
			if err == nil && doc.ID != record.Ref.ID {
				err = failure("invalid_params", "memory document ID differs from record reference")
			}
			if err == nil && strings.TrimSpace(doc.Key) == "" {
				err = failure("invalid_params", "memory key must be nonempty")
			}
			if err == nil {
				if _, cloneErr := cloneMemoryMetadata(doc.Metadata); cloneErr != nil {
					err = failure("invalid_params", "memory metadata must be a JSON object")
				}
			}
		}
		if err != nil {
			return nil, nativeRestoreRecordError(record, err)
		}
	}
	return workflowEdgeValidatorFor(resolve, hasEdgeKinds), nil
}

func nativeRestoreRecordError(record driver.Record, err error) error {
	var typed *model.Error
	if errors.As(err, &typed) && typed != nil && typed.Data.Hint != "" {
		return fmt.Errorf("native record %s/%s: %s: %w", record.Kind, record.Ref.ID, typed.Data.Hint, err)
	}
	if errors.As(err, &typed) && typed != nil {
		if violations, ok := typed.Data.Details["violations"].([]ontology.Violation); ok && len(violations) != 0 {
			return fmt.Errorf("native record %s/%s: %s: %w", record.Kind, record.Ref.ID, violations[0].Message, err)
		}
	}
	return fmt.Errorf("native record %s/%s: %w", record.Kind, record.Ref.ID, err)
}
