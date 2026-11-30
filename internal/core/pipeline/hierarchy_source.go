package pipeline

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// EdgeOntology supplies the compiled relation schemas for one source project.
type EdgeOntology interface {
	EdgeOntology(project string) ontology.Effective
}

// PutSourceRecord publishes canonical Parent metadata from the exact bead Body
// passed to storage. Callers still own graph validation, locks and publication;
// this adapter does not repair hierarchy state or certify a populated store.
// Drivers without the optional typed writer retain ordinary unindexed writes.
func PutSourceRecord(ctx context.Context, tx driver.WriteTx, record driver.Record) error {
	return putSourceRecord(ctx, tx, record, nil, "")
}

func putSourceRecord(ctx context.Context, tx driver.WriteTx, record driver.Record, schemas EdgeOntology, overlay string) error {
	if record.Kind != "bead" {
		return tx.Put(ctx, record)
	}
	if err := driver.ValidateHierarchyRef(record.Ref); err != nil {
		return failure("ontology_guard_failed", "invalid hierarchy source reference")
	}
	doc, err := DecodeDocument(record.Body)
	if err != nil || doc.ID != record.Ref.ID {
		return failure("ontology_guard_failed", "invalid hierarchy source document")
	}
	if err := driver.ValidateHierarchyRecord(record, doc.Parent); err != nil {
		return failure("ontology_guard_failed", "invalid hierarchy source parent")
	}
	if doc.Name != "" {
		doc.Project = overlay
	}
	links, err := localSourceLinks(doc, schemas)
	if err != nil {
		return err
	}
	if writer, ok := tx.(driver.ProjectGraphSourceWriter); ok {
		status, _ := doc.Fields["status"].(string)
		return writer.PutProjectGraphRecord(ctx, record, doc.Parent, links, doc.Project, driver.EdgePropertyEndpoint{Type: doc.Type, Status: status, Archived: doc.Archived})
	}
	if writer, ok := tx.(driver.GraphSourceWriter); ok {
		return writer.PutGraphRecord(ctx, record, doc.Parent, links)
	}
	if writer, ok := tx.(driver.HierarchySourceWriter); ok {
		return writer.PutHierarchyRecord(ctx, record, doc.Parent)
	}
	return tx.Put(ctx, record)
}

// External edges remain in the exact source body, outside local inverse facts.
func localSourceLinks(doc Document, schemas EdgeOntology) ([]driver.SourceLink, error) {
	var effective ontology.Effective
	if schemas != nil {
		effective = schemas.EdgeOntology(doc.Project)
	}
	local := make([]driver.SourceLink, 0, len(doc.Links))
	err := visitDocumentEdges(doc, effective, func(link Link, indexes []ontology.EdgePropertyIndex) error {
		if !validDependencyKind(link.Kind) || model.ValidateLinkTarget(link.TargetKind, link.To) != nil {
			return failure("ontology_guard_failed", "invalid hierarchy source link")
		}
		if link.TargetKind == model.LinkTargetExternal {
			return nil
		}
		if driver.ValidateHierarchyRef(link.To) != nil {
			return failure("ontology_guard_failed", "invalid hierarchy source link")
		}
		local = append(local, driver.SourceLink{Kind: link.Kind, To: link.To, Properties: link.Properties.Clone(), Indexes: indexes})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return local, nil
}

// ValidateDocumentEdges checks the same final-image schema during ordinary
// admission, protected planning and native restore as source-index publication.
func ValidateDocumentEdges(doc Document, effective ontology.Effective) error {
	return visitDocumentEdges(doc, effective, nil)
}

func visitDocumentEdges(doc Document, effective ontology.Effective, visit func(Link, []ontology.EdgePropertyIndex) error) error {
	parentRepresented := false
	for _, link := range doc.Links {
		indexes, err := effective.CheckEdge(link.Kind, link.Properties)
		if err != nil {
			return failure("invalid_params", err.Error())
		}
		if doc.Parent != nil && link.TargetKind != model.LinkTargetExternal && link.Kind == "parent-child" && link.To.ID == doc.Parent.ID {
			parentRepresented = true
		}
		if visit != nil {
			if err := visit(link, indexes); err != nil {
				return err
			}
		}
	}
	if doc.Parent != nil && !parentRepresented {
		if _, err := effective.CheckEdge("parent-child", nil); err != nil {
			return failure("invalid_params", err.Error())
		}
	}
	return nil
}
