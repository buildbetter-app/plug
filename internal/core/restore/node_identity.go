package restore

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const identityMember = "allocator/node-identities.json"

type archiveIdentityRow struct {
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

// appendNodeIdentity copies the permanent spelling and prefix counters at the
// same pinned head as records. The tar digest binds their exact logical bytes.
func appendNodeIdentity(ctx context.Context, r driver.Reader, records []nativeRecord, members map[string][]byte) error {
	marked := false
	for _, rec := range records {
		if rec.Ref.ID == scopemigration.MarkerID {
			if rec.Kind != "migration" || !rec.Ref.Branch.IsZero() {
				return fmt.Errorf("invalid projects-as-nodes marker")
			}
			marked = true
			break
		}
	}
	if !marked {
		return nil
	}
	rows, err := r.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
	if err != nil {
		return err
	}
	encoded, err := encodeIdentityArchive(rows, *r.Snapshot().At)
	if err != nil {
		return err
	}
	members[identityMember] = encoded
	return nil
}

func encodeIdentityArchive(rows []driver.DerivedRow, head model.Revision) ([]byte, error) {
	entries := make([]archiveIdentityRow, 0, len(rows))
	names := map[string]driver.NameReservation{}
	for _, row := range rows {
		if len(entries) > 0 && entries[len(entries)-1].Key >= row.Key || row.Index != nil {
			return nil, fmt.Errorf("invalid node identity archive ordering or index")
		}
		switch {
		case strings.HasPrefix(row.Key, driver.NameRegistryPrefix):
			name, claim, err := driver.DecodeNameReservation(row)
			if err != nil {
				return nil, err
			}
			for _, rev := range []model.Revision{claim.From, claim.Retired} {
				if cmp, err := rev.Compare(head); err != nil || cmp > 0 {
					return nil, fmt.Errorf("node identity revision exceeds dump head")
				}
			}
			names[name] = claim
		case strings.HasPrefix(row.Key, "identity/v1/counter/"):
			prefix := strings.TrimPrefix(row.Key, "identity/v1/counter/")
			if prefix != "" && !model.ValidNodePrefix(prefix) || len(row.Value) != 8 || binary.BigEndian.Uint64(row.Value) == 0 {
				return nil, fmt.Errorf("invalid node allocation counter")
			}
		default:
			return nil, fmt.Errorf("unknown identity row %q", row.Key)
		}
		entries = append(entries, archiveIdentityRow{row.Key, row.Value})
	}
	for name, claim := range names {
		switch claim.Kind {
		case driver.NameSlug:
			owner := names[claim.ID]
			if owner.Kind != driver.NameID || (owner.CurrentSlug == name) != claim.Retired.IsZero() {
				return nil, fmt.Errorf("slug reservation differs from its owner")
			}
		case driver.NameID:
			if claim.CurrentSlug != "" {
				slug := names[claim.CurrentSlug]
				if slug.Kind != driver.NameSlug || slug.ID != claim.ID || !slug.Retired.IsZero() {
					return nil, fmt.Errorf("node reservation differs from its current slug")
				}
			}
		}
	}
	return json.Marshal(entries)
}

// Native head restore creates revision one of a new incarnation. It cannot
// preserve the cutover's revision-bound seal, slug intervals or receipts.
func checkIdentityRestore(a *dumpformat.Archive, rows []driver.Record) error {
	if _, ok := a.NativeMember(identityMember); ok {
		return fmt.Errorf("head restore cannot preserve the node identity registry and migration history")
	}
	for _, row := range rows {
		if row.Ref.ID == scopemigration.MarkerID {
			return fmt.Errorf("head restore cannot preserve the projects-as-nodes migration seal")
		}
		if row.Kind == "bead" {
			var identity struct{ Name, Slug json.RawMessage }
			if err := json.Unmarshal(row.Body, &identity); err != nil {
				return err
			}
			if identity.Name != nil || identity.Slug != nil {
				return fmt.Errorf("head restore cannot admit a node identity without migration history")
			}
		}
	}
	return nil
}
