package gedition

import (
	"context"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// PointReader is the minimal storage read interface used to inspect Format-G
// control records from any driver.Reader or snapshot reader.
type PointReader interface {
	Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error)
}

func readSingleRecord(ctx context.Context, r PointReader, ref model.Ref, expectedKind string) (*driver.Record, bool, error) {
	if r == nil {
		return nil, false, fmt.Errorf("gedition read: reader is nil")
	}
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil {
		return nil, false, err
	}
	if len(rows) == 0 {
		return nil, false, nil
	}
	if len(rows) > 1 {
		return nil, false, fmt.Errorf("gedition read: expected at most 1 record for %s, got %d", ref.ID, len(rows))
	}
	row := rows[0]
	if row.Ref.ID != ref.ID || !row.Ref.Branch.IsZero() {
		return nil, false, fmt.Errorf("gedition read: unexpected record ref %+v for %s", row.Ref, ref.ID)
	}
	if expectedKind != "" && row.Kind != expectedKind {
		return nil, false, fmt.Errorf("gedition read: record %s has kind %q, want %q", ref.ID, row.Kind, expectedKind)
	}
	return &row, true, nil
}

// ReadMarker reads and strictly validates the Format-G edition marker record.
// Returns (nil, false, nil) if the store has no Format-G marker.
func ReadMarker(ctx context.Context, r PointReader) (*Marker, bool, error) {
	row, found, err := readSingleRecord(ctx, r, MarkerRef(), MarkerRecordKind)
	if err != nil || !found {
		return nil, found, err
	}
	marker, err := DecodeMarker(row.Body)
	if err != nil {
		return nil, true, err
	}
	return marker, true, nil
}

// ReadMarkerGOnly reads the Format-G marker and enforces ValidateGOnly,
// refusing any marker with IdentitySealed == true.
func ReadMarkerGOnly(ctx context.Context, r PointReader) (*Marker, bool, error) {
	row, found, err := readSingleRecord(ctx, r, MarkerRef(), MarkerRecordKind)
	if err != nil || !found {
		return nil, found, err
	}
	marker, err := DecodeMarkerGOnly(row.Body)
	if err != nil {
		return nil, true, err
	}
	return marker, true, nil
}

// ReadManifest reads and strictly validates the Format-G switch manifest
// record. Returns (nil, false, nil) if absent.
func ReadManifest(ctx context.Context, r PointReader) (*SwitchManifest, bool, error) {
	row, found, err := readSingleRecord(ctx, r, ManifestRef(), MarkerRecordKind)
	if err != nil || !found {
		return nil, found, err
	}
	manifest, err := DecodeSwitchManifest(row.Body)
	if err != nil {
		return nil, true, err
	}
	return manifest, true, nil
}

// ReadGenesisReceipt reads and strictly validates the Format-G genesis receipt
// record. Returns (nil, false, nil) if absent.
func ReadGenesisReceipt(ctx context.Context, r PointReader) (*GenesisReceipt, bool, error) {
	row, found, err := readSingleRecord(ctx, r, GenesisReceiptRef(), MarkerRecordKind)
	if err != nil || !found {
		return nil, found, err
	}
	receipt, err := DecodeGenesisReceipt(row.Body)
	if err != nil {
		return nil, true, err
	}
	return receipt, true, nil
}
