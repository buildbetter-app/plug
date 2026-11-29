package composition

import (
	"context"
	"errors"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestSourceImportRejectsUnmarkedDestinationBeforeArchiveUse(t *testing.T) {
	a := &restoreImportAdapter{}
	_, err := a.importSourceArchive(context.Background(), model.PrincipalRef{}, nil, RestoreImportRequest{}, nil)
	var mismatch driver.ErrRestoreBindingMismatch
	if !errors.As(err, &mismatch) || mismatch.Field != "destination.beadsImport" {
		t.Fatalf("err=%v mismatch=%+v", err, mismatch)
	}
}
