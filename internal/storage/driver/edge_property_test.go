package driver

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestValidateEdgePropertyRefRejectsMalformedKeysetCursors(t *testing.T) {
	for _, ref := range []model.Ref{
		{},
		{ID: ""},
		{ID: " spaced"},
		{ID: "spaced "},
		{ID: "member", Branch: model.Natural64(1)},
	} {
		if err := ValidateEdgePropertyRef(ref); err == nil {
			t.Fatalf("accepted malformed property cursor %+v", ref)
		}
	}
	if err := ValidateEdgePropertyRef(model.RefByID("member", model.Natural64(0))); err != nil {
		t.Fatalf("rejected canonical property cursor: %v", err)
	}
}
