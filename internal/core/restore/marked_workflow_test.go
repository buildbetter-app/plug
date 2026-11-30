package restore_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The checkpoint advanced twice after the issuing allocation. Re-sign the
// archive with that same outer generation so the logical image decides admission.
func checkMarkedWorkflowRefusals(t *testing.T, original []byte) {
	t.Helper()
	for _, tc := range []struct{ name, before, after, hint string }{
		{"zero logical revision", `"revision":3`, `"revision":0`, "namespaceRevision"},
		{"missing workflow state", `"workflow/state"`, `"workflow/other"`, "missingWorkflowState"},
		{"incomplete logical image", `"receipts":{}`, `"receipts":null`, "workflow image is incomplete"},
		{"dangling run membership", `"runId":"workflow:run/active"`, `"runId":"workflow:run/missing"`, "runMembers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteMarkedMember(t, original, dumpformat.NativeMarkedHistoryMember, func(raw []byte) []byte {
				var member struct {
					Checkpoint json.RawMessage `json:"workflowCheckpoint"`
				}
				if err := json.Unmarshal(raw, &member); err != nil {
					t.Fatal(err)
				}
				var cp driver.Checkpoint
				if err := json.Unmarshal(member.Checkpoint, &cp); err != nil {
					t.Fatal(err)
				}
				if cp.Generation != 3 || bytes.Count(cp.Payload, []byte(tc.before)) != 1 {
					t.Fatal("workflow fixture lacks the expected checkpoint member")
				}
				cp.Payload = bytes.Replace(cp.Payload, []byte(tc.before), []byte(tc.after), 1)
				changed, err := json.Marshal(cp)
				if err != nil {
					t.Fatal(err)
				}
				return bytes.Replace(raw, member.Checkpoint, changed, 1)
			})
			err := assertMarkedRestoreRefusal(t, data, "restore_violation")
			var refusal *model.Error
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Data.Hint, tc.hint) {
				t.Fatalf("expected workflow refusal containing %q, got %+v", tc.hint, refusal)
			}
		})
	}
}
