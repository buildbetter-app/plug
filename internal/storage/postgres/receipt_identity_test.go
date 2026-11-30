package postgres

import (
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// A native import's attribution is read from its stored receipt without any
// PostgreSQL JSON operator, which de-escapes every string it lexes and fails the
// whole query (SQLSTATE 22P05) when the receipt carries \u0000 anywhere. The receipt
// here is the one the driver stores, with NUL characters in the principal and the
// idempotency key, in members the reader skips and in members it keeps.
func TestReadReceiptHeadKeepsOnlyAttributionAndSurvivesNUL(t *testing.T) {
	when := time.Date(2026, 11, 30, 4, 5, 6, 789000000, time.UTC)
	record := driver.IdempotencyRecord{
		RequestHash: "request-hash\x00tail",
		Commit:      model.Commit{Revision: model.Natural64(7), Results: []model.OpResult{}, Warnings: []model.Warning{}},
		Changeset: model.Changeset{
			Revision: model.Natural64(7), Kind: model.ChangesetRestore, Incarnation: "inc-1", Time: when,
			Principal: model.PrincipalRef{Kind: "user", ID: "u\x00v"}, IdempotencyKey: "key\x00z",
			Chain: []string{"a\x00b", "revision"},
		},
	}
	raw, err := encodeReceipt(record)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `\u0000`) {
		t.Fatalf("the fixture must carry a NUL escape: %s", raw)
	}
	// One byte at a time: the reader must not depend on how the value is chunked.
	head, err := readReceiptHead(iotest.OneByteReader(strings.NewReader(string(raw))))
	if err != nil {
		t.Fatalf("a receipt with NUL escapes was refused: %v", err)
	}
	want := receiptHead{
		requestHash: "request-hash\x00tail", kind: "restore", incarnation: "inc-1", key: "key\x00z",
		changesetRevision: "7", commitRevision: "7", stamp: when.Format(time.RFC3339Nano), pendingSeen: true,
	}
	if head != want {
		t.Fatalf("head=%+v want %+v (receipt %s)", head, want, raw)
	}

	// Only top-level members count: a nested "revision" or "time" is skipped, and a
	// receipt may order its members any way. Numbers read as their text.
	nested := `{"Changeset":{"changes":[{"revision":"99","time":"x","kind":"write"}],"revision":8,"kind":"restore",` +
		`"time":"2026-01-02T03:04:05Z","incarnation":"i","idempotencyKey":"k"},"ResponsePending":true,` +
		`"Commit":{"results":[{"revision":"100"}],"revision":"8"},"RequestHash":"h","Unknown":[[],{}, "\u0000", 1.5e3]}`
	if head, err = readReceiptHead(strings.NewReader(nested)); err != nil {
		t.Fatal(err)
	}
	want = receiptHead{requestHash: "h", kind: "restore", incarnation: "i", key: "k", changesetRevision: "8", commitRevision: "8",
		stamp: "2026-01-02T03:04:05Z", pending: true, pendingSeen: true}
	if head != want {
		t.Fatalf("head=%+v want %+v", head, want)
	}

	// A receipt that is not an object, is truncated, or has a non-scalar where a
	// scalar is required is an error, never a silent zero head.
	for name, bad := range map[string]string{
		"an array":                 `[]`,
		"a truncated object":       `{"RequestHash":"h","Changeset":{"kind":"restore"`,
		"an object for a scalar":   `{"RequestHash":{"a":1}}`,
		"an array for a changeset": `{"Changeset":[1]}`,
		"empty":                    ``,
	} {
		if _, err = readReceiptHead(strings.NewReader(bad)); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestReceiptInvocationIdentityEncoding(t *testing.T) {
	for _, token := range []string{"", "private-attempt"} {
		input := driver.IdempotencyRecord{AttemptID: token, RequestHash: "same-request", Commit: model.Commit{Revision: model.Natural64(1), Results: []model.OpResult{}, Warnings: []model.Warning{}}}
		raw, err := encodeReceipt(input)
		if err != nil {
			t.Fatal(err)
		}
		output, err := decodeReceipt(raw)
		if err != nil || !reflect.DeepEqual(input, output) {
			t.Fatalf("raw=%s output=%+v err=%v", raw, output, err)
		}
	}
}
