package restore

import (
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"strings"
	"testing"
)

func TestArchiveBindsAllocationHistoryAndCounter(t *testing.T) {
	d := model.PrefixDecision{Counter: "1", PolicyDigest: strings.Repeat("a", 64), Source: "global-default", ResolverID: "global-default"}
	id := "0000000001"
	row := driver.NameReservation{Kind: driver.NameID, ID: id, From: model.Natural64(2)}
	check := func() *allocationHistory {
		return &allocationHistory{marker: 1, names: map[string]driver.NameReservation{id: row}, counters: map[string]uint64{"": 1}, minted: map[string]bool{}, high: map[string]uint64{}}
	}
	transaction := model.Changeset{Revision: model.Natural64(2), Allocations: map[string]model.PrefixDecision{id: d}}
	if err := check().complete(); err == nil {
		t.Fatal("archive accepted an ID missing its decision")
	}
	a := check()
	if err := a.check(transaction, 2); err != nil {
		t.Fatal(err)
	}
	if err := a.complete(); err != nil {
		t.Fatal(err)
	}
	if err := a.check(transaction, 2); err == nil {
		t.Fatal("archive accepted a repeated allocation")
	}
	a = check()
	a.counters[""] = 0
	if err := a.check(transaction, 2); err == nil {
		t.Fatal("archive accepted a rewound counter")
	}
}
