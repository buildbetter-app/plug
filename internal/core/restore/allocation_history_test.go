package restore

import (
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"slices"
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

func TestRetainedProviderAllocationsBindEverySpellingAndCheckpointGeneration(t *testing.T) {
	const ns = "plugin/workflow/default/durable"
	ids := []string{"workflow:item/" + strings.Repeat("a", 32), "workflow:item/" + strings.Repeat("b", 32)}
	newEntry := func(at, gen uint64, ids []string) model.Changeset {
		t.Helper()
		digest, err := model.ProviderIDsDigest(ids)
		if err != nil {
			t.Fatal(err)
		}
		return model.Changeset{Kind: model.ChangesetWrite, Revision: model.Natural64(at), ProviderAllocation: &model.ProviderAllocation{Namespace: ns, Generation: model.Natural64(gen), CheckpointDigest: strings.Repeat("d", 64), IDsDigest: digest, Count: len(ids)}}
	}
	receipt := newEntry(2, 4, ids)
	history := func() *allocationHistory {
		a := &allocationHistory{marker: 1, names: map[string]driver.NameReservation{}, providers: map[model.Revision][]string{}, minted: map[string]bool{}}
		for _, id := range ids {
			a.names[id] = driver.NameReservation{Kind: driver.NameID, ID: id, From: receipt.Revision, ProviderSeal: receipt.ProviderAllocation.Seal()}
		}
		a.providers[receipt.Revision] = slices.Clone(ids)
		return a
	}
	a := history()
	slices.Reverse(a.providers[receipt.Revision])
	if err := a.check(receipt, 2); err != nil {
		t.Fatal(err)
	}
	if err := a.complete(); err != nil {
		t.Fatal(err)
	}
	if err := a.check(receipt, 2); err == nil {
		t.Fatal("repeated provider publication accepted")
	}
	for _, fault := range []string{"missing witness", "missing spelling", "different spelling", "different payload", "different namespace", "different generation", "different count", "crossed revision", "rewound generation", "before migration"} {
		t.Run(fault, func(t *testing.T) {
			a := history()
			cs := newEntry(2, 4, ids)
			switch fault {
			case "missing witness":
				cs.ProviderAllocation = nil
			case "missing spelling":
				a.providers[cs.Revision] = ids[:1]
			case "different spelling":
				a.providers[cs.Revision] = []string{ids[0], "workflow:item/" + strings.Repeat("c", 32)}
			case "different payload":
				cs.ProviderAllocation.CheckpointDigest = strings.Repeat("e", 64)
			case "different namespace":
				cs.ProviderAllocation.Namespace = "plugin/workflow/other/durable"
			case "different generation":
				cs.ProviderAllocation.Generation = model.Natural64(5)
			case "different count":
				cs.ProviderAllocation.Count++
			case "crossed revision":
				cs.Revision = model.Natural64(3)
			case "rewound generation":
				a.generations = map[string]uint64{ns: 4}
			case "before migration":
				a.marker = 2
			}
			n, _ := cs.Revision.Uint64()
			if err := a.check(cs, n); err == nil {
				t.Fatal("accepted invalid provider publication")
			}
		})
	}
	if err := history().complete(); err == nil {
		t.Fatal("archive omitting all provider changesets accepted")
	}
}
