package v1host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Query helpers for the V0 fixed-policy reads every V1 host repeats:
//
//   - Q4: one bead.ready page (Q4Page), or a walk over its cursor (Q4Pages);
//   - Q5: bead.claimNext, a claim or the cataloged JSON null (Q5ClaimNext);
//   - Q6: bead.ready countOnly (Q6Count); bead.ready countOnly with
//     groupByType, served only by a typed-scope host (Q6Grouped); and the
//     view.run type summary with fields [] and groupBy [type], served by a
//     host with MountViews (Q6ViewSummary).
//
// Each helper sends one call through the client (the host's public route),
// so the exchange is recorded as evidence of the cell. It requires HTTP 200
// with a result and parses the result strictly against its catalog shape;
// the Parse functions are the same parsers on raw result bytes. A helper
// asserts no expectation about which beads or counts come back: the cell
// does. On any other outcome it returns a *QueryError, and it returns the
// exchange in every case, for replay and digest assertions.

// QueryError explains why a query exchange is not a well-formed result: a
// transport or decode failure, an HTTP status other than 200, a typed
// refusal (Code is its error.data.code), or a result of the wrong shape.
type QueryError struct {
	Method, Step string
	Seq          int
	HTTPStatus   int
	// Code is the typed error code of a refusal, "" otherwise.
	Code     string
	Problems []string
}

func (e *QueryError) Error() string {
	return fmt.Sprintf("v1host: %s %s (seq %d): %s", e.Method, e.Step, e.Seq, strings.Join(e.Problems, "; "))
}

// RefusalCode returns the typed error code of a QueryError refusal, or "".
func RefusalCode(err error) string {
	var q *QueryError
	if errors.As(err, &q) {
		return q.Code
	}
	return ""
}

func queryError(x Exchange, problems []string) *QueryError {
	return &QueryError{Method: x.Method, Step: x.Step, Seq: x.Seq, HTTPStatus: x.HTTPStatus, Code: x.ErrorCode, Problems: problems}
}

// query sends one call and parses its result.
func query[T any](ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, method string, params map[string]any, meta Meta, parse func(json.RawMessage) (T, error)) (T, Exchange, error) {
	var zero T
	if c == nil {
		x := Exchange{Cell: cell.ID(), Step: step, Method: method}
		return zero, x, queryError(x, []string{"no client: the host is not bound"})
	}
	x := c.Call(ctx, cell, step, cred, method, params, meta)
	if p := OutcomeProblems(x, http.StatusOK, ""); len(p) != 0 {
		return zero, x, queryError(x, p)
	}
	v, err := parse(x.Result)
	if err != nil {
		return zero, x, queryError(x, []string{"result: " + err.Error()})
	}
	return v, x, nil
}

// AsOf is the snapshot of a read result: its revision and, when the result
// carries it, the store incarnation.
type AsOf struct {
	Revision    uint64 `json:"revision"`
	Incarnation string `json:"incarnation,omitempty"`
}

// ReadyItem is one bead of a ready page: the members a cell asserts on,
// plus the exact item bytes.
type ReadyItem struct {
	ID       string
	Type     string
	Status   string
	Project  string
	Name     string
	Revision uint64
	Raw      json.RawMessage
}

// ReadyPage is one bead.ready page.
type ReadyPage struct {
	Items      []ReadyItem
	NextCursor string
	AsOf       AsOf
}

// IDs are the page's bead IDs in page order.
func (p ReadyPage) IDs() []string {
	out := make([]string, 0, len(p.Items))
	for _, item := range p.Items {
		out = append(out, item.ID)
	}
	return out
}

// GroupCounts are the per-key counts of a grouped count, keys in wire
// order.
type GroupCounts struct {
	Keys   []string
	Counts map[string]int
}

// Total is the sum of the counts.
func (g GroupCounts) Total() int {
	total := 0
	for _, n := range g.Counts {
		total += n
	}
	return total
}

// ReadyCount is a bead.ready countOnly result. Groups is nil unless the
// result has a groups member (groupByType).
type ReadyCount struct {
	Count  int
	Groups *GroupCounts
	AsOf   AsOf
}

// ViewSummary is a view.run type summary: complete per-type counts and no
// items. A summary of no visible candidate has no groups.
type ViewSummary struct {
	Groups GroupCounts
	AsOf   AsOf
}

// Claim is a bead.claimNext result: the cataloged JSON null (Null), or a
// ClaimResult commit with its results and the claim lease timing.
type Claim struct {
	Null           bool
	Revision       uint64
	Results        []ClaimedItem
	Warnings       int
	LeaseExpiresAt string
	LeaseTTLMs     uint64
}

// IDs are the claimed bead IDs in result order.
func (c Claim) IDs() []string {
	out := make([]string, 0, len(c.Results))
	for _, r := range c.Results {
		out = append(out, r.ID)
	}
	return out
}

// ClaimedItem is one result of a claim. Record and the members read from
// it (Type, Project, Status, Lease) are present when the call asked for
// _meta.return "full".
type ClaimedItem struct {
	ID       string
	Revision uint64
	Record   json.RawMessage
	Type     string
	Project  string
	Status   string
	Lease    *ClaimLease
}

// ClaimLease is the claim lease stored on a claimed record: the principal
// the server derived from the authenticated credential, never a request
// parameter.
type ClaimLease struct {
	Principal model.PrincipalRef
	Agent     string
	ExpiresAt string
	TTLMs     uint64
	Epoch     uint64
}

// ViewFilter is the filter of a view definition (the catalog Filter
// members a view summary uses). The view query grammar is equality clauses
// joined by AND; select several types with Types.
type ViewFilter struct {
	Query     string   `json:"query,omitempty"`
	Types     []string `json:"types,omitempty"`
	Resources []string `json:"resources,omitempty"`
}

// Q4Page sends bead.ready with limit (omitted when 0) and cursor (omitted
// when "") and parses the page.
func Q4Page(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta, limit int, cursor string) (ReadyPage, Exchange, error) {
	params := map[string]any{}
	if limit != 0 {
		params["limit"] = limit
	}
	if cursor != "" {
		params["cursor"] = cursor
	}
	return query(ctx, c, cell, step, cred, "bead.ready", params, meta, ParseReadyPage)
}

// Q4Pages walks bead.ready from the first page, following nextCursor,
// with one call per page labelled <step>.page<n>. It stops after the page
// without a cursor and fails after maxPages pages, on a repeated cursor and
// on a bead ID repeated across pages. It returns every page and exchange
// made, also on failure.
func Q4Pages(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta, limit, maxPages int) ([]ReadyPage, []Exchange, error) {
	var pages []ReadyPage
	var exchanges []Exchange
	seenIDs, seenCursors := map[string]int{}, map[string]bool{}
	cursor := ""
	for n := 1; ; n++ {
		if n > maxPages {
			return pages, exchanges, fmt.Errorf("v1host: bead.ready %s: the walk did not end within %d pages", step, maxPages)
		}
		page, x, err := Q4Page(ctx, c, cell, fmt.Sprintf("%s.page%d", step, n), cred, meta, limit, cursor)
		exchanges = append(exchanges, x)
		if err != nil {
			return pages, exchanges, err
		}
		pages = append(pages, page)
		for _, id := range page.IDs() {
			if first, seen := seenIDs[id]; seen {
				return pages, exchanges, fmt.Errorf("v1host: bead.ready %s: bead %s on page %d was already on page %d", step, id, n, first)
			}
			seenIDs[id] = n
		}
		if page.NextCursor == "" {
			return pages, exchanges, nil
		}
		if seenCursors[page.NextCursor] {
			return pages, exchanges, fmt.Errorf("v1host: bead.ready %s: page %d repeats an earlier cursor", step, n)
		}
		seenCursors[page.NextCursor] = true
		cursor = page.NextCursor
	}
}

// Q6Count sends bead.ready {"countOnly":true} and parses the count; a
// result with groups is refused.
func Q6Count(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta) (ReadyCount, Exchange, error) {
	count, x, err := query(ctx, c, cell, step, cred, "bead.ready", map[string]any{"countOnly": true}, meta, ParseReadyCount)
	if err == nil && count.Groups != nil {
		return ReadyCount{}, x, queryError(x, []string{"result: a countOnly result without groupByType has groups"})
	}
	return count, x, err
}

// Q6Grouped sends bead.ready {"countOnly":true,"groupByType":true} and
// parses the count and its per-type groups, which must add up to the
// count. Only a typed-scope host serves it: pass meta.Scope there (that
// host refuses _meta.project with scope_selector_removed). The unmarked
// fixed host refuses groupByType as invalid_params, returned as a
// QueryError with that Code.
func Q6Grouped(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta) (ReadyCount, Exchange, error) {
	count, x, err := query(ctx, c, cell, step, cred, "bead.ready", map[string]any{"countOnly": true, "groupByType": true}, meta, ParseReadyCount)
	switch {
	case err != nil:
		return count, x, err
	case count.Groups == nil:
		return ReadyCount{}, x, queryError(x, []string{"result: a groupByType result has no groups"})
	case count.Groups.Total() != count.Count:
		return ReadyCount{}, x, queryError(x, []string{fmt.Sprintf("result: the groups add up to %d, the count is %d", count.Groups.Total(), count.Count)})
	}
	return count, x, nil
}

// Q6ViewSummary sends view.run with the definition
// {"filter":filter,"fields":[],"groupBy":["type"]}, the CP7 Q6 grouped
// count (decision #20's type summary), and parses the summary. The host
// must bind view.run (HostConfig.MountViews or a ViewsExtension).
func Q6ViewSummary(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta, filter ViewFilter) (ViewSummary, Exchange, error) {
	definition := struct {
		Filter  ViewFilter `json:"filter"`
		Fields  []string   `json:"fields"`
		GroupBy []string   `json:"groupBy"`
	}{filter, []string{}, []string{"type"}}
	return query(ctx, c, cell, step, cred, "view.run", map[string]any{"definition": definition}, meta, ParseViewSummary)
}

// Q5ClaimNext sends bead.claimNext, filtered to resources when any are
// given, and parses the claim or the null. An empty meta.IdempotencyKey is
// filled with Key("<cell>/<step>") (the method requires a key) and an
// empty meta.Return with "full", so the claimed record and its lease come
// back.
func Q5ClaimNext(ctx context.Context, c *Client, cell *Cell, step string, cred *Credential, meta Meta, resources []string) (Claim, Exchange, error) {
	if meta.IdempotencyKey == "" {
		label := step
		if cell != nil {
			label = cell.ID() + "/" + step
		}
		meta.IdempotencyKey = Key(label)
	}
	if meta.Return == "" {
		meta.Return = "full"
	}
	params := map[string]any{}
	if len(resources) != 0 {
		params["filter"] = map[string]any{"resources": resources}
	}
	return query(ctx, c, cell, step, cred, "bead.claimNext", params, meta, ParseClaim)
}

// ParseReadyPage parses a bead.ready page: items, asOf and an optional
// non-empty nextCursor, nothing else (a countOnly result is refused). Every
// item has a non-empty id and type and a revision, and no id repeats.
func ParseReadyPage(result json.RawMessage) (ReadyPage, error) {
	m, err := decodeObject(result, "a bead.ready page", []string{"items", "nextCursor", "asOf"}, "items", "asOf")
	if err != nil {
		return ReadyPage{}, err
	}
	var page ReadyPage
	if page.AsOf, err = parseAsOf(m["asOf"]); err != nil {
		return ReadyPage{}, err
	}
	if raw, ok := m["nextCursor"]; ok {
		if page.NextCursor, err = jsonString(raw, "nextCursor"); err != nil {
			return ReadyPage{}, err
		}
		if page.NextCursor == "" {
			return ReadyPage{}, errors.New("nextCursor is empty")
		}
	}
	items, err := jsonArray(m["items"], "items")
	if err != nil {
		return ReadyPage{}, err
	}
	seen := map[string]bool{}
	for i, raw := range items {
		item, err := parseReadyItem(raw)
		if err != nil {
			return ReadyPage{}, fmt.Errorf("items[%d]: %w", i, err)
		}
		if seen[item.ID] {
			return ReadyPage{}, fmt.Errorf("items[%d]: bead %s repeats on the page", i, item.ID)
		}
		seen[item.ID] = true
		page.Items = append(page.Items, item)
	}
	return page, nil
}

func parseReadyItem(raw json.RawMessage) (ReadyItem, error) {
	m, err := decodeObject(raw, "a bead", nil, "id", "type", "revision")
	if err != nil {
		return ReadyItem{}, err
	}
	item := ReadyItem{Raw: append(json.RawMessage(nil), raw...)}
	if item.ID, err = nonEmptyString(m["id"], "id"); err != nil {
		return ReadyItem{}, err
	}
	if item.Type, err = nonEmptyString(m["type"], "type"); err != nil {
		return ReadyItem{}, err
	}
	if item.Revision, err = natural(m["revision"], "revision"); err != nil {
		return ReadyItem{}, err
	}
	for _, member := range []struct {
		name string
		dst  *string
	}{{"status", &item.Status}, {"project", &item.Project}, {"name", &item.Name}} {
		if raw, ok := m[member.name]; ok {
			if *member.dst, err = jsonString(raw, member.name); err != nil {
				return ReadyItem{}, err
			}
		}
	}
	return item, nil
}

// ParseReadyCount parses a bead.ready countOnly result: an empty items
// array, asOf, count and, with groupByType, groups in the object form
// {"<type>":<count>}.
func ParseReadyCount(result json.RawMessage) (ReadyCount, error) {
	m, err := decodeObject(result, "a bead.ready countOnly result", []string{"items", "asOf", "count", "groups"}, "items", "asOf", "count")
	if err != nil {
		return ReadyCount{}, err
	}
	if err := emptyArray(m["items"], "items"); err != nil {
		return ReadyCount{}, err
	}
	var out ReadyCount
	if out.AsOf, err = parseAsOf(m["asOf"]); err != nil {
		return ReadyCount{}, err
	}
	if out.Count, err = count(m["count"], "count"); err != nil {
		return ReadyCount{}, err
	}
	if raw, ok := m["groups"]; ok {
		if first(raw) != '{' {
			return ReadyCount{}, errors.New("bead.ready groups are not the object form {\"<type>\":<count>}")
		}
		groups, err := ParseGroups(raw)
		if err != nil {
			return ReadyCount{}, err
		}
		out.Groups = &groups
	}
	return out, nil
}

// ParseViewSummary parses a view.run type summary: an empty items array,
// asOf, groups in the array form [{"key","count","items":[]}] (absent when
// nothing is visible) and optional projection health. A cursor, a count
// or an elided group (an incomplete result) is refused.
func ParseViewSummary(result json.RawMessage) (ViewSummary, error) {
	m, err := decodeObject(result, "a view.run type summary", []string{"items", "asOf", "groups", "projection"}, "items", "asOf")
	if err != nil {
		return ViewSummary{}, err
	}
	if err := emptyArray(m["items"], "items"); err != nil {
		return ViewSummary{}, err
	}
	var out ViewSummary
	if out.AsOf, err = parseAsOf(m["asOf"]); err != nil {
		return ViewSummary{}, err
	}
	out.Groups = GroupCounts{Keys: []string{}, Counts: map[string]int{}}
	if raw, ok := m["groups"]; ok {
		if first(raw) != '[' {
			return ViewSummary{}, errors.New("view.run groups are not the array form [{\"key\",\"count\",\"items\"}]")
		}
		if out.Groups, err = ParseGroups(raw); err != nil {
			return ViewSummary{}, err
		}
	}
	return out, nil
}

// ParseGroups parses count groups in either wire form: the bead.ready
// groupByType object {"<type>":<count>} or the view.run array
// [{"key":"<type>","count":<count>,"items":[]}]. Keys are non-empty and
// unique, counts are nonnegative integers, and an array group carries no
// items and no elision: these are complete counts.
func ParseGroups(raw json.RawMessage) (GroupCounts, error) {
	out := GroupCounts{Keys: []string{}, Counts: map[string]int{}}
	add := func(key string, n int) error {
		if key == "" {
			return errors.New("a group has an empty key")
		}
		if _, dup := out.Counts[key]; dup {
			return fmt.Errorf("group %q repeats", key)
		}
		out.Keys = append(out.Keys, key)
		out.Counts[key] = n
		return nil
	}
	switch first(raw) {
	case '{':
		keys, m, err := objectMembers(raw)
		if err != nil {
			return GroupCounts{}, fmt.Errorf("groups: %w", err)
		}
		for _, key := range keys {
			n, err := count(m[key], "group "+key)
			if err != nil {
				return GroupCounts{}, err
			}
			if err := add(key, n); err != nil {
				return GroupCounts{}, err
			}
		}
	case '[':
		groups, err := jsonArray(raw, "groups")
		if err != nil {
			return GroupCounts{}, err
		}
		for i, g := range groups {
			m, err := decodeObject(g, fmt.Sprintf("groups[%d]", i), []string{"key", "count", "items", "elided"}, "key", "count", "items")
			if err != nil {
				return GroupCounts{}, err
			}
			key, err := jsonString(m["key"], fmt.Sprintf("groups[%d].key", i))
			if err != nil {
				return GroupCounts{}, err
			}
			if _, elided := m["elided"]; elided {
				return GroupCounts{}, fmt.Errorf("group %q is elided: the count is incomplete", key)
			}
			if err := emptyArray(m["items"], fmt.Sprintf("group %q items", key)); err != nil {
				return GroupCounts{}, err
			}
			n, err := count(m["count"], fmt.Sprintf("group %q count", key))
			if err != nil {
				return GroupCounts{}, err
			}
			if err := add(key, n); err != nil {
				return GroupCounts{}, err
			}
		}
	default:
		return GroupCounts{}, errors.New("groups are neither an object nor an array")
	}
	return out, nil
}

// ParseClaim parses a bead.claimNext result: the JSON null (Null), or a
// ClaimResult with revision, results and warnings and, together, the lease
// members leaseExpiresAt and leaseTtlMs. Each result has a ref with a
// non-empty id and a revision; a record, when present, has the same id.
func ParseClaim(result json.RawMessage) (Claim, error) {
	if bytes.Equal(bytes.TrimSpace(result), []byte("null")) {
		return Claim{Null: true}, nil
	}
	m, err := decodeObject(result, "a bead.claimNext result", []string{"revision", "results", "warnings", "leaseExpiresAt", "leaseTtlMs"}, "revision", "results", "warnings")
	if err != nil {
		return Claim{}, err
	}
	var out Claim
	if out.Revision, err = natural(m["revision"], "revision"); err != nil {
		return Claim{}, err
	}
	warnings, err := jsonArray(m["warnings"], "warnings")
	if err != nil {
		return Claim{}, err
	}
	out.Warnings = len(warnings)
	expires, hasExpires := m["leaseExpiresAt"]
	ttl, hasTTL := m["leaseTtlMs"]
	if hasExpires != hasTTL {
		return Claim{}, errors.New("a claim result carries only one of leaseExpiresAt and leaseTtlMs")
	}
	if hasExpires {
		if out.LeaseExpiresAt, err = nonEmptyString(expires, "leaseExpiresAt"); err != nil {
			return Claim{}, err
		}
		if out.LeaseTTLMs, err = natural(ttl, "leaseTtlMs"); err != nil {
			return Claim{}, err
		}
	}
	results, err := jsonArray(m["results"], "results")
	if err != nil {
		return Claim{}, err
	}
	for i, raw := range results {
		item, err := parseClaimedItem(raw)
		if err != nil {
			return Claim{}, fmt.Errorf("results[%d]: %w", i, err)
		}
		out.Results = append(out.Results, item)
	}
	return out, nil
}

func parseClaimedItem(raw json.RawMessage) (ClaimedItem, error) {
	m, err := decodeObject(raw, "a claim result", []string{"ref", "revision", "record", "setBy", "replaced"}, "ref", "revision")
	if err != nil {
		return ClaimedItem{}, err
	}
	ref, err := decodeObject(m["ref"], "ref", []string{"id", "branch"}, "id")
	if err != nil {
		return ClaimedItem{}, err
	}
	var item ClaimedItem
	if item.ID, err = nonEmptyString(ref["id"], "ref.id"); err != nil {
		return ClaimedItem{}, err
	}
	if item.Revision, err = natural(m["revision"], "revision"); err != nil {
		return ClaimedItem{}, err
	}
	raw, ok := m["record"]
	if !ok {
		return item, nil
	}
	if first(raw) != '{' {
		return ClaimedItem{}, errors.New("record is not an object")
	}
	var record struct {
		ID      string                     `json:"id"`
		Type    string                     `json:"type"`
		Project string                     `json:"project"`
		Status  string                     `json:"status"`
		Fields  map[string]json.RawMessage `json:"fields"`
		Lease   *struct {
			Principal model.PrincipalRef `json:"principal"`
			Agent     string             `json:"agent"`
			ExpiresAt string             `json:"expiresAt"`
			TTLMs     model.Natural      `json:"ttlMs"`
			Epoch     model.Natural      `json:"epoch"`
		} `json:"lease"`
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		return ClaimedItem{}, fmt.Errorf("record: %w", err)
	}
	if record.ID != item.ID {
		return ClaimedItem{}, fmt.Errorf("the record id %q is not the result ref %q", record.ID, item.ID)
	}
	item.Record = append(json.RawMessage(nil), raw...)
	item.Type, item.Project, item.Status = record.Type, record.Project, record.Status
	if status, ok := record.Fields["status"]; ok && item.Status == "" {
		if item.Status, err = jsonString(status, "record.fields.status"); err != nil {
			return ClaimedItem{}, err
		}
	}
	if l := record.Lease; l != nil {
		lease := &ClaimLease{Principal: l.Principal, Agent: l.Agent, ExpiresAt: l.ExpiresAt}
		if lease.TTLMs, err = l.TTLMs.Uint64(); err != nil {
			return ClaimedItem{}, fmt.Errorf("record.lease.ttlMs: %w", err)
		}
		if lease.Epoch, err = l.Epoch.Uint64(); err != nil {
			return ClaimedItem{}, fmt.Errorf("record.lease.epoch: %w", err)
		}
		item.Lease = lease
	}
	return item, nil
}

// parseAsOf parses an asOf member: revision and an optional non-empty
// incarnation.
func parseAsOf(raw json.RawMessage) (AsOf, error) {
	m, err := decodeObject(raw, "asOf", []string{"revision", "incarnation"}, "revision")
	if err != nil {
		return AsOf{}, err
	}
	var out AsOf
	if out.Revision, err = natural(m["revision"], "asOf.revision"); err != nil {
		return AsOf{}, err
	}
	if inc, ok := m["incarnation"]; ok {
		if out.Incarnation, err = nonEmptyString(inc, "asOf.incarnation"); err != nil {
			return AsOf{}, err
		}
	}
	return out, nil
}

// first is the first non-space byte of raw, or 0.
func first(raw []byte) byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0
	}
	return trimmed[0]
}

// objectMembers decodes one JSON object into its members in wire order. It
// refuses anything but exactly one object, and duplicate member names.
func objectMembers(raw []byte) ([]string, map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, errors.New("not a JSON object")
	}
	var keys []string
	members := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, nil, errors.New("not a JSON object")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, nil, err
		}
		if _, dup := members[key]; dup {
			return nil, nil, fmt.Errorf("member %q repeats", key)
		}
		keys = append(keys, key)
		members[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("data after the JSON object")
	}
	return keys, members, nil
}

// decodeObject decodes the object what into its members. allowed nil
// admits any member; otherwise a member outside allowed is refused. Every
// required member must be present.
func decodeObject(raw []byte, what string, allowed []string, required ...string) (map[string]json.RawMessage, error) {
	keys, m, err := objectMembers(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if allowed != nil {
		for _, key := range keys {
			if !containsString(allowed, key) {
				return nil, fmt.Errorf("%s has the unexpected member %q", what, key)
			}
		}
	}
	for _, key := range required {
		if _, ok := m[key]; !ok {
			return nil, fmt.Errorf("%s lacks the member %q", what, key)
		}
	}
	return m, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// jsonArray decodes a JSON array (never null) into its elements.
func jsonArray(raw json.RawMessage, what string) ([]json.RawMessage, error) {
	if first(raw) != '[' {
		return nil, fmt.Errorf("%s is not an array", what)
	}
	var out []json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return out, nil
}

// emptyArray requires an empty JSON array.
func emptyArray(raw json.RawMessage, what string) error {
	items, err := jsonArray(raw, what)
	if err != nil {
		return err
	}
	if len(items) != 0 {
		return fmt.Errorf("%s has %d entries, want none", what, len(items))
	}
	return nil
}

// jsonString decodes a JSON string (never null).
func jsonString(raw json.RawMessage, what string) (string, error) {
	if first(raw) != '"' {
		return "", fmt.Errorf("%s is not a string", what)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return s, nil
}

func nonEmptyString(raw json.RawMessage, what string) (string, error) {
	s, err := jsonString(raw, what)
	if err == nil && s == "" {
		err = fmt.Errorf("%s is empty", what)
	}
	return s, err
}

// natural decodes a nonnegative JSON integer that fits uint64.
func natural(raw json.RawMessage, what string) (uint64, error) {
	var n model.Natural
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, fmt.Errorf("%s is not a nonnegative integer: %w", what, err)
	}
	v, err := n.Uint64()
	if err != nil {
		return 0, fmt.Errorf("%s does not fit 64 bits: %w", what, err)
	}
	return v, nil
}

// count decodes a nonnegative JSON integer that fits int32, the range of
// every bounded count the catalog defines.
func count(raw json.RawMessage, what string) (int, error) {
	v, err := natural(raw, what)
	if err != nil {
		return 0, err
	}
	if v > math.MaxInt32 {
		return 0, fmt.Errorf("%s %d is out of range", what, v)
	}
	return int(v), nil
}
