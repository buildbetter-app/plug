// Package recordimage holds the canonical stored wire shapes and pure helpers
// shared by the live pipeline and the deterministic receiving planner.
package recordimage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type Document struct {
	ID        string              `json:"id"`
	Type      string              `json:"type"`
	Project   string              `json:"project,omitempty"`
	Name      string              `json:"name,omitempty"`
	Slug      *string             `json:"slug,omitempty"`
	Status    string              `json:"status,omitempty"`
	UpdatedAt *time.Time          `json:"updatedAt,omitempty"`
	CreatedBy *model.PrincipalRef `json:"createdBy,omitempty"`
	Revision  model.Revision      `json:"revision,omitempty"`
	Archived  bool                `json:"archived,omitempty"`
	// Extensions holds opaque top-level members retained by the scope migration.
	Extensions map[string]json.RawMessage `json:"-"`
	Parent     *model.Ref                 `json:"parent,omitempty"`
	// Imported hierarchy has one parent edge, without a duplicate generic link.
	ParentMetadata *model.LinkMetadata        `json:"parentMetadata,omitempty"`
	Fields         map[string]any             `json:"fields"`
	Metadata       map[string]json.RawMessage `json:"metadata,omitempty"`
	Labels         []string                   `json:"labels,omitempty"`
	Comments       []Comment                  `json:"comments,omitempty"`
	Links          []Link                     `json:"links,omitempty"`
	Attachments    []model.Attachment         `json:"attachments,omitempty"`
	Lease          *ClaimLease                `json:"lease,omitempty"`
	// Core timestamps are outside ontology fields and cannot be patched by a
	// request or subscriber. Missing values preserve legacy unknown instants.
	CreatedAt *time.Time `json:"createdAt,omitempty"`
	StartedAt *time.Time `json:"startedAt,omitempty"`
	ClosedAt  *time.Time `json:"closedAt,omitempty"`
	// CloseReason records the first typed close, including an explicit empty
	// reason. Comments can carry later settlement text without replacing it.
	CloseReason *string `json:"closeReason,omitempty"`
}

// ReadNodeCore validates the original tokens before a write can replace them.
// Migrated documents expose status and labels to existing consumers. Body
// removes their compatibility projections before persistence.
func (d *Document) ReadNodeCore(raw []byte) error {
	if d.Name == "" && d.Slug == nil {
		return model.VisitBeadMembers(raw, func(key string, _ []byte) error {
			if strings.EqualFold(key, "slug") || strings.EqualFold(key, "name") {
				return fmt.Errorf("node identity requires a nonempty canonical name")
			}
			return nil
		})
	}
	if strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("missing node name")
	}
	if d.Slug != nil {
		if *d.Slug == d.ID {
			return fmt.Errorf("node slug collides with its immutable ID")
		}
		if err := model.ValidateSlug(*d.Slug); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	err := model.VisitBeadMembers(raw, func(key string, value []byte) error {
		if seen[key] {
			return fmt.Errorf("duplicate node member %q", key)
		}
		seen[key] = true
		if key == "fields" {
			seenFields := map[string]bool{}
			if err := model.VisitJSONObject(value, func(name string, _ []byte) error {
				if seenFields[name] {
					return fmt.Errorf("duplicate migrated field %q", name)
				}
				seenFields[name] = true
				return nil
			}); err != nil {
				return err
			}
		}
		switch key {
		case "id", "type", "name", "slug", "status", "revision", "updatedAt", "createdBy", "createdAt", "archived", "fields", "metadata", "parent", "parentMetadata", "comments", "links", "attachments", "lease", "closedAt", "startedAt", "closeReason":
		case "project", "title", "labels":
			return fmt.Errorf("legacy member %q on a migrated node", key)
		default:
			for _, known := range []string{"id", "type", "name", "slug", "status", "revision", "updatedAt", "createdBy", "createdAt", "archived", "fields", "metadata", "parent", "parentMetadata", "comments", "links", "attachments", "lease", "closedAt", "startedAt", "closeReason", "project", "title", "labels"} {
				if strings.EqualFold(known, key) {
					return fmt.Errorf("noncanonical node member %q", key)
				}
			}
			if d.Extensions == nil {
				d.Extensions = make(map[string]json.RawMessage)
			}
			d.Extensions[key] = bytes.Clone(value)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, ok := d.Fields["status"]; ok {
		return fmt.Errorf("node stores a second status in fields")
	}
	if title, ok := d.Fields["title"]; ok && title != d.Name {
		return fmt.Errorf("node stores a conflicting title")
	}
	if d.Fields == nil {
		return nil
	}
	if d.Status != "" {
		d.Fields["status"] = d.Status
	}
	d.Labels = nil
	switch labels := d.Fields["labels"].(type) {
	case []string:
		d.Labels = append([]string(nil), labels...)
	case []any:
		if len(labels) == 0 {
			break
		}
		projected := make([]string, len(labels))
		for i, value := range labels {
			label, ok := value.(string)
			if !ok {
				return nil
			}
			projected[i] = label
		}
		d.Labels = projected
	}
	return nil
}

// FieldValue resolves public typed-field selectors against the decoded image.
func (d Document) FieldValue(name string) any {
	if d.Name != "" && name == "title" {
		return d.Name
	}
	return d.Fields[name]
}

// CheckNodeRevision applies only to a persisted envelope. During preparation a
// create can still be awaiting its initial status and commit revision.
func (d Document) CheckNodeRevision(revision model.Revision) error {
	if d.Name != "" && (strings.TrimSpace(d.Status) == "" || revision.IsZero() || d.Revision != revision) {
		return fmt.Errorf("stored node requires its status and exact record revision")
	}
	return nil
}

// Body returns the edition appropriate for this document. Legacy documents
// keep their original struct encoder, including the original member order.
func (d Document) Body() ([]byte, error) {
	if d.Name == "" {
		return json.Marshal(d)
	}
	d.Fields = maps.Clone(d.Fields)
	if status, ok := d.Fields["status"].(string); ok {
		d.Status = status
	}
	delete(d.Fields, "status")
	delete(d.Fields, "title")
	d.Project = ""
	d.Labels = nil
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	if d.Slug == nil {
		body["slug"] = json.RawMessage("null")
	}
	for key, value := range d.Extensions {
		body[key] = value
	}
	return json.Marshal(body)
}

type MemoryDocument struct {
	ID       string         `json:"id"`
	Key      string         `json:"key"`
	Content  string         `json:"content"`
	Metadata map[string]any `json:"metadata,omitempty"`
	Overlay  *MemoryOverlay `json:"sourceOverlay,omitempty"`
}

type Comment struct {
	Body         string             `json:"body"`
	Principal    model.PrincipalRef `json:"principal"`
	Time         time.Time          `json:"time"`
	Origin       string             `json:"origin,omitempty"`
	SourceAuthor string             `json:"sourceAuthor,omitempty"`
	SourceTime   *time.Time         `json:"sourceTime,omitempty"`
}

type Link struct {
	TargetKind model.LinkTargetKind `json:"targetKind,omitempty"`
	To         model.Ref            `json:"to"`
	Kind       string               `json:"kind"`
	Properties model.LinkProperties `json:"properties,omitempty"`
	Metadata   *model.LinkMetadata  `json:"metadata,omitempty"`
}

func (link *Link) UnmarshalJSON(data []byte) error {
	var v Link
	members := map[string]any{
		"targetKind": &v.TargetKind, "to": &v.To, "kind": &v.Kind,
		"properties": &v.Properties, "metadata": &v.Metadata,
	}
	if err := model.DecodeLinkMembers(data, members); err != nil {
		return err
	}
	if _, missing := members["to"]; missing || !model.ValidLinkKind(v.Kind) {
		return fmt.Errorf("stored link requires a kind and target reference")
	}
	*link = v
	return nil
}

// ValidateLinkIdentities checks semantic endpoints before a decoded document
// is used. Structural decoding preserves valid Ref shapes so that hierarchy
// readers can report their specific legacy-parent errors first.
func (d Document) ValidateLinkIdentities() error {
	hasProperties := false
	for _, link := range d.Links {
		if err := model.ValidateStoredLinkIdentity(link.Kind, link.To); err != nil {
			return err
		}
		hasProperties = hasProperties || len(link.Properties) > 0
	}
	// Historical property-free images keep their original interpretation. A
	// property-bearing edge must have a single address for updates and history.
	if !hasProperties || len(d.Links) < 2 {
		return nil
	}
	type endpoint struct {
		domain model.LinkTargetKind
		id     string
	}
	seen := make(map[endpoint]bool, len(d.Links))
	for _, link := range d.Links {
		domain, err := link.TargetKind.Normalized()
		if err != nil {
			return err
		}
		key := endpoint{domain, link.To.ID}
		valued := len(link.Properties) > 0
		if previous, exists := seen[key]; exists && (valued || previous) {
			return fmt.Errorf("duplicate identity for a property-bearing link")
		}
		seen[key] = valued
	}
	return nil
}

type ClaimLease struct {
	Principal model.PrincipalRef `json:"principal"`
	Agent     string             `json:"agent,omitempty"`
	ExpiresAt time.Time          `json:"expiresAt"`
	TtlMs     model.Natural      `json:"ttlMs"`
	Epoch     model.Natural      `json:"epoch"`
}

func NewImportedComment(profile driver.RestoreImportProfile, body, sourceAuthor string, sourceTime, restoreTime time.Time) (Comment, error) {
	bound, err := profile.Detached()
	if err != nil {
		return Comment{}, err
	}
	author, err := NormalizeSourceAuthor(sourceAuthor)
	if err != nil {
		return Comment{}, err
	}
	if sourceTime.IsZero() || restoreTime.IsZero() {
		return Comment{}, fmt.Errorf("imported comment requires source and restore times")
	}
	return Comment{Body: body, Principal: bound.Admission.Actor, Time: restoreTime, Origin: "import", SourceAuthor: author, SourceTime: &sourceTime}, nil
}

func NormalizeSourceAuthor(author string) (string, error) {
	if !utf8.ValidString(author) {
		return "", fmt.Errorf("source author must be valid Unicode")
	}
	author = strings.TrimSpace(author)
	if utf8.RuneCountInString(author) > 256 {
		return "", fmt.Errorf("source author exceeds 256 Unicode scalars")
	}
	for _, r := range author {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return "", fmt.Errorf("source author contains a control or format character")
		}
	}
	return author, nil
}

func (c Comment) Validate() error {
	if c.Origin == "" {
		if c.SourceAuthor != "" || c.SourceTime != nil {
			return fmt.Errorf("legacy comment cannot carry import provenance")
		}
		return nil
	}
	author, err := NormalizeSourceAuthor(c.SourceAuthor)
	if err != nil {
		return err
	}
	if c.Origin != "import" || c.SourceTime == nil || c.SourceTime.IsZero() || c.Time.IsZero() || author != c.SourceAuthor {
		return fmt.Errorf("invalid imported comment provenance")
	}
	_, err = json.Marshal(c.Principal)
	return err
}

type MemoryOverlay struct {
	Source         model.Ref          `json:"source"`
	SourceRevision model.Revision     `json:"sourceRevision"`
	SourceSHA256   string             `json:"sourceSha256"`
	Principal      model.PrincipalRef `json:"principal"`
	Time           time.Time          `json:"time"`
	Generation     uint64             `json:"generation"`
	Deleted        bool               `json:"deleted"`
}

// CreationTime returns the immutable host-supplied creation instant. A legacy
// body without createdAt has no known instant: neither its latest version time
// nor the time of a read or later edit is evidence of creation.
func (d Document) CreationTime() (time.Time, bool) {
	if d.CreatedAt == nil || d.CreatedAt.IsZero() {
		return time.Time{}, false
	}
	return d.CreatedAt.UTC(), true
}

// ReadyInputs retains only the row-local facts used to evaluate an ordinary
// member under the requesting scope's effective Ready policy.
type ReadyInputs struct {
	ID, Type        string
	fields          map[string]any
	status          string
	created         time.Time
	revision        model.Revision
	invalidRevision bool
	leaseUntil      *string
	dynamic         bool
}

func (d Document) ReadyInputs(revision model.Revision) ReadyInputs {
	status, _ := d.Fields["status"].(string)
	fields := maps.Clone(d.Fields)
	delete(fields, "status")
	created, known := d.CreationTime()
	var leaseUntil *string
	if d.Lease != nil {
		until := driver.ScopeReadyTimeKey(d.Lease.ExpiresAt)
		leaseUntil = &until
	}
	return ReadyInputs{
		ID: d.ID, Type: d.Type, fields: fields, status: status, created: created,
		revision: revision, invalidRevision: d.CheckNodeRevision(revision) != nil,
		leaseUntil: leaseUntil,
		dynamic:    !known || strings.Contains(d.ID, "/") || d.Parent != nil || len(d.Links) != 0 || len(d.Metadata) != 0,
	}
}

// ScopeReadyEntry evaluates a member under the selected ordering. False
// signals that the scope requires a domain read for this member.
func (r ReadyInputs) ScopeReadyEntry(e ontology.Effective) (driver.ScopeReadyEntry, bool) {
	entry := driver.ScopeReadyEntry{ID: r.ID, Type: r.Type, DefaultExcluded: ontology.DefaultReadyTypeExcluded(r.Type)}
	if e.LegacyContract() || r.invalidRevision || len(e.CheckStoredFields(r.Type, r.fields, r.revision)) != 0 {
		return entry, false
	}
	state := ontology.BeadState{ID: r.ID, Type: r.Type, Status: r.status, Fields: r.fields}
	if !e.ReadyEligible(r.Type, r.status) || !e.ReadyFieldsPass(state) || r.fields["blocked"] == true {
		return entry, true
	}
	if r.leaseUntil != nil {
		// A matching heartbeat can only extend the durable deadline. Suppress
		// this row until that instant, then consult the effective lease.
		if *r.leaseUntil == "" {
			return entry, false
		}
		entry.LeaseUntil = r.leaseUntil
		return entry, true
	}
	if r.dynamic {
		return entry, false
	}
	order, problems := e.ReadyTuple(r.Type, r.ID, r.fields, r.created)
	if len(problems) != 0 {
		return entry, false
	}
	key := order.StorageKey()
	position := driver.ScopeReadyPosition{OrderKey: key, MemberID: r.ID}
	if !position.Valid() {
		return entry, false
	}
	entry.OrderKey = key
	return entry, true
}

func (d Document) ValidateLifecycleTimes() error {
	for _, value := range []struct {
		name string
		at   *time.Time
	}{{"createdAt", d.CreatedAt}, {"startedAt", d.StartedAt}, {"closedAt", d.ClosedAt}} {
		if value.at != nil && value.at.IsZero() {
			return fmt.Errorf("invalid bead %s", value.name)
		}
	}
	return nil
}
