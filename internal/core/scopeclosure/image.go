// Package scopeclosure builds revision-bound membership from a complete final
// graph image. Storage owns atomic publication and the trusted image digest.
package scopeclosure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

var (
	ErrCoverage = errors.New("scope closure coverage does not match the requested view")
	ErrBudget   = errors.New("scope closure budget exceeded")
	ErrInvalid  = errors.New("invalid scope membership")
	ErrCycle    = errors.New("cyclic scope membership")
)

// Binding addresses one branch-zero view. A provider checkpoint can change
// independently of core Head, so its observed generation is part of the key.
type Binding struct {
	StoreID            string         `json:"storeId"`
	Incarnation        string         `json:"incarnation"`
	Revision           model.Revision `json:"revision"`
	OntologyRevision   model.Revision `json:"ontologyRevision"`
	Overlay            string         `json:"overlay,omitempty"`
	WorkflowGeneration uint64         `json:"workflowGeneration,omitempty"`
}
type Node struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// SourceOverlay selects the declarations governing this node as a member.
	SourceOverlay string `json:"sourceOverlay,omitempty"`
	Status        string `json:"status"`
	// Overlay is the node's effective workflow binding, defaulting to its ID.
	Overlay  string         `json:"overlay,omitempty"`
	Revision model.Revision `json:"revision"`
	Archived bool           `json:"archived,omitempty"`
}
type Edge struct {
	Source     string               `json:"source"`
	Target     string               `json:"target"`
	Kind       string               `json:"kind"`
	Relation   string               `json:"relation"`
	Properties model.LinkProperties `json:"properties,omitempty"`
	Archived   bool                 `json:"archived,omitempty"`
	Revision   model.Revision       `json:"revision"`
}
type Row struct {
	Kind     string `json:"kind"`
	Relation string `json:"relation"`
	Ancestor string `json:"ancestor"`
	Member   string `json:"member"`
	Depth    int    `json:"depth"`
}
type OverlayRow struct {
	Relation string `json:"relation"`
	Member   string `json:"member"`
	// Target is populated when the caller must explicitly select that scope.
	Target  string `json:"target,omitempty"`
	Overlay string `json:"overlay"`
}
type Image struct {
	Binding        Binding      `json:"binding"`
	OntologyDigest string       `json:"ontologyDigest"`
	SourceDigest   string       `json:"sourceDigest"`
	Rows           []Row        `json:"rows"`
	Overlays       []OverlayRow `json:"overlays"`
}

func validName(s string) bool { return s != "" && utf8.ValidString(s) }
func visible(revision, head model.Revision) bool {
	if revision == "" || revision.IsZero() || revision.String() != string(revision) {
		return false
	}
	n, err := revision.Compare(head)
	return err == nil && n <= 0
}
func (b Binding) valid() bool {
	return validName(b.StoreID) && validName(b.Incarnation) && utf8.ValidString(b.Overlay) &&
		visible(b.Revision, b.Revision) && visible(b.OntologyRevision, b.Revision)
}
func digest(domain string, value any) (string, error) {
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	if err := json.NewEncoder(h).Encode(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const imageDomain = "plug/scope-closure/image/1"

func (i Image) Digest() (string, error) { return digest(imageDomain, i) }

// ReadStored authenticates the exact published bytes before decoding. The
// writer stores json.Marshal(Image); Digest's Encoder writes those same bytes
// followed by a newline. Installation checks need only the bound header.
func ReadStored(raw []byte, binding Binding, ontologyDigest, trustedDigest string, materialize bool) (Image, error) {
	var image Image
	if !binding.valid() || len(ontologyDigest) != 64 {
		return image, ErrCoverage
	}
	h := sha256.New()
	h.Write([]byte(imageDomain + "\x00"))
	h.Write(raw)
	h.Write([]byte{'\n'})
	if hex.EncodeToString(h.Sum(nil)) != trustedDigest {
		return image, ErrCoverage
	}
	if materialize {
		if err := json.Unmarshal(raw, &image); err != nil {
			return Image{}, fmt.Errorf("%w: %v", ErrCoverage, err)
		}
	} else {
		var header struct {
			Binding        Binding `json:"binding"`
			OntologyDigest string  `json:"ontologyDigest"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return Image{}, fmt.Errorf("%w: %v", ErrCoverage, err)
		}
		image.Binding, image.OntologyDigest = header.Binding, header.OntologyDigest
	}
	if image.Binding != binding || image.OntologyDigest != ontologyDigest {
		return Image{}, ErrCoverage
	}
	return image, nil
}

// ReadStoredBounded authenticates a closure image while enforcing the caller's
// row, work, and depth budget before materializing the complete row slice.
// The authenticated bytes remain the source of truth, and the ordinary
// ReadStored path performs the final digest and image binding checks.
func ReadStoredBounded(raw []byte, binding Binding, ontologyDigest, trustedDigest string, limits Limits) (Image, error) {
	if limits.MaxRows < 1 || limits.MaxWork < 1 || limits.MaxDepth < 1 {
		return Image{}, ErrBudget
	}
	var envelope struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Image{}, fmt.Errorf("%w: %v", ErrCoverage, err)
	}
	if len(envelope.Rows) > limits.MaxRows || len(envelope.Rows) > limits.MaxWork {
		return Image{}, ErrBudget
	}
	for _, encoded := range envelope.Rows {
		var row Row
		if err := json.Unmarshal(encoded, &row); err != nil {
			return Image{}, fmt.Errorf("%w: %v", ErrCoverage, err)
		}
		if row.Depth < 0 || row.Depth > limits.MaxDepth {
			return Image{}, ErrBudget
		}
	}
	return ReadStored(raw, binding, ontologyDigest, trustedDigest, true)
}

// Verify requires the expected commitment from the trusted transaction or its
// authenticated historical record, separately from the image being verified.
// No range is inferred from a current image or an unchanged ontology digest.
func (i Image) Verify(binding Binding, ontologyDigest, trustedDigest string) error {
	if !binding.valid() || i.Binding != binding || i.OntologyDigest != ontologyDigest || len(ontologyDigest) != 64 {
		return ErrCoverage
	}
	got, err := i.Digest()
	if err != nil {
		return err
	}
	if got != trustedDigest {
		return ErrCoverage
	}
	return nil
}

type Limits struct{ MaxDepth, MaxRows, MaxWork int }

func DefaultLimits() Limits { return Limits{MaxDepth: 64, MaxRows: 100000, MaxWork: 1000000} }

type budget struct {
	ctx context.Context
	Limits
	rows, work int
}

func (b *budget) use(n int) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	if n < 0 || n > b.MaxWork-b.work {
		return fmt.Errorf("%w: traversal work", ErrBudget)
	}
	b.work += n
	return nil
}
func (b *budget) emit() error {
	if b.rows >= b.MaxRows {
		return fmt.Errorf("%w: output rows", ErrBudget)
	}
	b.rows++
	return nil
}
