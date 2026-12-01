// Package scopemigration plans the atomic transition from legacy project
// strings to ordinary nodes and declared membership edges on a pinned archive.
package scopemigration

import (
	"encoding/json"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
)

const Class = model.ScopeMigrationClass
const MappingID = model.ScopeMigrationMappingID
const MarkerID = model.ScopeMigrationMarkerID

type NodeRef = recordimage.NodeRef

type ProviderPin struct {
	Namespace          string   `json:"namespace"`
	Binding            string   `json:"binding"`
	Generation         uint64   `json:"generation"`
	LogicalDigest      string   `json:"logicalDigest"`
	OriginDigest       string   `json:"originDigest,omitempty"`
	InventoryDigest    string   `json:"inventoryDigest"`
	CheckpointDigest   string   `json:"checkpointDigest"`
	LegacyNullReceipts []string `json:"legacyNullReceipts,omitempty"`
}

type Pins struct {
	StoreID              string            `json:"storeId"`
	Incarnation          string            `json:"incarnation"`
	ArchiveDigest        string            `json:"archiveDigest"`
	SourceOntologyID     string            `json:"sourceOntologyId"`
	SourceOntologyDigest string            `json:"sourceOntologyDigest"`
	OntologyDigest       string            `json:"ontologyDigest"`
	Head                 uint64            `json:"head"`
	HistoryFloor         uint64            `json:"historyFloor"`
	OntologyRevision     uint64            `json:"ontologyRevision"`
	Providers            []ProviderPin     `json:"providers"`
	IndexRoots           map[string]string `json:"indexRoots"`
}

// Supply every retained change for ordinary beads, including tombstones.
// For a nonzero history floor, Baseline identifies a row read from the
// authoritative complete snapshot at the floor using its original revision.
type Version struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
	Body     []byte `json:"body,omitempty"`
	Deleted  bool   `json:"deleted,omitempty"`
	Baseline bool   `json:"baseline,omitempty"`
}

// Live provider-owned targets acquire edges without creating ordinary nodes.
// Durable marks a route to an existing ordinary target. Terminal-only routes
// contribute source names to the historical mapping without an active edge.
type ProviderItem struct {
	Provider   string `json:"provider"`
	Plane      string `json:"plane"`
	Status     string `json:"status,omitempty"`
	SourceID   string `json:"sourceId"`
	ID         string `json:"id"`
	Type       string `json:"type"`
	SourceName string `json:"sourceName"`
	ScopeName  string `json:"scopeName,omitempty"` // current owner from the observed item; independent of its source route
	Live       bool   `json:"live"`
	Durable    bool   `json:"durable,omitempty"`
}

// ProviderNode is a live provider-owned node with no implied source route.
type ProviderNode struct {
	Provider  string `json:"provider"`
	ID        string `json:"id"`
	Type      string `json:"type"`
	ScopeName string `json:"scopeName"`
	Status    string `json:"status"`
}

type SourcePartition struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}

type Input struct {
	ProviderNodes      []ProviderNode
	SourcePartitions   []SourcePartition
	Pins               Pins
	SourceOntologyBody []byte
	Versions           []Version
	ProviderItems      []ProviderItem
	ReservedKeys       []string // includes retained and retired IDs/slugs outside Versions
	BaselineComplete   bool     // complete pinned floor read, including the empty result
}

type Target struct {
	ID     string                     `json:"id"`
	Slug   string                     `json:"slug,omitempty"`
	Status string                     `json:"status,omitempty"`
	Fields map[string]json.RawMessage `json:"fields,omitempty"`
}

// Time and Principal are explicit changeset header values supplied by the
// rehearsal or publisher and are committed along with the sealed decisions.
type Config struct {
	Time               time.Time            `json:"time"`
	Principal          model.PrincipalRef   `json:"principal"`
	TargetOntologyBody []byte               `json:"targetOntologyBody"`
	Relation           string               `json:"relation"`
	EdgeKind           string               `json:"edgeKind"`
	TargetType         string               `json:"targetType"`
	SourceTypes        []string             `json:"sourceTypes"`
	Properties         model.LinkProperties `json:"properties,omitempty"`
	Targets            map[string]Target    `json:"targets"`
	Assignments        map[string]string    `json:"assignments,omitempty"` // explicit item ID to source name for unassigned current items
}

type Binding struct {
	SourceName string  `json:"sourceName"`
	Target     NodeRef `json:"target"`
}

type Edge = recordimage.Edge

type Change struct {
	Kind         string `json:"kind"`
	ID           string `json:"id"`
	FromRevision uint64 `json:"fromRevision"`
	Before       []byte `json:"before,omitempty"`
	After        []byte `json:"after"`
}

type Commitment struct {
	Class                string `json:"class"`
	Pins                 Pins   `json:"pins"`
	Revision             uint64 `json:"revision"`
	SourceDigest         string `json:"sourceDigest"`
	TargetOntologyDigest string `json:"targetOntologyDigest"`
	ConfigDigest         string `json:"configDigest"`
	MappingDigest        string `json:"mappingDigest"`
	EdgesDigest          string `json:"edgesDigest"`
	PlanDigest           string `json:"planDigest"`
}

// Historical entries bind legacy lookup to the exact retained bytes; tombstones
// terminate the preceding interval. Provider route keys are namespace-local.
type Historical struct {
	ID         string `json:"id"`
	Revision   uint64 `json:"revision"`
	BodyDigest string `json:"bodyDigest,omitempty"`
}

type MappingImage struct {
	ProviderNodes []ProviderNode    `json:"providerNodes,omitempty"`
	Partitions    []SourcePartition `json:"partitions,omitempty"`
	Relation      string            `json:"relation"`
	EdgeKind      string            `json:"edgeKind"`
	Bindings      []Binding         `json:"bindings"`
	History       []Historical      `json:"history"`
	Routes        []ProviderItem    `json:"routes"`
}

type Plan struct {
	Commitment
	Mapping []Binding `json:"mapping"`
	Edges   []Edge    `json:"edges"`
	Changes []Change  `json:"changes"` // Stage adds the marker containing the completed commitment
}

type Changeset struct {
	Commitment
	ReceiptChain []string `json:"receiptChain"`
	Changes      []Change `json:"changes"`
}
