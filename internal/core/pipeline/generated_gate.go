package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// GeneratedGateSetter is the setter recorded for every path a generated gate
// operation writes: the gate's typed defaults and canonical name and the
// subject's protected relation link. Caller operations record "request".
const GeneratedGateSetter = "host.gate"

const (
	// gateNameField carries an owned node's core name on legacy (unmarked)
	// bodies.
	gateNameField = "title"
	// gateNameLimit bounds the host-derived canonical gate name in bytes.
	gateNameLimit = 200
	// guardedSubjectAuthor is the duty sealed for the verified creator of a
	// guarded subject and any issuing sponsor.
	guardedSubjectAuthor = "guarded_subject_author"
)

// generatedGate plans the private gate operations of one caller create of a
// guarded subject type for one obligated action with a relation gate. The
// plan is rebuilt on every attempt after the request hash, so the hash and
// the public receipt stay the caller's.
type generatedGate struct {
	subject    int
	subjectKey string
	key        string
	project    string
	action     edition2.Action
	policyKey  string
	policy     edition2.Policy
	gateType   string
	relation   string
	defaults   map[string]any
	named      bool
}

// gateSeal is one generated gate resolved by preparation, plus its sealed
// instance once the final subject image exists.
type gateSeal struct {
	subject  model.Ref
	gate     model.Ref
	plan     generatedGate
	instance gatestate.Instance
}

// planGeneratedGates lists, in caller operation order and then by action
// key, the generated gates of every caller create whose type has obligated
// actions with a relation gate. A self-gated obligation generates nothing.
func (w *Writer) planGeneratedGates(cs model.ChangeSet, meta model.WriteMeta) ([]generatedGate, error) {
	var gates []generatedGate
	for index, op := range cs.Ops {
		if op.Kind != model.OpCreate || op.Create == nil {
			continue
		}
		project := createProject(op.Create, meta)
		layer := w.typedLayer(project)
		if layer == nil {
			continue
		}
		for _, action := range layer.ObligatedActions(op.Create.Type) {
			obligation := action.Obligation
			if obligation.Gate.Relation == "" {
				continue
			}
			gateType, declared := layer.Type(obligation.GateType)
			policy, bound := layer.Policy(obligation.Policy)
			if !declared || !bound || !layer.ProtectedRelation(obligation.Gate.Relation) {
				return nil, failure("internal_error", "obligation gate requires a declared gate type, policy and protected relation")
			}
			defaults, err := typedDefaults(gateType)
			if err != nil {
				return nil, failure("internal_error", "invalid typed gate default")
			}
			gates = append(gates, generatedGate{
				subject:    index,
				subjectKey: fmt.Sprintf("%ssubject/%d", generatedKeyPrefix, index),
				key:        fmt.Sprintf("%sgate/%d/%s", generatedKeyPrefix, index, action.Key),
				project:    project,
				action:     action,
				policyKey:  obligation.Policy,
				policy:     policy,
				gateType:   obligation.GateType,
				relation:   obligation.Gate.Relation,
				defaults:   defaults,
				named:      w.gateNameAdmitted(layer, project, obligation.GateType),
			})
		}
	}
	return gates, nil
}

// typedDefaults returns the typed default of every gate field that declares
// one, decoded with exact numbers. Protected and host-reserved fields are
// left out exactly as an ordinary create of an owned type leaves them out:
// only their protected writer stores them, an absent field reads as its
// typed default, and writing one would make the gate's own create refuse.
func typedDefaults(typ edition2.Type) (map[string]any, error) {
	fields := map[string]any{}
	for name, field := range typ.Fields {
		if len(field.Default) == 0 || field.Write == edition2.WriteProtected || ontology.Edition2ReservedPath("fields."+name) {
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(field.Default))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[name] = value
	}
	return fields, nil
}

// gateNameAdmitted reports whether the canonical name can go in the legacy
// core name field: the layer declares no conflicting field of that key and
// the installed edition-1 catalog declares it.
func (w *Writer) gateNameAdmitted(layer *edition2.Catalog, project, gateType string) bool {
	if typ, ok := layer.Type(gateType); ok {
		if field, declared := typ.Fields[gateNameField]; declared {
			return field.Kind == edition2.KindString && field.Write != edition2.WriteProtected
		}
	}
	if schemas, ok := w.cfg.ontology.(EdgeOntology); ok {
		return schemas.EdgeOntology(project).DeclaresField(gateType, gateNameField)
	}
	return true
}

// operations returns the gate's private create and the subject's protected
// relation link, in that order.
func (g generatedGate) operations() []model.Op {
	fields := make(map[string]any, len(g.defaults)+1)
	for name, value := range g.defaults {
		fields[name] = value
	}
	return []model.Op{
		{Kind: model.OpCreate, Create: &model.CreateOp{Kind: model.OpCreate, Key: g.key, Type: g.gateType, Project: g.project, Fields: fields}},
		{Kind: model.OpLink, Link: &model.LinkOp{Kind: model.OpLink, From: model.RefByKey(g.subjectKey), To: model.RefByKey(g.key), LinkKind: g.relation}},
	}
}

// gateName is the host-derived canonical name of a generated gate, bounded
// to gateNameLimit bytes on a rune boundary.
func gateName(relation, action, subject string) string {
	name := relation + " " + action + " gate for " + subject
	if len(name) <= gateNameLimit {
		return name
	}
	cut := gateNameLimit
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut]
}

// authorDuty takes the duty actor and sponsor only from the Writer's
// authenticated principal: kind and ID, caveats removed, explicit absence of
// a sponsor preserved.
func authorDuty(by model.PrincipalRef) gatestate.Duty {
	duty := gatestate.Duty{Name: guardedSubjectAuthor, Actor: model.PrincipalRef{Kind: by.Kind, ID: by.ID}}
	if by.Sponsor != nil {
		duty.Sponsor = &model.PrincipalRef{Kind: by.Sponsor.Kind, ID: by.Sponsor.ID}
		duty.SponsorPresent = true
	}
	return duty
}

// statementClasses lists every admitted (statement, issuer) pair of the
// policy, sorted and without duplicates.
func statementClasses(policy edition2.Policy) []gatestate.StatementClass {
	seen := map[gatestate.StatementClass]bool{}
	var classes []gatestate.StatementClass
	for key, statement := range policy.Statements {
		for _, issuer := range statement.Issuers {
			class := gatestate.StatementClass{Statement: key, Issuer: issuer}
			if !seen[class] {
				seen[class] = true
				classes = append(classes, class)
			}
		}
	}
	sort.Slice(classes, func(i, j int) bool {
		if classes[i].Statement != classes[j].Statement {
			return classes[i].Statement < classes[j].Statement
		}
		return classes[i].Issuer < classes[j].Issuer
	})
	return classes
}

// SealedWorkloadCommitment is the lowercase hex SHA-256 of the canonical JSON
// of the sealed binding, in this member order:
//
//	{"subject":{"id":..},"action":..,"gate":{"id":..},"policy":..,"policyDigest":..,
//	 "epoch":1,"duties":[..],"workload":{..}}
//
// Branch-zero refs encode as {"id":..}; workload map keys are sorted by
// encoding/json. Numeric workload values must keep their exact JSON text
// (json.Number) for a recomputation to match.
func SealedWorkloadCommitment(instance gatestate.Instance) (string, error) {
	workload := instance.WorkloadInputs
	if workload == nil {
		workload = map[string]any{}
	}
	duties := instance.Duties
	if duties == nil {
		duties = []gatestate.Duty{}
	}
	canonical := func(ref model.Ref) model.Ref {
		if ref.IsID() && ref.Branch.IsZero() {
			return model.Ref{ID: ref.ID}
		}
		return ref
	}
	data, err := json.Marshal(struct {
		Subject      model.Ref        `json:"subject"`
		Action       string           `json:"action"`
		Gate         model.Ref        `json:"gate"`
		Policy       string           `json:"policy"`
		PolicyDigest string           `json:"policyDigest"`
		Epoch        uint64           `json:"epoch"`
		Duties       []gatestate.Duty `json:"duties"`
		Workload     map[string]any   `json:"workload"`
	}{canonical(instance.Subject), instance.Action, canonical(instance.Gate), instance.Policy, instance.PolicyDigest, instance.Epoch, duties, workload})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func nextRevision(head model.Revision) (model.Revision, error) {
	n, err := head.Uint64()
	if err != nil || n == math.MaxUint64 {
		return "", failure("write_conflict", "driver revision space is exhausted")
	}
	return model.Natural64(n + 1), nil
}

// sealGeneratedGates computes every sealed instance from the final subject
// image after mutators, ontology normalization and lifecycle stamps. It runs
// before the dry-run return, so a dry run refuses exactly like a commit; the
// creation revision is finalized after Head inside the transaction.
func (w *Writer) sealGeneratedGates(p *prepared, by model.PrincipalRef) error {
	if len(p.seals) == 0 {
		return nil
	}
	if _, ok := w.store.(driver.CheckpointStore); !ok {
		return failure(model.CodeUnsupported, "generated gates require the checkpoint plane")
	}
	placeholder, err := nextRevision(p.proposal.BaseRevision)
	if err != nil {
		return err
	}
	for i := range p.seals {
		seal := &p.seals[i]
		subject, gate := p.writes[seal.subject.ID], p.writes[seal.gate.ID]
		if subject == nil || gate == nil || subject.deleted || gate.deleted || !p.changed[seal.subject.ID] || !p.changed[seal.gate.ID] {
			return failure("internal_error", "generated gate lost its subject or gate image")
		}
		workload := map[string]any{}
		for _, field := range seal.plan.action.Obligation.WorkloadFields {
			if value, present := subject.doc.Fields[field]; present {
				workload[field] = value
			}
		}
		instance := gatestate.Instance{
			Gate:             seal.gate,
			Subject:          seal.subject,
			Action:           seal.plan.action.Key,
			Policy:           seal.plan.policyKey,
			PolicyDigest:     seal.plan.policy.Digest,
			Epoch:            1,
			Duties:           []gatestate.Duty{authorDuty(by)},
			StatementClasses: statementClasses(seal.plan.policy),
		}
		if len(workload) != 0 {
			instance.WorkloadInputs = workload
		}
		if instance.WorkloadCommitment, err = SealedWorkloadCommitment(instance); err != nil {
			return failure("internal_error", "sealed workload is not canonical JSON")
		}
		instance.CreationRevision = placeholder
		if err := instance.Validate(); err != nil {
			return failure("internal_error", "invalid sealed gate instance: "+err.Error())
		}
		seal.instance = instance
	}
	return nil
}

// sealSubjects groups the seals by subject in first-appearance order.
func (p *prepared) sealSubjects() ([]model.Ref, map[string][]int) {
	var subjects []model.Ref
	members := map[string][]int{}
	for i, seal := range p.seals {
		if _, seen := members[seal.subject.ID]; !seen {
			subjects = append(subjects, seal.subject)
		}
		members[seal.subject.ID] = append(members[seal.subject.ID], i)
	}
	return subjects, members
}

// typedLocks returns the lock keys the sealed creations and the planned
// obligation join to the single transaction lock set, split by mode: share
// keys join the guards and update keys the update list, mirroring how the
// tracked snapshot merges its own keys.
func (p *prepared) typedLocks() (share, update []driver.LockKey, err error) {
	var requests []driver.LockRequest
	subjects, members := p.sealSubjects()
	for _, subject := range subjects {
		gates := make([]model.Ref, 0, len(members[subject.ID]))
		for _, i := range members[subject.ID] {
			gates = append(gates, p.seals[i].gate)
		}
		locks, err := gatestate.CreationLockRequests(subject, gates)
		if err != nil {
			return nil, nil, err
		}
		requests = append(requests, locks...)
	}
	requests = append(requests, p.obligationLocks...)
	for _, request := range requests {
		switch request.Mode {
		case driver.LockShare:
			share = append(share, request.Key)
		case driver.LockUpdate:
			update = append(update, request.Key)
		default:
			return nil, nil, failure("internal_error", "typed effect locks must be share or update")
		}
	}
	return share, update, nil
}

// stageTypedEffects runs inside the write transaction after Head and the
// receipt recheck: it finalizes and stages every sealed instance with its
// subject index, then consumes the planned obligation. Any error rolls the
// whole write back.
func (w *Writer) stageTypedEffects(ctx context.Context, tx driver.WriteTx, p *prepared, head model.Revision) error {
	if len(p.seals) != 0 {
		checkpoints, ok := w.store.(driver.CheckpointStore)
		if !ok {
			return fmt.Errorf("generated gates require the checkpoint plane: %w", driver.ErrUnsupported)
		}
		revision, err := nextRevision(head)
		if err != nil {
			return err
		}
		subjects, members := p.sealSubjects()
		for _, subject := range subjects {
			instances := make([]gatestate.Instance, 0, len(members[subject.ID]))
			for _, i := range members[subject.ID] {
				instance := p.seals[i].instance
				instance.CreationRevision = revision
				if err := instance.Validate(); err != nil {
					return failure("internal_error", "invalid sealed gate instance: "+err.Error())
				}
				p.seals[i].instance = instance
				instances = append(instances, instance)
			}
			if err := gatestate.StageCreation(ctx, tx, checkpoints, instances); err != nil {
				return err
			}
		}
	}
	return w.consumeObligation(ctx, tx, p)
}
