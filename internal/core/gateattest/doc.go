// Package gateattest is the provisional V1 attestation track of generalized
// ontology gates: the protected gate.attest writer and the decision
// consumption its obligated subject actions require.
//
// The pure core:
//
//   - policy.go is the typed attestation policy (statements, success and
//     failure trees of all_of, any_of and leaves, distinct duties, outcome
//     actions, timeout and disclosure), its strict decoder (one document to
//     EOF, at most 64 KiB and JSON depth 24, duplicate members refused after
//     unescaping, closed objects, numbers kept as literal text), its
//     validation rules and its canonical RFC 8785 digest.
//   - deploy.go is the V1 deploy_review policy, the review gate's assessment
//     workflow, a decoder and linker for the attestation-relevant subset of
//     an edition-2 ontology document, and StaticPolicies, the in-process
//     policy registry the writer reads policies and gate transitions from.
//   - evaluate.go is submission admission (issuer, installation, principal
//     type, protected fields, membership, self collapse, duty exclusions
//     against the actor and the counted key, presence need) and the epoch
//     evaluator (distinct counted keys per leaf, live positives, sticky
//     vetoes, failure precedence).
//
// The record, refusal and port layer:
//
//   - records.go derives the host-owned checkpoint keys of the tally (the
//     epoch lock), observation, exclusive-group, decision and consumption
//     records under "gate/" with length-framed SHA-256 segments, the
//     read-fact lock helpers and MergeLocks (driver order, strongest mode),
//     and the strict envelope codecs {"kind","body"} of the five records:
//     closed objects, one document to EOF, validation, a bounded size, no
//     bearer-shaped text, and exactly one canonical byte form per record.
//   - errors.go builds the typed refusals on the closed wire codes
//     (forbidden, not_found, precondition_failed, human_presence_required,
//     idempotency_key_reused, invalid_params, unauthenticated) with closed
//     details.reason and details.class values, and RefusalOf classifies them.
//   - ports.go declares the ports the writer reaches the rest of the host
//     through (Clock, Principals, Presence, Authority, Fence, Instances,
//     Policies, GateNode and Storage) and the Caller and Identity values;
//     Ports.Validate refuses any missing port.
//
// The writer layer:
//
//   - storage.go is CheckpointStorage, the production Storage port over a
//     driver store's checkpoint plane: read-fact lock requests, committed
//     reads, commit-time guards and compare-and-set stages that publish with
//     the writer's own commit, refusing keys outside the gate namespace and
//     any write that is not the canonical record of its key.
//   - node.go is RecordGateNode, the production GateNode port: the gate node
//     is an ordinary bead, and a decision moves its status in the same
//     commit as one patch with one bead.updated event, through the bead
//     record codec and the typed source writer.
//   - request.go is the gate.attest request (strict params decoding, the
//     presence carrier) and its request hash, and the result JSON.
//   - writer.go is Writer.Attest: request-shape refusals (expectations on
//     the gate only, no credential-shaped receipt key), receipt-first
//     replay with reauthorization (the receipt is read again before any
//     planning refusal is returned and first under the locks, so a request
//     overlapping its own committed original replays it), protected
//     resolution, authority, the ordered refusals, one lock set, presence
//     consumption, the observation, group and tally records, evaluation, the
//     decision and gate transition, and a fenced Commit or CommitNoop with
//     bounded retries.
//   - consume.go is the DecisionConsumer the ordinary track's obligation
//     hook calls for a guarded action: Plan verifies the sealed successful
//     decision of the action's gate epoch and plans its locks, Consume
//     guards what Plan relied on and stages the single consumption record
//     inside the action's own transaction.
//
// The writer and the decision consumer keep their protected records in the
// store's checkpoint plane under host-owned keys, never as graph records,
// and reach principals, presence, authority, fences and sealed instances
// only through those ports, each mandatory, so the owner composes them from
// the leaves' real implementations. Both follow the V1 rule that no store
// read happens inside a write transaction: every read is planned before the
// transaction with the checkpoint generation it saw, and the transaction
// only reads through itself, guards those generations and stages
// compare-and-set writes, so a change in between fails the commit and the
// call replans. V1 is a disposable design harness that precedes the
// contract freeze; its simplifications are recorded in the leaf handoff.
package gateattest
