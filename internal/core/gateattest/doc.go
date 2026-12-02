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
// The writer and the decision consumer built on this core keep their
// protected records in the store's checkpoint plane under host-owned keys,
// never as graph records, and reach principals, presence, authority, fences
// and sealed instances only through ports declared in this package, each
// mandatory, so the owner composes them from the leaves' real
// implementations. V1 is a disposable design harness that precedes the
// contract freeze; its simplifications are recorded in the leaf handoff.
package gateattest
