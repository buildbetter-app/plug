// Package v1attestcompose implements the gate.attest writer ports of
// internal/core/gateattest with the real V1 leaves. It is provisional V1
// composition glue (ledger issue 0000000011), a disposable design harness
// that precedes the B0 contract freeze.
//
// Each adapter maps one attest port onto one leaf:
//
//   - Instances: the ordinary leaf's sealed gate state in the checkpoint
//     plane (gatestate.Reader for planning reads, gatestate.Recheck for the
//     guards inside the write transaction).
//   - Policies: the attestation policies derived from the host's compiled
//     edition-2 layer and served only under each policy's edition-2 digest,
//     the digest the ordinary leaf seals into every gate instance.
//     Construction re-hashes the layer, recompiles its document, checks the
//     reviewed pins and compares every derived policy with the strict attest
//     decode of the document, and fails on any mismatch.
//   - Authority: one authz.Attest decision on the checker's typed chain
//     (Checker.Chain(), the fixed CP7 component followed by the installed
//     explicit permit tuples), and the checker's bead.get decision for
//     visibility.
//   - Principals and Presence: the presence leaf's principal.Lookup and
//     presence.Seam.
//   - Fence: the fence leaf's publication.Fence commit gate.
//   - GateNode and Storage: the attestation track's own implementations.
//
// An obligation hook backs the ordinary leaf's two-phase
// gatestate.ObligationHook with the attestation track's DecisionConsumer, so
// node.transition deploy requires the exact successful decision and consumes
// it once.
//
// Composition: New builds a Composer from explicit dependencies for one
// host. Its ObligationHook goes to authzrpc.V1OrdinaryExtension.Obligations;
// its Ports method is the authzrpc.AttestPortsFactory; Extension returns
// authzrpc.NewAttestExtension(c.Ports). On the V1 full host builder,
// Attestation.Attest has exactly the type of v1compose.V1.Attest and builds a
// new composer per host build.
//
// The V1 rule holds for every adapter: no store or pool read runs inside a
// write transaction after Lock or Head. A port method that runs before the
// transaction may read through the store; a method that runs inside it
// only guards (ExpectCheckpoint) or stages on the transaction it is given.
//
// Known gap (request R5): the commit fence does not fence earlier
// contributors. A stop on an earlier contributor's credential does not
// refuse a later terminal decision that counts that contributor, although
// gateattest.FenceIntent says it should. The owner decides the fix.
//
// Every dependency is explicit and the package keeps no package-level
// mutable state.
package v1attestcompose
