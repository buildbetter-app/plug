# Decision boundaries and installation profiles

Nikhil's December 2 initiative explicitly calls for configurable workflow,
graph, queue and gate semantics, arbitrary principal node types, bounded
acyclic membership and sponsorship, verified authentication binding, strict
caveat intersection, protected mutation and lockout-safe migration. This
table scopes the design change to those requirements. It takes effect only
under the authenticated edition and capability publications. The first
reviewed proposal is `87b5f9123`. Review clearance, passing runtime
qualification and an operator's decision to switch a particular ledger
are separate events.

| Earlier decision | Scope in the new edition |
|---|---|
| D3, D25, A3 and projects-as-nodes | Move category/outcome/slots, template/priority, scheduling link semantics and queue ranking into the explicitly selected work preset. Preserve the predecessor codec and typed R selector, allocation, field/key, history and scope-coverage contracts. Generic types can declare a single status and zero actions. |
| D2, D17–D20, D21/22, P63, A4 deputies and A5 | An optional policy provider still owns authorization policy. Core checks host identity provenance, source integrity, capability ceilings and proof at protected ingress. The anonymous loopback/stdio profile remains available for ordinary unprotected Beads work. First adoption activates privileged operations only with verified enrollment and a usable installed policy. Installing a policy requires authentication. A server configured for protected identity cannot fall back to anonymous on startup failure. |
| AZ7–AZ10, #17 and #18 X1–X3 | A policy plugin declares role vocabulary, assignment ceilings and the meaning of a grant. It selects one protected canonical source per grant. Its validated records can remain that source and point to principal nodes, or a sealed migration can replace them with protected relation tuples. Both feed the same versioned facts. The ontology binds the finite permission check to an action and resource. Role grants remain outside normal ontology fields and mutable overlays. Existing CP7 and Beads grant projections remain one-hop, with precisely their existing action coverage. A separately chosen generalized policy may select nested membership or sponsorship only with a finite bound and a certified complete closure. Naming a team cannot enable nested permissions. |
| #18 X4–X6 and X8 | Keep canonical lock order, checked misses, host-only admission, proof lifetime, installation resource, seed/receipt consumption and last-admin checks. Represent new facts with versioned LockReadFact keys, covered SQL projections and the existing seven sentinel/nine logical DerivedTable families. New identity/attestation/enrollment methods have edition-bound names. X8's five specified management methods keep their decided names and admission contract in a profile that implements them. The stock production registry at the base does not mount them. A user cannot invoke a privileged effect through an ordinary action. |
| P49 and P70–P72, optional I topology | The baseline [storage topology](../design.md#a6-storage-and-versioning) permits managed PostgreSQL failover with a five-minute RPO and one-hour storage RTO. G-only keeps those terms. An I owner must independently prove that the predecessor can no longer write or release frames and that the recovered store contains all accepted authority changes. Lease expiry, a fresh incarnation and a healthy asynchronous replica cannot establish that continuity. The minimum single-host I configuration recovers an unclean exit offline by reconstitution or quarantine. Qualify a stronger continuity adapter before advertising automatic I takeover. Inform the operator and Nikhil of this restriction before deployment planning. |
| X7/X9, #20 and A6 | Preserve positive claim selection and terminal proof under Head, the incumbent ready codec, A6 redaction and historical receipt projection. A fully compiled type-count summary with explicitly present empty fields and at most 100 groups may consume at most 100,000 authorized inputs. Ordinary views retain their 20,000 cap. Queue existence, cursor lookahead and authorization may never infer an empty population from truncation. Exceeding the applicable contract produces a typed refusal. |

Source decisions and their dates are recorded in [A3–A6](../design.md) and
the [decision register](../decisions-needed.md). The chosen defaults below
are engineering choices for the candidate and are reviewable with its pin.

## Independent activations

An existing store progresses through authenticated R, generalized format G
and optionally identity enforcement I. G installs the generalized schema,
translation and compatibility read/write routes. I installs the verified
issuer and principal bindings, protected grant/identity policy, attestation
writers and disclosure fences. Each switch has its own predecessor and
audit revision. Even in one maintenance window publish G before I, rehearse
and compare the intermediate result and allow the operator to stop at G.
A fresh generalized store creates the equivalent typed-scope genesis receipt,
then G; identity bootstrap, if requested, seals I separately. Reads pin
the actual active capabilities at their as-of revision. Present-day
authorization always uses the current authority fence.

* Before G use the original interpreter, validation, wire shape and event
  vocabulary. G runs one edition-2 compiled engine. Legacy methods with G
  select explicit compatibility descriptors and their distinct method facts.
  Both codecs remain for historical reads. On startup verify the claimed
  edition, predecessor and installation state before binding public routes.
* At G without I, disable all new authoritative identity/attestation routes.
  Ordinary Beads compatibility approvals and reports may remain only as
  explicitly configured legacy workflow indicators. Their unverified outcomes
  cannot authorize a protected release, become human presence, or be promoted
  into attributed evidence. A local no-auth plan may use the existing loopback
  confirm-digest procedure only for changes certified to have no protected
  dependencies. It cannot activate I. Require an explicit per-gate disposition
  at I for unverified historical or pending claims. If a required existing
  behavior cannot be represented, leave that installation on its predecessor.
  Changing this profile never opts in a running ledger automatically.
* Existing authenticated stores must retain their precise prior issuer,
  authorization, method refusals, disclosure and replay fences through G.
  If the adapter for that profile cannot do so independently, refuse G.
  Quiesce policy mutation during any necessary reconciliation. Dropping an
  existing authorizer is not a migration procedure.
* Activate I only using the separate sealed operator/verified maintainer
  transaction. Prior G data carries no administrative authority by inference.
  After I, every sensitive decision and protected administration path requires
  its installed authority and assurance. Identity revocation takes effect
  independently of expensive derived-data maintenance. A backup without I
  cannot supersede an installation that has ever published I. Every restore
  requires the target's independent current authority/revocation floor.

## Operator and client contract

The marked local path already refuses direct service access in
`internal/cli/local.go:193`. Preserve that behavior at R, G and I, including
for anonymous servers. Keep today's unmarked local open and new-local creation
behavior for existing invocations. Introduce explicit `plug init --preset
beads` and `plug init --ontology-file PATH` for new server-backed stores.
These are mutually exclusive offline genesis operations on an empty target.
Return the store ID, genesis digest, published profile and instructions for
the server connection. Refuse a populated target. Repeat with the original
request identity may read its genesis receipt. New configurations selecting
a preset direct the user to this initializer. Running an ordinary command
against a missing unmarked ledger must not silently create a marked ledger
that the same local command would refuse. A server-bound command uses
`--server`, loopback or authorized stdio under the configured policy.

Extend the existing bounded, strict config parser. Proposed keys are
`ontology.preset` (genesis only), `auth.provider_file` (issuer IDs, audience,
allowed callback origins, credential classes, step-up assurance and secret
handles), `auth.policy` (allowlisted installed finite rule-set manifest ID),
`auth.recovery_manifest` (I only, an operator-provisioned handle for the independent authority floor and serving-owner fence under authority §§3/5 and storage K2), and `bootstrap.seed_file` (one-use offline enrollment handle). Keep existing
`ontology.source`, `auth.mode`, transport and defaultScope. Pin the canonical
non-secret config and provider manifest to publication. Fail on duplicate
keys/aliases, conflicting ontology selectors, unsupported capabilities or
issuer mismatch. Never include secret contents in diagnostics or checkpoints.
The daemon reads credential verification material only from authorized private
storage. Persist the credential verifier, trusted issuer, bound subject,
ceilings and revocation generation for API keys in the protected store.
The I issuer manifest identifies Plug-local revocation ownership or the admitted ordered remote adapter under authority §3. For revocable remote issuances pin the issuance namespaces, authoritative stream set, closure trust roots and finite capacity envelope at admission. A remote credential that depends on unsupported issuer revocation cannot enter I. No bearer value enters graph history, dumps, diagnostics or config receipts. A single-host I deployment can use an independently supervised journal on a separately administered durable volume outside both host-image and ledger rollback. Pin its adapter and trust root via `auth.recovery_manifest`. A file restored with the host image supplies no independent continuity. Its host adapter must provide the same monotone term, sequence, durability, writer fencing and recovery guarantees as an external adapter. Loss or rollback of both trust domains requires quarantine and independently established authority. In the initial single-host I profile, a crash of a serving owner without an independently verified clean close takes the offline `Reconstitute` lane. Operator/supervisor fences the prior writers and egress, preserves all known denials and adverse duties, and verifies current sources before admitting a fresh term. Unproved coverage remains quarantined. A deployment can enable same-timeline repair after an unclean crash only with a separately qualified non-rollbackable storage continuity adapter under authority §5. The journal volume and a lease alone do not enable that option. Running reads use the verified serving term and current local facts. Local stops take effect even when the independent adapter is unavailable.

A CI attestation depends on the remaining lifetime of its submitting key. If that key expires before deploy, open a protected fresh epoch and recollect approvals. When scheduling a review, check the key's remaining validity against the intended deployment time.

Use the configured issuer's request-bound phishing-resistant step-up as the
first presence adapter. It must verify a fresh single-use nonce, exact
audience/origin, expiry, assurance and interactive user verification under
the enrolled issuer's trust root. E.g. an OIDC authenticator must attest an
allowlisted hardware/passkey-backed user verification; merely forcing a new
OIDC login is insufficient. A WebAuthn adapter meeting the same contract
may also be installed. A store without one qualifying adapter cannot enable
I. On the CLI return the approved issuer URL and opaque challenge handle,
complete the ceremony at the verifier, and submit only the host's opaque
one-use handle on the sensitive request. The initiating session cannot mint
its own confirmation. Bind handle to actor/session, exact intent and purpose.
Plan/commit lockout checks use verified enrollment records, the configured
issuer capabilities and the enabled route manifest. Never contact an issuer
or a plugin network endpoint under a writer lock.

Keep legacy wire `PrincipalRef`'s six-kind closed codec for original method
and edition responses. Use a separate versioned actor envelope for generalized
routes. Its alternatives are a principal node (canonical typed Ref and checked
type) or a separately tagged host-system/anonymous/manifest-plugin audit actor.
A source `user` may map to a verified `human`; agent/service credentials map
only under their issuer's configured type binding. Plugin execution can have
a distinct service credential. A legacy plugin label in a changeset proves
only execution attribution. Each authorized compatibility route requires a
single sealed legacy descriptor projection under the exact historical kind,
sponsor and caveat codec. Where a new actor has no faithful projection,
negotiate the versioned method or return typed unsupported before mutation.
A fresh typed identity can never be derived from a client-supplied actor arm.

Extension bridge grants are bounded by the protected effect classification in the protocol. Availability in the first-party host registry alone confers no extension access. Registered capabilities determine method visibility. Bind and advertise each
method only if its host implementation, ontology/identity edition, provider,
storage proof and policy compiler support that route and the caller can see
it. Missing dependencies cause a diagnostic on startup or a typed unsupported
operation under the descriptor; they never switch to unguarded service.
Evidence uses the real server binary/config and CLI with a disposable issuer,
ordinary anonymous and installed authenticated profiles, restart with a bound
API key, cross-profile method visibility, and marked direct-local refusal. At the production pin `OpenLocal` acquires a lease before checking the mark and refuses without dispatch. The successor preflights the authenticated mark before acquiring a writer lease on a protected target. Keep the under-lease recheck for a mark installed between preflight and acquisition, with zero local dispatch.
