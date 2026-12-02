# Generalized ontology review dispositions

The source baseline is `b399c38266d1a44269cfe91c931d70084df59c9c`.
The [Phase 0 census](generalized-ontology-census.md) was committed in
`aa7cc241c5b2a9b36c0bddb19dbbdf0563fc5a18`. The implementation decision
is **WAIT** pending independent review of the [specification](generalized-ontology-and-principals.md).

## Evidence before round 1

| Evidence | Result |
|---|---|
| Exact-base uncached Bazel unit targets for ontology, authz and ontologymigration | PASS, 3/3. Run `generalized-ontology-base-b399c3826-20261202T075508Z`. |
| Comparison of the worked transition table with three current Go constructor/epoch combinations | PASS, 1,728/1,728. Program and reproduction command accompany the specification. |
| Complete generalized runtime, native replay and Q4/Q5/Q6 on the candidate | NOT_RUN. |

## Round 1

The seven requested reviewers examined the same immutable draft and the referenced Go paths. All seven returned HOLD or NOT_READY on that draft.
Each reviewer must clear the same updated specification with zero unresolved
blockers and majors. Missing reviews leave the implementation decision open.

### Reviewed input and findings

Every round-1 report below refers to commit `87b5f9123dc05064a76a59af32221c69767d5bee`, tree `9fe111ebe6a50b2d45f05edf2dbd25efb1d85e88`. Report files reside in `/tmp/plug-generalized-ontology-reviews-49864471/round-1` on the review host. Counts are per reviewer, so common findings appear more than once.

| Reviewer | Blocker | Major | Minor | Open decision | Report SHA-256 |
|---|---:|---:|---:|---:|---|
| Fable | 3 | 8 | 9 | 3 | `f8f56c9776b5be56444eda0e7e2120f62a37bc4f5357c536c6a5c30e21e2e3e5` |
| Astra | 3 | 12 | 2 | 0 | `ba6f5a73876242488b91d50ad72c2c72eae1dba71d97062919cc3e6d02e73b13` |
| Opus | 0 | 13 | 12 | 1 | `60d016085ec0b49604232b192e1d08a9dbbe5ab8658cd3f739c8b30b4ef48c0d` |
| Neon | 6 | 6 | 5 | 4 | `c644b5874210a91daf1d52ac813bc4d82810c1163915951e2e76713f0a19ba99` |
| Carbon | 5 | 6 | 3 | 0 | `3feb041e3b12f725708912a13ba9107a1ebddbf85714eddd7d51297d662c4a3a` |
| Sol | 3 | 8 | 3 | 0 | `d98550dfcf1afa7e611b34db4ab6f4a8ae3d0961420ad90ea6fd6aeb818b0962` |
| Sonnet | 0 | 9 | 11 | 2 | `5e1400ad456c81e67dbb524018047acc3314fcd89384ac644983f3b0242a6fd9` |

### Round 1 dispositions proposed for re-review

B, M and m retain each reviewer's blocker, major and minor identifiers. OD identifies a proposed decision. The table identifies the changed contract and the source check which motivated it. Its entries are the lead's dispositions. A reviewer's clearance requires a separate vote on the amended commit.

| Subject and findings | Disposition and verification |
|---|---|
| **Protected writers and authority ceilings.** Sol B1, Astra B2, Fable B1, Opus M1/m3, Sonnet M2/M4/M5, Neon M1 | Accept. Existing `authzfixed.Facts.Validate`, `Checker.Authorize`, ontology-only `pipeline.ApplyProtected` and A4 deputies cannot express generalized effect authority. Classify pre/post and intermediate writes, authorizing both ends and indirect changes. Include gate obligations and both dual-role facets. Gate-bearing ordinary edits, protected writer admission, grantor ceilings and after-state privilege are C/D/E tests. |
| **Enrollment, presence and administration.** Sol B2, Astra B3, Fable B2/OD2, Opus M2, Sonnet M3, Neon B2/M2/OD1 | Accept. `ontologyrpc.admitHumanApply` and `authnoidc.liveSession.RequireInteractiveUser` establish the legacy boundary. Choose fresh request-bound, verifier-authenticated user verification, a provisional enrollment route, separately fenced offline adoption for populated stores and no-egress maintenance simulation. C/E/F require bootstrapping, cold maintenance and concurrent last-admin changes under installed policy. |
| **Format and identity rollout.** Fable B3/M8/OD3, Opus m11, Sonnet m9, Neon M5/OD4 | Accept. The current default composition permits local anonymous work. The marked direct CLI refuses. Preserve it, add explicit server-backed genesis and split R/G/I. Only the legacy ordinary workflow indicator may accept unauthenticated resolver input. An authoritative gate requires enrolled evidence. Test both profiles, ordinary-only apply, actual daemon configuration and restart. |
| **Decision register and feature boundaries.** Opus OD1/M13, Sonnet M8/OD1/OD2/m8, Fable OD1 | Accept the register omission. The December 2 brief explicitly requests protected principal/attestation state and bounded acyclic relationships. Record affected D/AZ/X clauses, keep plugin-owned role policy, one-hop CP7 and no automatic nesting. Implement the narrow vertical path first. Thresholds and the operator's live cutover decision are retained. No new product choice is presumed from a reviewer's vote. |
| **Attribution and wire versioning.** Opus M4/m6/m7, Fable M2/m1, Neon OD2 | Accept. `authn.ValidatePrincipal`, `authnapikey.Provider.Issue`, `EvaluateApproval`, `graph.noOpenBlockers` and the finite lifecycle policy distinguish six kinds, per-credential sponsors, ordinary editable links and unverified source labels. Use stable node ID, separate versioned actor envelope and a sealed legacy projection. Keep per-key sponsors and cover prior grant sources. Evaluator-only combinations have unit fixtures and explicit absence of a baseline public route. |
| **Revocation, closures and serial publication.** Sol B3/M8, Astra M6, Fable M3/M4/m3/m4, Opus M3/m2, Sonnet M1/M6/m5, Neon B3 | Accept. Existing logical families, SQLite publication, PG checkpoint/Head order, quiet heartbeat and scope closure are independently versioned. Give every dependency and miss an invalidating writer. Immediate negative-generation publication precedes bounded cleanup. Pin the last decision clock, hold disclosure through release, count prefix and final deltas, and retain distinct scope read/publication bounds. E/P cover concurrency and under-cap behavior plus 5,001-row revocation. |
| **SQL and throughput.** Sol M1/M2, Astra M7/M8, Fable M5, Opus M8/M9, Sonnet M7/m4, Neon B4 | Accept. `FilterTemplate.Match`, `driver.SelectionPlan`, `authzrpc.GuardedService`, generic SQL selection and the narrower indexed route have distinct capabilities. Specify projection, bounded lowering, unknown/miss rules, positive vs terminal claim, early P gate and both rewrite workloads. #20 applies before returning a view result. Historical Q4–Q6 RED remains. Full S1's 0/28 is a distinct accounting measure. |
| **Legacy lifecycle and exact consumers.** Sol M3/m1/m3, Astra M12/m1, Fable M1/m2, Opus M6/M7/m5/m8, Sonnet m1, Neon B6/m1/m2/m5 | Accept. The original 1,728-case table compares opaque facts. `service/ontology.go`, `ontology/runtime.go`, `creation_identity.go`, provider/native codecs and `viewops/service.go` supply method-specific facts, actual effects, and narrower certified routes. Compare creation/settlement, no-authorizer, parent revalidation and sparse values separately. Preserve ordinary attachment presence. Pin the toolchain, example and predecessor source independently of prospective runtime parity. |
| **Edition and scope compatibility.** Sol M5, Astra M3, Fable M6, Opus M10/M11/m1, Sonnet m6, Neon B5 | Accept. Landed scope admission reads status categories; translate per effective target type to concrete states. Own one edition-2 vocabulary, relation/type/ownership intersections and R selector precedence. Keep old codec for pre-G reads. Compare three stock constructors and a generic no-tracker document; provide accountable refusals for unsupported shapes. |
| **Gate decisions and history.** Sol M4/m2, Astra B1/M1/M5/m2, Fable m5/m6/m8/m9, Sonnet m2/m10, Neon M4 | Accept. `service.gateResult` reads the committed image; `EvaluateApproval` uses counted identity. Bind the obligation and immutable outcome; overlay vetoes cannot be weakened, pending attestations need continuity. Separate old alias receipts from unique observations, make exclusion/threshold explicit, and define timeouts, failure/no-write and reopen authority. D covers ref/credential changes, expiry, replay and personal-data redaction. |
| **Disclosure, restore and history format.** Sol M6, Astra M2/M9/M10/M11, Fable M7/m7, Opus M5/M12/m4/m10, Sonnet M9/m3/m11, Neon B1/M3/M6/OD3 | Accept. Existing `PrincipalKey`, historical actor projection, native marker rebind, changeset descriptor caps and PostgreSQL open do not supply an edition-2 integrity proof. Bind current/historical keys on replay, private projections and post-backup revocation floor; choose a dedicated PG database/role and version-specific schema; require seekable large-switch history and old-binary read/write refusal. F verifies both sides of G and I on cold restore. A missing proof blocks activation. |
| **Ordered operations, validation and bounds.** Sol M7, Astra M4, Neon m3/m4 | Accept. Writer prefix/ordered-close validation, recorded mutator input/final values and final graph constraints need distinct observations. Bound validating-pre and exclude operator maintenance. Charge all detach events and nodes per commit. Check order reversals, later rescue attempts, 999/1,000/1,001 boundaries and zero partial results. |
| **Ownership and test traceability.** Opus m9/m12, Sonnet m7 | Accept. Assign timer, rank refresh, cleanup and recovery to specific owners with scoped capabilities. Align each independently integrable slice with a named acceptance receipt. Preserve one owner per file per wave and an end-to-end path before broad contract freeze. |

Five audit reports and the lead's independent G1/B08/await addendum are bound
to the base source. The latter is `round-1/lead-baseline-addendum.md`, SHA-256
`64230aae67cd7d38751040c0e32c0727855796d01204c82c873750f9dc69ff55`.
The unit witness checks decisions, while the full implementation gates cover
runtime, both databases, native recovery and actual authorization latency.

### Carbon source checks

Carbon's B1–B5, M1–M6 and m1–m3 refer to the same reviewed tree. B1/M1 require the real config-driven proof/management and replay route. B2 requires time-stable indexed recent-priority lanes, a separate old lane, and dense/sparse plans. B3 requires per-workflow expansion of the complete predecessor active set, including triage when selected. B4/m2 require both server and direct transfer/restore/CLI/memory write fences, with a named storage owner. B5 and M3 require the edition schema, archived/custom selectors, initial creation, native categories and distinct actor codec. M2 preserves `Writer.pre` order, per-invocation 32-point/4-query budgets and reauthorized replay. M4 gives the new plan an explicit target and separate plannedBy/appliedBy. M5 pins old/new protected duty and context inputs before atomic epoch supersession and preserves PostgreSQL's physical publication order. m1 stages the narrower disjoint-leaf profile before general matching. m3 requires certified provider ranges or a typed refusal. Each is accepted for re-review.

M6 reproduced on the reviewed commit. Uncached `//:census_gate` passed and `//:lexicon_gate` failed with exactly four unlisted paths in run `generalized-r1-doc-gates-20261202T083537Z`. The correction registers the exact design and proof paths in both reviewed inventories. Go test functions use parity/oracle terminology. At the first revised milestone `781bb7399`, the census passed and the lexicon gate flagged one remaining script filename in the policy table. Rename it `authority-parity.py` and retain both prior failed runs. No global exclusion or lexicon rule change is required.

One source correction affects Neon M3. `internal/storage/driver/keys.go:62` validates the legacy principal's encoding and returns kind plus ID. Only anonymous includes the agent label in `ReceiptScopeKey`. Sponsor and caveats are reauthorization inputs. The amendment adopts the dual lookup and rejects the suggestion to include those facts in legacy receipt key bytes.


### Evidence submitted for round 2

The three actual Go stock constructors round-trip in the edition-2 design compiler. The executable reference compares 41,472 lifecycle decisions, 243 selectors, 1,728 original slot decisions, 42 effect plans, and 18 scope-activity decisions. The service-level oracle compares 595 decisions for each constructor, exercises Writer effects, and verifies 14 registry/invocation rows. All six deliberate bad mappings/encodings are rejected. Both oracles pass on the pinned Go 1.26.10 production source. The authority model also passes 32 release implication cases plus sponsor, continuity, bounded-stop and recovery-floor checks. The Go wire/driver implementation of the proposed edition remains NOT_RUN.

The corrections choose separate G and I activations, the existing #20 cap for ordinary views, a separate protected actor wire envelope, phishing-resistant operation-bound presence, the marked-store server-access rule and dedicated PostgreSQL database/role fencing. GX and GQ retain the requested generalized features after the one-hop vertical path. These are lead dispositions for design review. No operator deployment or live switch has taken place.
