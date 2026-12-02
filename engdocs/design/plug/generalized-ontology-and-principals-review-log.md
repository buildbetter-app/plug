# Generalized ontology review dispositions

The source baseline is `b399c38266d1a44269cfe91c931d70084df59c9c`.
The [Phase 0 census](generalized-ontology-census.md) was committed in
`aa7cc241c5b2a9b36c0bddb19dbbdf0563fc5a18`. Round 6 cleared the [specification](generalized-ontology-and-principals.md) for gated local implementation. See the [decision and reviewer receipts](#round-6).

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

## Round 2

Reviewed commit `7a49e4c66032df7b08019d96dba1a559703e80a4`, tree
`8fc50e4b5df89488b5d89835b028603f3c482b65`. Reports and the exact-head
verification receipt live under `/tmp/plug-generalized-ontology-reviews-49864471/round-2`.

| Reviewer | Blocker | Major | Minor | Open decision | Disposition on this commit and report SHA-256 |
|---|---:|---:|---:|---:|---|
| Astra | 0 | 4 | 1 | 0 | HOLD. All 17 of its round-1 findings closed. `e8219827ce07d095edd69d7fe016d17ad375f50a8e05a280b04bff438fa7a6d2`. |
| Fable | 0 | 1 | 8 | 0 | HOLD. All 23 first-round findings closed. `d04ef11b4abdc762e2ee1ed8eb321b7e5f7835dd39f47eca93c5d6d0139921a4`. |
| Opus | 0 | 2 | 4 | 0 | HOLD. The earlier product decision and 13 first-round majors closed. `6a8fc37c347ffb0a0657aff77a146541b1f0558a3c04f99781923be4a2214e3c`. |
| Sol | 1 | 6 | 1 | 0 | HOLD. See carryovers B3, M3/M5/M6/M8 and m3. `bf29a07d82d96fabfcdbb8932ffca3b6784e814cbbb24e75a7406b460ef24eb6`. |
| Sonnet | 0 | 2 | 8 | 0 | HOLD. Nine first-round majors closed, with residuals recorded as new M1/M2. `4b7ccb38b948e08629c498b771d175b4b34cf4356b7f40cb7777ad4c174db0bf`. |
| Neon | 2 | 2 | 2 | 0 | HOLD. All 21 first-round findings closed. `1d4284927e5813b233b0905e581e90e82a4c5e7da4f136637b23e9e88c7a30ff`. |
| Carbon | 0 | 1 | 2 | 0 | HOLD. All 14 first-round findings closed. `3aded1989da88ab9e9be6d176e8fa7c8854b013e50629cefceed831d09d204f5`. |

**Astra M1/M2.** Accept. The unconditional presence text and closed exclusion
codec contradicted the deploy example. Limit human proof to the protected
management and leaf branches that require it. Use one linked duty/key encoding,
complete statement issuers, visibility and leaf IDs, and exercise the exact
published policy, CI admission, distinct humans and protected author snapshot.

**Astra M3/M4.** Accept. Use directed reachability to identify changed closure
pairs and the existing normalized chain template to compose SQL permissions.
Verified the direction in `scopeclosure/build.go` and the distinction between
passing link restrictions and rule-set permits in `authz/chain.go`. Three
focused chain tests and the cross-partition nested membership test passed on
the reviewed pin. Postulated SQL driver and incremental closure behavior
still require implementation proof. A separate synthetic model on this revision checked every one-edge toggle across all 1,024 forward-edge DAGs on five ordered vertices. The corrected orientation covered all 10,240 minimum-distance deltas examined. The reversed orientation omitted a changed pair in 3,228 cells. See `round-2/lead-closure-orientation.py` and its log.

**Astra m1.** Accept. Pending evidence retained on restore has no active
vote in a new epoch. Continuity transfer has a distinct scope at first I
adoption on an uninterrupted lineage.

**Fable N1, Opus N1, Sonnet M1 and Neon M1.** Accept. The round-2 authority model explicitly made an unrelated caller unavailable after a stop. Use direct credential and session lifetime checks, bounded structural publication and a separately owned recertification path for protected high-fanout stops. A direct logout preserves unrelated exact counts, pages, claims and pending cursors. Put logout churn and administrative overflow in separate P/E controls.

**Sol B3, Sonnet M2 and Neon B2.** Accept the ordering and continuity defects. The SQLite and PostgreSQL session metadata writers operate on their respective stores. An out-of-store floor has no implicit transaction with either writer. Publish a durable local denial first. Preserve an idempotent pending status during floor failure. Require independent confirmation for a fully acknowledged stop and a trustworthy serving term for recovery. A missing or unclosed term cannot authorize a stale backup. A separately administered local journal supports the single-host configuration. No interactive read requires an external service call.

**Opus N2 and Neon B1.** Accept the serialization and unqualified cost. SQLite WAL reads currently avoid the publication file lock. Round 2 would have added an exclusive transaction for every protected response. Use a single fenced serving owner with bounded, connection-specific admission. Test true transport admission against revocation and takeover. Direct database publication, duplicate dispatch ownership and unproved failover are outside the admitted serving configuration. Keep costs in the first public vertical and full workload. The round-2 latency consequence is a design risk, with no measured candidate timing.

**Sol M3/M5/M6/M8/R2-M1/R2-M2/m3.** Accept all. Separate G-only ordinary gate indicators from I adoption and require an explicit wire differential. A management target uses base or the actual typed scope selector in `model/ref.go`. Retain the archive page-size binding and the raw 1 MiB default through 64 MiB maximum in `restore/archive.go`, including RPC base64 framing. Correct directed closure and the complete author exclusion as above. Use confidential, fixed-size, authenticated G history cursors. The predecessor event codec signs readable JSON. Keep its original binding only on that codec. Baseline tests `TestScopeSelectorSwitchesWithThePinnedCatalog` and `TestSignedCursorBindingsAndLosslessPositions` passed on the reviewed pin. Fix both census references: `gate.list` receives `awaitType`; the CLI gate parser accepts approve and report.

**Neon M2, m1/m2.** Accept. The pinned Go and JavaScript WebUI bridges deny certain method names, prefixes and credential keys. The collaboration registry owns session and presence methods. Bind step-up under `auth.stepUp.begin`, classify all protected effects at bridge creation and ingress, include the trusted renderer and recursive field checks, and assign S8 the bridge. K1 requires independent same-head fact generations. Legacy driver bump writes publish at the graph revision. The linked gate example supplies complete leaf/statement declarations and the protected duty operand. The existing scoped-bridge and D16 refusal tests passed on the reviewed pin. The new bridge publication and browser controls require candidate evidence.

**Fable minors 1–8.** Accept. Allocate release, independent floor, stop and recertification ownership. Mark ordinary G and protected I separately. Use a closed-schema gate example. Normalize the observation key, layered predicate truth, logical versus physical projection families, and per-start versus build limits. Distinguish historical input pins and the five decided management names from mounted routes. Exercise the chosen release fence in timed I cells. Show host-computed authority impact to the confirming human. PostgreSQL selects its prepared database/role on the first G, even for a small store.

**Opus n1–n4.** Accept. Stable incidence and principal refs follow the store lineage and installation. Incarnation fences live serving. Exercise the published hybrid gate. Budget cold compositions explicitly and reserve any reduction in a required feature or workload to Nikhil. Cody owns technical rework and evidence disposition.

**Sonnet m1–m8.** Accept. Bound reachable nodes per start separately from the deployment/build envelope and changed-key limits. Identify the original oracle input and emit the candidate pin at execution. Keep ordinary G resolver behavior and require protected disposition at I. Route first G offline on an installed-authorizer profile. Include real K2 admission before B0. Freeze a complete descriptor-to-effect registry matched to the wire catalog. Move step-up to the reserved authentication family. The authority Python program is a synthetic design model. Driver, transport, issuer, recovery and latency qualification remain NOT_RUN.

**Carbon M1, m1/m2.** Accept. Bind a protected action's obligation to self or an exact protected subject-to-gate relation. Resolve outcome actions in the gate workflow and independently authorize the subject action against the sealed successful decision. Link the verbatim two-workflow example and test invalid endpoint, policy, field and outcome bindings. The schema types protected scalar equalities explicitly. Separation of duties uses the authoring credential's immutable sponsor. Add the operator recovery manifest to the I configuration. The pinned lexicon checks Go identifiers and string literals, so promotion into ordinary Go tests retains native fixture semantics and reads its native data there. The registered design source remains the Round 2 input.

**Round 2 gate.** Seven independent HOLD votes on one revision, zero unresolved product decisions. This is an intermediate design revision. No Phase 2 authorization follows from an individual disposition. The reviewed Go/Python oracle receipts and two uncached Bazel documentation gates are recorded in `round-2/lead-qualification.md`, SHA-256 `3532400ae94429b70b8f02b759e2be021bae963b3fed0d6c54042953de2f1ba4`. No runtime, P-full, recovery or live activation result is claimed for this revision.

## Round 3

The seven reviewers received `4abb7a46a79383b19a6e0cbf78b9ebff70302ecc`, tree `5418058ff48625f57bc40cdc70dca7ed0e167b8b`, parent `7a49e4c66032df7b08019d96dba1a559703e80a4`. Source remains `b399c38266d1a44269cfe91c931d70084df59c9c`. Separate reports and the lead's exact-head receipt are under `/tmp/plug-generalized-ontology-reviews-49864471/round-3`. Two Go design oracles, the synthetic authority model and the two uncached Bazel documentation gates passed on that commit. Runtime A–F/P and live activation remain NOT_RUN.

| Reviewer | Blocker | Major | Minor | Open decision | Verdict and report SHA-256 |
|---|---:|---:|---:|---:|---|
| Astra | 0 | 0 | 1 | 0 | CLEAR. All five R2 findings closed. `490ddd6b59f461c05247b20f82b7f3333844301321c0a24873ce27f1cea625c6` |
| Neon | 0 | 0 | 1 | 0 | CLEAR. All six R2 findings closed. `5589b0988cfe4cbb6acbc930809546af8e45a6036ae9ec98fa9eb17c9777b8fa` |
| Opus | 0 | 1 | 2 | 0 | HOLD. Both R2 majors and all four minors closed. `3ea105821222663f96f3987610c0b336b984ef0f719af86f51ab8f87de854221` |
| Sol | 0 | 1 | 0 | 0 | HOLD. All eight R2 findings closed. `13cfd58776ae0d688e443e01f4cd7d70dd344a519c14a7f20a11d53f6ab70051` |
| Sonnet | 0 | 2 | 3 | 0 | HOLD. Both R2 majors and all eight minors closed. `d263f77d13a6ae73dcdbb27c7a01dd2f922f46af606720af476a9a35835fa04a` |
| Fable | 0 | 1 | 6 | 1 | HOLD. R2 major and all eight minors closed. OD1 is a deployment notice. `f5880930cc852efd36ebb7a558dc77e025c5a780778ca2546643f272c117cadf` |
| Carbon | 0 | 0 | 1 | 0 | CLEAR. All three R2 findings closed. `59b982a5936758f3c000760ee42accb1a3809386af4ebffcb9280e94d3eb3cde` |

**Opus M1, m1/m2.** Accept. The prior action codec described a sealed edge but omitted the routine constructor. At I, a published declaration gives the protected writer a bounded effect to initialize the new subject's gate, epoch 1, edge and immutable creator/workload in the subject-create transaction. Require scoped create authority and forbid caller-selected targets. Protected replacement and reopen still require their administrator. The combined commit accounts for generated allocations separately from original public operation positions. The pinned membership/allocator code already observes reserved IDs and stages edge data; its receipt validator requires exactly one result for each decided allocation. The three baseline allocation, membership and receipt tests passed. See `lead-source-allocation.log`. V1 uses the actual verifier with an isolated fixture authenticator. Gate D specifies fresh request-bound step-up.

**Sol M1.** Accept. The pinned OIDC provider checks Plug's own stored session. It cannot vouch for unseen changes at an independent remote issuer. For I, require a complete baseline, contiguous authenticated updates, per-issuer gap holds, keyed local denial and full upstream acknowledgement only after the matching independent floor entry and local confirmation. Freshness-only evidence cannot admit this dependency. The existing API-key and OIDC session tests passed on the reviewed commit. See `lead-source-issuer.log`. The remote adapter needs implementation qualification.

**Astra m1 and Neon m1.** Accept. Exercise the exact employment, release-team, CI statement and issuer predicates in the published example. Require every mutated declaration to be detected. Default normal logout/expiry ends the submitting session and preserves previously consumed assurance. An explicit live-session leaf, verified compromise or other required lifetime loss invalidates its dependent positive. Keep compromise separately addressable after logout. Sticky adverse statements and historical outcomes retain their origin.

**Sonnet M1, Fable M1 and Neon m1.** Accept. The authority and storage contracts preserve a qualifying approval after ordinary logout, expiry and proven clean same-store turnover. Its future use requires continuous credential, issuer, grant and eligibility evidence. The live-session option withdraws the positive at session end. A verified incident on the original session withdraws its testimony on either policy. Restore and unproved restart follow the recovery rules.

**Sonnet M2, Fable m6 and Opus M1.** Accept. The release author supplies a required create-only artifact digest under the scoped create right. The writer seals it into the generated obligation and stamps the protected author and issuance sponsor. Declaring the template requires present policy administration. Ordinary authorized create consumes zero per-instance ceremonies. A later deploy requires the exact seal and its caller's current right and consumes one action application. Verify the new private allocations, replay, concurrent application and atomic failure through public RPC on both engines.

**Sonnet m1–m3 and Fable m3/m4.** Accept. Authority §5 specifies independent floor checkpoints and retirement of permanently expired session lifetimes. It retains replay, outstanding confirmation, incident and witness obligations. F measures a simulated day of churn. Minimum single-host I takes offline reconstitution or quarantine after an unclean exit. Same-timeline recovery requires a qualified nonrollbackable continuity adapter. The schema keys exclusivity by gate, epoch, actor and group. A second eligible verifier can veto a pending action. Overlapping actor eligibility under a single class with mixed presence requirements is a compile error.

**Fable m1/m2/m5 and OD1.** Accept. The decision register records the I-specific P49/P70–P72 restriction. New cursors bind direct caller facts and applicable domain certificate and cut epochs. Existing SQLite stores first enter G through a quiesced private target with its own lock root and verified selection before the new lease. OD1 is a deployment notice. Managed asynchronous PostgreSQL's five-minute storage RPO and one-hour storage RTO cannot establish I authority continuity. G-only keeps its existing service terms. Inform Nikhil before any proposed rollout.

**Carbon m1.** Accept. The Edition-2 prose uses the schema's `guarded_subject_author`, `timeout.disposition` and `timeout.action`. The translator handles the predecessor spellings.

**Round 3 gate.** Three CLEAR and four HOLD on one pin, with zero blockers, five reviewer-reported majors (including the shared logout finding), fourteen minors and one nonblocking deployment notice. No product decision prevents the next design vote. Runtime acceptance, two-engine performance, recovery on real storage and the live switch remain NOT_RUN.

## Round 4

The candidate was `a716eb961f8820838e3b2dfeeb7822158181eda6`, tree `78f9597d6818b38803502c6edd0036c51f9b98d7`, parent `4abb7a46a79383b19a6e0cbf78b9ebff70302ecc`, production base `b399c38266d1a44269cfe91c931d70084df59c9c`. Reports are under `/tmp/plug-generalized-ontology-reviews-49864471/round-4`. The initial prompt omitted its candidate and tree. The qualification receipt supplied both. The lead clarified them explicitly and checked each returned report against them. The qualification receipt SHA-256 is `b69e72d93a6bf6adcbd5b5c3d3860c9896428ce7c2c3c5b371b1f96f5cbb813f`, and the pin clarification SHA-256 is `d3bce3eb4e69cba6b89de5a23944f1c53b68ac0b77c28da58cfa62005fb8485e`.

| Reviewer | Blockers | Majors | Minors | Open decisions | Verdict and report SHA-256 |
|---|---:|---:|---:|---:|---|
| Opus | 0 | 0 | 3 | 0 | CLEAR. `e1165bae9fbdd34f2399b8fc3aba556e323046563593f0ce3c872d7ccef09dc9` |
| Neon | 0 | 0 | 0 | 0 | CLEAR. `b555a8b1ca03a3ae81dbd967c49d7d60c1747d862ea004f492c80f68c9d50509` |
| Astra | 0 | 1 | 1 | 0 | HOLD. `3f9748b5f5bc9fd99e516466109321b086d437c719640507ef17ee0a38fb7390` |
| Fable | 0 | 0 | 4 | 0 | CLEAR. `953087b3c97e10c809f4cbe33b83c364ad40a957daf53ae64f400cac358462f4` |
| Carbon | 0 | 0 | 0 | 0 | CLEAR. `812a8d42831230aa7e36d9c74ad25ba33ac80ada561f2ca48e14fb5f4a338a0a` |
| Sol | 0 | 2 | 2 | 0 | HOLD. `cdcb3d124b52d988b7dfc4b89d96027a0761c281e86c3ed88b10a41408c6cc71` |
| Sonnet | 0 | 0 | 3 | 0 | CLEAR. `3d85f9ec98c84263400bdbf6ef24fa5491e4199bcf9c8312218ee0858aa4a3ed` |

**Astra M1.** Accept. The Round 4 model deduplicates a local stop by key/lifetime. An issuer can later describe that same denial at a new signed sequence. The prior floor receipt proves the key is denied but cannot authenticate the later issuer event. Authority §§3/5 and Storage M3 require separate independent confirmation of each distinct position, durable local confirmation, ordered release, exact replay after response loss and recovery of both prefixes. The keyed denial remains effective throughout. A fork holds coverage.

**Astra m1.** Accept. Admission of a statement in an exclusive group must check the original actor, gate and epoch before settlement. Require opposite classes from one verifier to conflict and another eligible verifier's adverse statement to veto a pending action.

**Opus m1–m3 and Neon.** CP7 permits a finite set of write methods. V1 declares its scoped create permit for both subject and gate and checks the CP7-only refusal. At settlement and later action D checks the hard expiry of the actual CI credential at equality. A renewed credential cannot inherit a vote. B0, S6a, S6b and S7 have named allocation-receipt consumers for validate/replay/history/restore. Require both receipt codecs and a damaged private allocation control on each engine. Neon closed all 28 prior findings.

**Sol M1 and m1.** Accept. Every obligation compiles to one application per canonical subject, stable action instance, gate ref and epoch. Thus a new gate at epoch 1 cannot collide with the old gate at epoch 1. Require fresh approval on protected replacement and preserve authorized replay of the original consumption. The rule applies after renaming. The constructor's workflow must also have a declared initial state and an active default in its declared targets.

**Sol M2 and m2.** Accept. Empty normal-session reservations can retire against an independently authenticated permanent-expiry cutoff. An empty incident reservation has additional witness, audit and recovery holds. Populated unconfirmed entries retain their space. Add natural-expiry churn and restart to F alongside logout churn. The predecessor's marked direct CLI refuses after obtaining a lease. The pre-lease check is a successor requirement with an under-lease recheck if the mark changes.

**Fable m1–m4.** Keep one final class per verifier in the worked exclusive group. An alternate policy may admit same-verifier reruns while pending by omitting the group. A different verifier can veto the worked policy while pending. Refuse deputy-created obligated subjects in the first I profile. The direct host constructor retains the actual caller. A CI credential's hard expiry withdraws its positive. Ordinary session-only expiry preserves a default consumed proof. A replacement long-lived credential cannot substitute for a recorded source. The edition has no separate statement TTL.

**Sonnet m1–m3.** Remove the undeclared evidence TTL. Condition unclean same-store repair on a qualified continuity adapter and require reconstitution or quarantine on the minimum profile. Reject a live-session requirement on a sessionless route. Require a reachable protected writer and explicit scoped field right for nonidentity protected fields. Carbon closed all prior findings and raised none.

**Round 4 gate.** Five CLEAR and two HOLD. Three substantive majors, zero blockers and zero open product decisions on the same revision. Continue the design review. Runtime, performance, native recovery, external verifier/issuer and activation remain NOT_RUN.

## Round 5

Round 5 reviewed `cdfd2af591d65465684b869bb4975c7a05ae9492`, tree `0c0f18fbcefa8ba1b1e49972cf9a69528f093b0a`, parent `a716eb961f8820838e3b2dfeeb7822158181eda6`, production base `b399c38266d1a44269cfe91c931d70084df59c9c`. Reports are under `/tmp/plug-generalized-ontology-reviews-49864471/round-5`. The exact-pin lead receipt is `3cf0a1a7fd63e0b559af754d18a357be5d65d9cc4824ca0496108e073e4d4523`. It retains the first Bazel deadline and the uncached 2/2 rerun with the same test settings. Runtime qualification remains NOT_RUN.

| Reviewer | Blockers | Majors | Minors | Open decisions | Verdict and report SHA-256 |
|---|---:|---:|---:|---:|---|
| Opus | 0 | 0 | 1 | 0 | CLEAR. `a7f244b724501fd5b88ad2223ff4a718e13cfdfc9d9d14a2e912d78c3ecbcd2a` |
| Sonnet | 0 | 0 | 1 | 0 | CLEAR. `c118511b68f44fe66bd8467e43363497c258c2a4b075c9eef0732f36e889eb70` |
| Sol | 0 | 1 | 0 | 0 | HOLD. `f7491217d2984c372784119aced2b65353179901fc800c8cd1313f3442fd64b8` |
| Astra | 0 | 1 | 0 | 0 | HOLD. `6d72aca8d418a4dd90948b38f68b9384349889aca5dd0d4b55b06f5e2831d8ac` |
| Fable | 0 | 0 | 1 | 0 | CLEAR. `b6783991536e91b5c443a2fce71c10f4832ed55d1d50be8dd21a19c22ee494f2` |
| Carbon | 0 | 0 | 0 | 0 | CLEAR. `3bad90601e2edaaf6f0665cb4dacc0c064c19b7bbbd8665b83cd8662e6a8ffad` |
| Neon | 0 | 0 | 2 | 0 | CLEAR. `781881326e0e3eaf941bec9a6f5649179d4b20d27a9b4ace9602fb58ae0a6cfb` |

**Sol M1 and Astra M1.** Accept the shared retirement defect. Choose the issuer closure contract. A valid delayed event can still use its reserved capacity or original proof. Actual reclamation waits for the issuer's authenticated guarantee that no subsequent position can name that lifetime. A purported new position after that point is a stream contradiction. Confirm all earlier positions and independently checkpoint and locally install each stream’s signed closure before reclaiming capacity. Reject reuse and protect incident, pending delivery and witness holds across restart. Qualify this combination under E/F. Plug-local expiry keeps the direct retirement path.

**Opus m1, Fable m1, Sonnet m1 and Neon m1/m2.** Record that expiry of a contributing CI key may require a protected fresh epoch and full reapproval. S2 already owns the three driver packages. Name the PostgreSQL, SQLite and memory commit validators explicitly in the generated-allocation census and include malformed private-result refusal at each commit entry. The main and storage contracts distinguish session expiry from the hard expiry of a contributing credential. The fixture checks the original CI key immediately before, at and after expiry while a replacement key is valid.

**Round 5 gate.** Five CLEAR and two HOLD on the same commit. The two major reports concern one remote lifetime retirement condition. The panel reported five minors, zero blockers and zero open product decisions. Carbon verified that all 18 of its earlier findings remain closed. The next vote covers the retirement protocol and its design controls. Implementation and live activation remain NOT_RUN.

## Round 6

**GO for gated local implementation.** Seven of seven independent reviewers voted CLEAR on `b97cb110abe42f3fc3c956ed45cefcf4f94a5e58`, tree `ffd579ebaa5bd3827093ce4b5c0d4bdecf7c42e9`, parent/R5 `cdfd2af591d65465684b869bb4975c7a05ae9492`, production base `b399c38266d1a44269cfe91c931d70084df59c9c`. All seven reported zero unresolved blockers, majors and open product decisions. The lead verified all seven report digests and their Git pins. Reports and the qualification receipt are in `/tmp/plug-generalized-ontology-reviews-49864471/round-6`. The lead receipt has SHA-256 `eee752fa3568ec780204c24b5d14963483bc2e9b7d355323454f6c5badf5d8e9`.

| Reviewer | Vote | Minors | Report SHA-256 |
|---|---|---:|---|
| Astra | CLEAR | 1 | `f4f0e2117b15dcdabbc53b6e5258088aef0b2876f9dbb08ad6485937852bbded` |
| Carbon | CLEAR | 0 | `c985b19d6a573d4213955a72b701f560c41d86b17e02eef3c526882aec306fcd` |
| Fable | CLEAR | 1 | `b3200f3006e0458dd06230fbda6b6f8053dae955d475d0d1decf80a13c3bc01f` |
| Neon | CLEAR | 0 | `37d5f6895e721404291856b43dddfde1f1b8419e51cf89372a0d8e6c4acf3262` |
| Opus | CLEAR | 2 | `77f2b550199c521420f789c02b7e578793550372ff68900ccfcc8b074eb484c3` |
| Sol | CLEAR | 0 | `da0140f5f9bf02ac743626195fa846f8f52aac0d63e3cb26b7437c50a9e75220` |
| Sonnet | CLEAR | 2 | `ef88ec318c91c7e60371528bcf40f735ce8e7551748167654830c42c0d9b30e5` |

**R5-M1 closed.** Both originating reviewers, Astra and Sol, accepted retention of the exact denial evidence or reserved capacity until every entitled stream confirms closure. The Go controls, 13 synthetic authority groups and both uncached documentation gates passed. The six retirement mutations failed as expected.

**Minor follow-ups.** The six reviewer-level notes identify four topics for implementation. Carry these into the issue bodies and B0 contract freeze.

- **Opus and Sonnet, closure progress.** S4 and S6e must exercise a busy stream, including the interval before preparation. Verify a fresh closure can be acquired and installed while later positions are buffered. Keep the exact confirmed-head comparison and the admission backpressure defined in Authority §3.
- **Opus and Sonnet, added streams.** S4 and S7 must verify that the immutable entitlement set recorded at issuance controls an existing lifetime. A newly configured stream gains no retroactive right through configuration alone. Exercise new issuance, an unauthorized historical event and authenticated offline reconstitution.
- **Fable, E/F coverage.** B0 must carry the remote-retirement cases from Storage K2 and its E/F acceptance section into the shared acceptance inventory and the S2, S4 and S6e issue exits. Include interrupted install and readback, mixed denial kinds and authenticated stream transfer.
- **Astra, synthetic count and frame evidence.** At B0 carry the issuance lifetime and all entitled streams into the count and frame oracle. After a stop at lifetime 2, require zero visible results and refusal of a new frame. A held entitled stream makes its dependent result unavailable. A disjoint issuer remains available. The R6 fixture established per-stream progress only for that count assertion.

**Implementation order.** V0, V1, V-P and B0 run in dependency order. Wider implementation requires verified integrated prerequisites. Native two-engine qualification, the external adapters, performance and live activation remain NOT_RUN. The recorded identity failover restriction and CI credential lifetime notices apply before any rollout decision.
