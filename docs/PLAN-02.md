# Plan: migrating Warden to draft-02

This file is the source of truth for the migration plan, and enough on its own
to resume the work in a new session. Update it in the same commit as any change
to the state, the order, a decision or an open item.

## Where things stand

| | |
|---|---|
| Status | **Resumed on 2026-12-05.** Step 16 is done, ahead of step 9. In step 9, G3 is done; G2 and G8 are next. Backup: `../warden-backup-2026-11-06.bundle`, every local branch, checked with `git bundle verify`. To resume, start at "Next" |
| Target | `draft-niyikiza-oauth-attenuating-agent-tokens-02` only, with no -01 compatibility |
| Pinned | tenuo `729ebc2`: the draft and `tests/vectors/aat-jws-vectors.json`, SHA-256 `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`, 229 vectors. tenuo `main` at `f5948978` carries the same suite, byte for byte (checked 2026-12-05, recorded in `interop/vectors/testdata/README.md`) |
| Suite | vendored, byte-identical, in `interop/vectors/testdata/` (Apache-2.0, LICENSE and NOTICE alongside) |
| Draft text | vendored: `docs/ref/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt`, the published -02 (algorithm in Section 8). It is byte-identical to the `.txt` tenuo posted, and the `.md` at `729ebc2` says the same apart from rendering (`docs/O2-MIGRATION.md` §1) |
| Branch | `feat/draft-02`, published on `origin` (first pushed 2026-12-05 at `7ab662b`). No history rewriting and no force-push from here on. `feat/draft-02-pre-rebase` is a backup: keep it until told otherwise |
| `main` | pushed to `origin` at `8bba099` (the parser-differential fixes and their CHANGELOG entry) |
| Last code commit | `c01ad60` (step 16, `determinism/` tests only); `6ea92dd` before it (Phase 3 step 8, `all`) |
| Baseline | by verdict **229 PASS / 0 FAIL**; by verdict and step **223 PASS**, 0 verdict FAIL, 6 step-only FAIL. A vector with a `replay_state` agrees only if the cache ends at its `after` |
| Next | Phase 3 step 9, the rest of the relaxations no vector shows: G2 (UUID case), then G8 (`iat <= 0`), as separate commits. G3 is done; its `1e400` case keeps the DENY pending the author (FINDINGS G3d). Ask for the model and effort first |

To check the state:

```
go test ./...                    # green
go run ./interop/vectors [-v]    # both summaries; writes interop/vectors/results/729ebc2.json
go run ./eval -n 5 -out <tmpdir> # 85/85 ok
```

The eval's reference is `eval/results/results.json`, which predates the
branch. Compared case by case on expect, decision, ok, stage and ref, the
expected differences are `jcs-ambiguous-constraint-literal`, which now expects
and gets deny because of the admissibility commits, and
`pop-replay-within-skew`, which now expects and gets deny at step 7i. The
reference also lacks `nonce-bound-pop-at-another-instance`, added in step 6.
`eval/results` is regenerated in Phase 5.

## Rules

- Every commit: `go test ./...` green, `go run ./interop/vectors` run with its results file updated, and the eval at 85/85.
- The ratchet: `interop/vectors/ratchet.json` lists every vector that agrees with the suite, on verdict and on verdict and step, and `TestRatchet` fails if a listed vector stops agreeing. A commit that makes vectors agree adds their IDs to the lists in the same commit; the test logs each one it finds unlisted.
- A disagreement that is a Warden bug gets fixed. One where the vector contradicts the draft, or the text is ambiguous, goes to `FINDINGS-02.md`, never into Warden to make it pass, and the maintainer is told before work goes on.
- Stop and ask if a ratchet ID stops passing, if a design decision comes up that this plan does not cover, or if the spec is ambiguous.
- Ask for the model and effort before each phase that edits code. Commits stay local; nothing is pushed without being told.

## Decisions already taken

- **Trust anchors** are `(iss, jwk)` pairs; step 3k requires `root.iss` to equal the issuer of an anchor whose key verified the root, so one key configured under two issuers accepts either. `-trust-anchors` reads `[{"iss","jwk"}]`, refuses the -01 bare-JWK format with what to write instead, and warns (does not refuse) when one key appears under more than one `iss`.
- **Audience, option (b).** `-audience` is the enforcement point's identifier (draft-02 §3.2): a present `aat_aud` or `aud` must equal it exactly, whatever the policy, and with no identifier every present value is refused. `-require-pop-audience` defaults on when `-audience` is set, so no deployment weakens on upgrade; `-require-chain-audience` defaults off. Either require flag without `-audience` is a startup error, and wardend logs the policy in effect at startup. Both are in the CHANGELOG under Breaking changes.
- **typ** is compared exactly (`aat+jwt`, `aat-pop+jwt`); the media-type reading is FINDINGS T2. **crit** in any shape is refused, since Warden understands no critical parameter.
- **aat_hash** uses the `par_hash` formula (`ParentHash(leaf)`). The PoP payload need not be JCS; `SignPoP` still emits it. 7a-7b run before step 6 (the §8 SHOULD); the PoP's claim-shape checks run in that parse, so they also precede 6b.
- **PoP `jti` cache** (step 6): in memory, per instance, for all tools. Document it with these words: "conformant only on a single instance; in a replicated deployment with side-effecting tools, it violates the MUST of §7.3". Then, with these words: "With -require-nonce, a proof is accepted only by the instance that issued its nonce, which prevents cross-instance replay in practice. The conformance statement above for replicated deployments still applies." A retry needs a new PoP. The 7i check-and-record runs last in `proxy.Enforcer.Decide`, after the stage-5 extension gate, because that gate is an authorization check and runs after `Verify`.
- **Nonce delivery over MCP, option (a)** (step 6, 7h). A 7h denial answers JSON-RPC **-32003** (DPoP's `use_dpop_nonce` is a distinct error too) with `data.nonce`; every other denial stays -32001, and the audit records the 7h DENY. `-require-nonce`, off by default, all tools, independent of `-audience`. Nonces are per process: two slots (current, previous), each accepted for 10 minutes after issue, a new one minted lazily on a 7h denial once the current one is past half of that, no flag; `crypto/rand` (`rand.Text`, 128 bits), compared with `crypto/subtle`. A nonce is not single-use; 7i stops a proof being accepted twice. The nonce claim is read only by 7h: one that is not a string is no nonce, and where none is required it is not looked at (7c lists the claims whose types it checks, and nonce is not one). Warden's own clients (demo, eval, aattest, the shakedown2 client) retry once on -32003, and the eval gains a case: one PoP presented to two wardend instances with `-require-nonce`, the second denies at 7h.
- **Structured step**: every DENY carries its draft-02 step as data (`core.Denial.Step`, `core.StepOf`), set by the check that knows it or, where only the token's position decides it, by the chain verifier.
- **Parser differentials** found in the published version were fixed on `main`, not on this branch: repeated member names refused where warden decides, and exact member-name matching (`internal/exactjson`).
- **Admissibility (step 9, G3)** is part of constraint well-formedness (draft-02 §3.4), checked at 3n/4o and nowhere else in a token:
  - `jcs.CheckNumbers` runs over the raw bytes of each top-level entry of the AAT entry's constraint maps, before the entry is decoded, through a literal-check parameter on `core.ParseCapabilities`. A nil checker panics, with a test. `aat` passes `jcs.CheckNumbers`.
  - Entries of other types are not scanned (G4).
  - `aat.Parse` drops its whole-payload `CheckNumbers` scan, and only that. `jcs.Canonicalize` stays in all three parsers (`aat.Parse`, `ParsePoP`, `jws.Parse`), for duplicate members, invalid UTF-8, lone surrogates and non-finite numbers, not for its output; a comment in `aat.Parse` says so.
  - Unchanged: `Mint`'s scan of the whole claim set and `Deriver`'s scan of the entry (issuance), 6b on the arguments, 7f on `hta`.
  - Tests: an exact `9007199254740993` nested in `all` → `any` → `exact` is refused at 3n (root) and 4o (derived), with that step. G3 (a), (b) and (c) are PERMIT.
  - G3d (`1e400` in an unrecognized claim, a header parameter or a PoP claim) keeps today's DENY. Warden holds reading (i) of FINDINGS G3d pending the author. A characterization test, named as awaiting the author, pins it and names `Canonicalize` as what refuses. If a refactor flips it, that is a bug, not a decision.
  - Before the scan goes, everything it enforced incidentally is inventoried in the commit message. Whatever relied on it gets its own raw-byte check first, in a separate commit, with a test that fails without it. `exp` `1e9`, `iat` `1.0` and `del_depth` `2.0` get regression tests.
  - `iat`, `exp`, `del_depth` and `del_max_depth` at `9007199254740993` are pinned at their measured results. A verdict change there is acceptable under -02 (admissibility covers arguments and constraint values only); the commit message says so with the reason, and it is not "fixed" back.
  - ADR 0002 is revised in the same series: its scope, the §5.2 miscitation, "-02 does not exist", and "determinism stays red".
  - The c01ad60 mutation check is re-run against the final code: the 10 scan-dependent `determinism/` cases must be refused at 3n/4o by the constraint-map check, and fail without it.
  - `feat/draft-02` is pushed once G3 is committed, not before. G2 and G8 follow as separate commits, after the inventory has been shown.

## Next: Phase 3 step 9

Item 9 below. Every vector now agrees on the verdict; the 6 step-only FAILs are items 10 (J.25.3-J.25.5) and 11 (J.14.b, J.21.20, J.24.2). Steps 6 to 8 are complete; see "Done".

G3's `1e400` in an unrecognized claim has no verdict in the text (FINDINGS G3d: DENY if claims are parsed as I-JSON, PERMIT if only the members the algorithm reads must be representable). Warden keeps today's DENY, reading (i), under a characterization test until the author picks a reading; the rest of G3, then G2 and G8, go ahead.

On resuming: read the draft text in `docs/ref/` (see "Draft text"), run the three checks under "To check the state", and expect the baseline above.

## Phase 3: commit order

Groups run in this order: false PERMITs, then false DENYs, then step-only divergences, then the rest. The number in parentheses is the step's number in the plan approved first.

**False PERMITs**

1. Done (`cdf206f`). typ and crit.
2. Done (`5e614be`). Trust anchors and 3k.
3. Done (`08f7365`). PoP: `aat_hash`, `aat_aud`, admissible `hta`, no JCS requirement, 7a-7b ahead of 6, and the case-variant test from the checklist.
4. Done (`05ae18a`). Constraint well-formedness at 3n/4o.
5. Done (`be3835d`). Chain `aud` (6c).
6. Done (`f5cba18`, `6a95c06`, `7766455`). (11) Step 7h nonce and step 7i `jti` check-and-record, warden's clients and the eval case. J.6.5, J.6.7 and J.20.10 agree.

**False DENYs**

7. Done (`6d27d0b`). (7) `optional`, the reserved `"*"`, and an empty map treated as `{"*": wildcard}`. This touches parsing, 6b and I4 p2-p4. At `729ebc2`, `"*"` is excluded from the omitted-key rule. Well-formedness here: `optional` is a boolean only on a top-level constraint-map entry, and a `"*"` entry is a `wildcard` with no `optional`.
   - False DENYs: J.22.1, J.22.2, J.22.4, J.22.7, J.22.10, J.22.13, J.22.17, J.22.20, J.22.21.
   - Step-only: J.19.15, J.22.3, J.22.5, J.22.6, J.22.8, J.22.9, J.22.11, J.22.12, J.22.14, J.22.15, J.22.16, J.22.19, J.22.22.
8. Done (`6ea92dd`). (8) `all` lets one derived clause satisfy several parent clauses. Vectors: J.15.3, J.15.4 (agree).
9. (3, 12) Relaxations where Warden is stricter than -02 and no vector shows it:
   - Done. Numbers in unrecognized claims and headers (G3). Admissibility applies only where -02 puts it, at 3n/4o over the constraint maps; `Canonicalize` stays as the duplicate, UTF-8, surrogate and non-finite check; `1e400` outside constraints keeps the DENY under a characterization test (FINDINGS G3d). See "Decisions already taken" and "Done"; ADR 0002 is revised. J.8.9 still agrees at 3n; its detail now names the tool and argument.
   - UUID case (G2).
   - `iat <= 0` (G8).

**Step-only**

10. (9) Exactly one AAT entry per token (4n), and foreign entries are read only through `type`. Vectors: J.25.3, J.25.4, J.25.5.
11. J.14.b (3a expected, Warden 3b), J.21.20 (3j expected, Warden 2c), J.24.2 (4b1 expected, Warden 2c): triage first, with the Phase 4 criterion, and fix only what is a Warden bug.

**Then**

12. (4) `Verify` takes the raw arguments (`json.RawMessage`): 6b checks duplicates and admissibility, 7f runs over raw bytes, and the proxy passes `rawArgs`.
13. (12) `MaxDelegationDepth` >= 8; rename `MaxStackSize` to `MaxChainSize`.
14. **Report to the author (Phase 4)**, then run `compare_results.py --steps` and triage the step divergences with the same criterion.
15. (13) Proxy: `_meta["dev.warden/presentation"]` carries the §7.4 object. Unknown members are ignored, which is a MUST at `729ebc2`. The old keys go, and `SpecVersion` becomes -02.
16. Done, ahead of step 9. (14) `determinism/`: each input on which binary64 and exact arithmetic disagree is now an assertion that the verifier refuses a token carrying it, at 3n as a root and at 4o as a derived token, before any predicate runs. The one exception is `1e400`, which is refused at 3b/4b because `jcs.Canonicalize` rejects it while the claims are parsed (reading (i) of FINDINGS G3d). The controls must still agree. Removing `aat.Parse`'s admissibility scan makes the 10 cases that depend on it fail at 7a (checked with an overlay), so they guard step 9's narrowing.
17. (15) Citations renumbered -01 → -02 (§7 → §8, §5 → §7, ...), as the last commit.

## Before merging into `main`

- Phase 3 (steps 9 to 17) and Phase 5 complete.
- Run `go run ./interop` (it builds tenuo's Rust shim in `interop/shim/` with cargo) so `interop/results/verdicts.md` reflects -02: it still shows the two `all` reuse rows as DIFFERS.
- Run `shakedown2` against a real server, once more with `-require-nonce` (its client retries once on -32003); until then it has only run against the eval's test server.

## Phase 5

- Update the README for -02, including the `jti` cache's documentation text (as in the CHANGELOG). Its limitation "No stateful replay protection" describes -01: the replay gap it records is closed by step 7i, so the item goes, and what remains (the cache is per instance) is the CHANGELOG text.
- `docs/ARCHITECTURE.md` (closed-world rules: "There is no optional constraint"; the rev. 3 note on the `"*"` pseudo-argument) and ADR 0001's analysis of `"*"` describe -01. Draft-02 defines `optional` and `"*"` (§3.3); revise both.
- The one-to-one `all` matching of -01 is described in the README ("Kuhn's bipartite matching"), `docs/ARCHITECTURE.md` ("backtracking one-to-one matching") and `docs/SPEC.md` (§4.5 row); -02 uses the existence check (step 8). `interop/results/verdicts.md` still shows the two reuse rows as DIFFERS until it is regenerated.
- `eval/METHOD.md`, Documented non-blocks: `pop-replay-within-skew` (7i) and `jcs-ambiguous-constraint-literal` are no longer non-blocks.
- One "Draft-02" entry in the CHANGELOG for the changes a client sees: JWS alg `Ed25519`, explicit `typ` per role, `aat_hash` required in the PoP, `optional` and `"*"` accepted in constraint maps (alongside the entries already under Breaking changes).
- Regenerate `eval/results` and `interop/results`.
- Deliver the final `compare_results.py` output, `FINDINGS-02.md` and a summary of the changes.

## Open items

- **O1. Closed (`e30d7f4`).** DENY text depended on map iteration order: J.22.3, J.22.5 and J.22.22 named `head` in one run and `tail` in the next. Maps are now walked in key order.
- **O2.** Invalid UTF-8 in `params.name` reaches warden as U+FFFD, while the upstream receives the raw bytes.
- **O3.** The server-to-client direction has not been audited for parser differentials.
- **O4.** Passthrough mode: neither envelope fix applies there.
- **O5. Closed 2026-10-30.** The draft's Implementation Status describes Warden as an implementation of -01. The author was told by e-mail.
- **O6.** The `Deriver` neither emits nor attenuates `aud`. Draft-02 says a holder that knows where a token will be presented SHOULD set it when deriving. Low priority.

## Done

| Where | Commit | What |
|---|---|---|
| `main` | `76e0a76` | Repeated JSON member names refused where warden decides (J.9.5 class) |
| `main` | `d49e9e0` | Exact member-name matching (`internal/exactjson`) |
| `main` | `ebdcf1a`, `8bba099` | `CHANGELOG.md` entry, final text. `main` pushed to `origin` at `8bba099` |
| `feat/draft-02` | `7b2d802` | `FINDINGS-02.md` |
| `feat/draft-02` | `c040c30` | JWS alg `"Ed25519"` (RFC 9864); `"EdDSA"` refused |
| `feat/draft-02` | `cdf206f` | Phase 3 step 1: `typ` per role, compared exactly; any `crit` refused. J.7.1-J.7.4, J.7.7 and J.7.15 now agree on verdict and step |
| `feat/draft-02` | `b0842ec`, `dd06584` | FINDINGS: T2 (`typ` comparison) and the `crit` coverage line |
| `feat/draft-02` | `7ff0e57` | `Token.Verify` and `PoP.Verify` unexported (only tests called them) |
| `feat/draft-02` | `ff736f5` | Fuzz seeds carry the draft-02 `typ` values |
| `feat/draft-02` | `e30d7f4`, `4a3f7bd`, `81532c1` | Phase 2: O1, the structured step, the vector runner |
| `feat/draft-02` | `c022f3b`, `cbb65bb` | The suite vendored in `interop/vectors/testdata/`; the ratchet |
| `feat/draft-02` | `5e614be` | Phase 3 step 2: trust anchors are (iss, jwk) pairs and step 3k checks the issuer; new `-trust-anchors` format (CHANGELOG, Breaking changes). J.21.6 and J.21.22 agree on verdict and step |
| `feat/draft-02` | `08f7365` | Phase 3 step 3: `aat_hash` required and checked at 7c; a present `aat_aud` must identify the enforcement point, with `-require-pop-audience` as a separate policy (CHANGELOG, Breaking changes); admissible numbers in `hta`; no JCS requirement on the PoP; 7a-7b ahead of step 6. J.6.4 and J.20.7 agree; J.20.14 and J.20.17 now agree on the step too |
| `feat/draft-02` | `05ae18a` | Phase 3 step 4: `one_of.values` non-empty; range bounds numbers (not null), `min` <= `max`, inclusive flags booleans and only with their bound (3n, 4o). J.8.6, J.8.17, J.8.21 and J.8.24 agree |
| `feat/draft-02` | `be3835d` | Phase 3 step 5: step 6c, every `aud` in the chain must identify the enforcement point; `-require-chain-audience` (CHANGELOG, Breaking changes). J.6.9, J.6.10, J.6.11 and J.27.5 agree. The false-PERMIT block is complete apart from step 6 |
| `feat/draft-02` | `f5cba18` | Phase 3 step 6, first commit: step 7h. `Verifier.AcceptNonce`; `proxy.Nonces` (two slots, 10 minutes, per process); a 7h denial is -32003 with `data.nonce`; `-require-nonce` (CHANGELOG, Added); the runner maps the `nonce` policy. J.6.5 and J.6.7 agree |
| `feat/draft-02` | `6a95c06` | Phase 3 step 6, second commit: step 7i. `proxy.JTICache`, checked and recorded atomically as the last step of `Enforcer.Decide`, after the extension gate; wardend always on, for every tool (CHANGELOG, Breaking changes, with the decided text); the runner maps `track_pop_jti` and checks `replay_state`. The eval case `pop-replay-within-skew` now expects deny at 7i, and its latency cases sign a new PoP per call. J.20.10 agrees; J.20.9 and J.20.11 end at their `replay_state.after` |
| `feat/draft-02` | `7766455` | Phase 3 step 6, third commit: the demo, the eval and shakedown2 retry once on -32003 with a new PoP carrying `data.nonce` (`aattest.Fixture.Nonce` came with `f5cba18`). The demo's enforcer requires a nonce, so `go run ./demo` runs the retry; shakedown2 gains `-require-nonce`. The eval's `nonce-bound-pop-at-another-instance`: a PoP accepted by one wardend under its nonce is denied by a second at 7h. Eval 85/85 |
| `feat/draft-02` | `6d27d0b` | Phase 3 step 7: `optional` (a boolean, on a top-level constraint-map entry only) and the reserved `"*"` (a `wildcard` with no `optional`), refused otherwise at 3n/4o; an empty map is `{"*": wildcard}`. 6b checks each argument against its named constraint or the map's `"*"`, then refuses a required argument that is absent; an argument literally named `"*"` is unnamed. 4p2-4p4 follow draft-02 §4.5's key rules over both normalized maps. The chain soundness property now draws optional keys, `"*"` and unnamed arguments, and catches a child that drops an optional key while keeping `"*"`, or relaxes a required one. J.22.1-J.22.23 and J.19.15 agree |
| `feat/draft-02` | `6ea92dd` | Phase 3 step 8: `allSubsumes` is draft-02's `check_all_subsumption`, every parent clause subsuming some derived clause, so one derived clause may serve several; the one-to-one matching of -01 is gone (NOTES #12, now resolved). `SameScope` compares normalized maps. The chain soundness property draws `all` constraints whose clauses overlap and collapses them to one `exact`, about ten valid reusing links per 100-case run, and fails as vacuous on none; disabling the rule, or checking one parent clause instead of all, is reported as an authority leak. J.15.3 and J.15.4 agree: every vector agrees on the verdict |
| `feat/draft-02` | `fd31d80`, `6be5d57`, `60f9d9b`, `7ab662b`, `aaeacb7` | The published -02 vendored with `docs/O2-MIGRATION.md`; PLAN-02's Draft text, Pinned and Branch rows; O2-READINESS superseded; NOTES #3, #4 and #7 resolved in draft-02 |
| `feat/draft-02` | `c01ad60` | Phase 3 step 16, ahead of step 9: `determinism/` asserts that each diverging input is refused at 3n/4o (`1e400` at 3b/4b). `go test ./...` fully green |
| `feat/draft-02` | `2018928` | Step 9's G3 decisions recorded under "Decisions already taken", before any code |
| `feat/draft-02` | `05dc17d` | Characterization tests ahead of G3 (`internal/aat/admissibility_test.go`): integer claims with a fraction or exponent (refused by the typed decode, independent of the scan), integer claims at 2^53 + 1, numbers outside constraint values, G3d's `1e400`, and a nested constraint literal |
| `feat/draft-02` | `c67557d` | Phase 3 step 9, G3: admissibility runs only at 3n/4o, over each top-level constraint-map entry's bytes (`core.ParseCapabilities`' literal check, `jcs.CheckNumbers`); `aat.Parse`'s whole-payload scan is gone, `Canonicalize` stays. G3 (a)-(c) PERMIT; G3d's DENY pinned (reading (i)). The commit message inventories what the scan used to refuse. The c01ad60 mutation check re-run: the 10 `determinism/` cases fail at 7a without the literal check. FINDINGS G3 updated |
| `feat/draft-02` | the commit after `c67557d` | ADR 0002 revised for -02: scope, the §5.2 citation, -02 published, `determinism/` green, the `1e400` attribution |

## Phase 2 notes

- `interop/vectors` runs every vector through `proxy.Enforcer.Decide`, refuses any suite but the pinned one, writes `compare_results.py` input and prints both summaries; `-v` adds each vector's policy-to-Verifier mapping, `replay_state` and outcome.
- Against the regex attribution used before the structured step, 226 of 229 vectors carried the same step. Three were relabelled on purpose and still disagree with their vectors: J.14.b became 3b (an empty signature segment, refused before the alg check, where the vector expects 3a), and J.20.14 and J.20.17 became 7b (the -01 PoP JCS check; since step 3 they agree, at 7c and 7f).
- Hand-checked when the runner was built, one vector per policy type: `require_pop_aud` J.6.1 (DENY 7d, agrees), `nonce` J.6.5 (mapped since step 6, DENY 7h, agrees), `require_chain_aud` J.6.10 (mapped since step 5, agrees), `track_pop_jti` J.20.9 (mapped since step 6, PERMIT with `replay_state` checked, agrees), `params` override J.23.2 (DENY 2a, agrees).
