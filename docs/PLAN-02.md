# Plan: migrating Warden to draft-02

This file is the source of truth for the migration plan. Update it in the same
commit as any change to the order or to an open item.

| | |
|---|---|
| Target | `draft-niyikiza-oauth-attenuating-agent-tokens-02` only, with no -01 compatibility |
| Pinned | tenuo `729ebc2`: the draft and `tests/vectors/aat-jws-vectors.json`, SHA-256 `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`, 229 vectors |
| Branch | `feat/draft-02`, unpublished; history may be rewritten. `feat/draft-02-pre-rebase` is a backup: keep it until told otherwise |
| Baseline | by verdict 215 PASS / 14 FAIL; by verdict and step 196 PASS, 14 verdict FAIL, 19 step-only FAIL. Produced by `go run ./interop/vectors`, over the suite vendored in `interop/vectors/testdata/`; results in `interop/vectors/results/729ebc2.json` |

## Rules

- Every commit: `go test ./...` green (apart from `determinism/` until step 15), `go run ./interop/vectors` run, and its results file and summary updated.
- The ratchet: `interop/vectors/ratchet.json` lists every vector that agrees with the suite, on verdict and on verdict and step, and `TestRatchet` fails if a listed vector stops agreeing. A commit that makes vectors agree adds their IDs to the lists in the same commit; the test logs each one it finds unlisted.
- A disagreement that is a Warden bug gets fixed. One where the vector contradicts the draft, or the text is ambiguous, goes to `FINDINGS-02.md`, never into Warden to make it pass.
- Ask for the model and effort before each phase that edits code.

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
| `feat/draft-02` | `c022f3b`, `cbb65bb` | The suite vendored in `interop/vectors/testdata/` (Apache-2.0, with LICENSE and NOTICE); the ratchet |
| `feat/draft-02` | `5e614be` | Phase 3 step 2: trust anchors are (iss, jwk) pairs and step 3k checks the issuer; new `-trust-anchors` format (CHANGELOG, Breaking changes). J.21.6 and J.21.22 agree on verdict and step |
| `feat/draft-02` | `08f7365` | Phase 3 step 3: `aat_hash` required and checked at 7c; a present `aat_aud` must identify the enforcement point, with `-require-pop-audience` as a separate policy (CHANGELOG, Breaking changes); admissible numbers in `hta`; no JCS requirement on the PoP; 7a-7b ahead of step 6. J.6.4 and J.20.7 agree; J.20.14 and J.20.17 now agree on the step too |
| `feat/draft-02` | `05ae18a` | Phase 3 step 4: `one_of.values` non-empty; range bounds numbers (not null), `min` <= `max`, inclusive flags booleans and only with their bound (3n, 4o). J.8.6, J.8.17, J.8.21 and J.8.24 agree |
| `feat/draft-02` | the chain-audience commit | Phase 3 step 5: step 6c, every `aud` in the chain must identify the enforcement point; `-require-chain-audience` (CHANGELOG, Breaking changes). J.6.9, J.6.10, J.6.11 and J.27.5 agree. The false-PERMIT block ends here; nonce and `jti` (step 6) are next |

## Phase 2: harness (done)

- `interop/vectors` runs every vector through `proxy.Enforcer.Decide`, refuses any suite but the pinned one, writes `compare_results.py` input and prints both summaries. It reproduces the baseline above without the scratch `steps.py`.
- Every DENY carries its draft-02 step as data (`core.Denial.Step`, `core.StepOf`), set by the check that knows it or, where only the token's position decides it, by the chain verifier. Against the regex attribution, 226 of 229 vectors carry the same step. The other three are relabelled on purpose and still disagree with their vectors: J.14.b is now 3b (an empty signature segment, refused before the alg check, where the vector expects 3a), and J.20.14 and J.20.17 are now 7b (the -01 PoP JCS check, which -02 drops).
- `-v` prints each vector's policy-to-Verifier mapping, `replay_state` and outcome.
- Hand-checked, one vector per policy type:

  | Policy type | Vector | Mapping | Outcome |
  |---|---|---|---|
  | `require_pop_aud` | J.6.1 | `Verifier.Audience` | DENY 7d, agrees |
  | `nonce` | J.6.5 | none yet (step 6) | PERMIT, expected DENY 7h |
  | `require_chain_aud` | J.6.10 | none yet (step 5) | PERMIT, expected DENY 6c |
  | `track_pop_jti` | J.20.9 | none yet; `replay_state` printed, not checked (step 6) | PERMIT, agrees |
  | `params` override | J.23.2 | `aat.MaxTokenSize`, `aat.MaxStackSize` | DENY 2a, agrees |

- O1 fixed (`e30d7f4`).

## Phase 3: commit order

Groups run in this order: false PERMITs, then false DENYs, then step-only divergences, then the rest. The number in parentheses is the step's number in the plan approved first.

**False PERMITs**

1. (1) typ and crit, alone. `typ` must be `aat+jwt` for a token and `aat-pop+jwt` for a PoP, and every producer emits it. `crit` must be a non-empty array of understood parameters. Vectors: J.7.1, J.7.2, J.7.3, J.7.4, J.7.7, J.7.15.
2. (2) Trust anchors become (iss, jwk) pairs, and step 3k checks that `root.iss` names the verifying anchor's issuer. The wardend `-trust-anchors` format becomes `[{"iss","jwk"}]`. Vectors: J.21.6, J.21.22.
3. (5) PoP:
   - `aat_hash` is required, and SignPoP computes it.
   - An `aat_aud` mismatch is always fatal; the require policy is separate.
   - `hta` numbers must be admissible.
   - The PoP payload no longer has to be JCS-canonical (G1).
   - Steps 7a-7b run before 6b.

   False PERMITs J.6.4 and J.20.7; step-only J.20.14 and J.20.17. **Checklist:** add a case-variant test on a PoP claim (e.g. `aat_hash` plus a variant spelled with ſ or K), reachable from here. `pop.go` already decodes `PoPClaims` with `exactjson`.
4. (6) Constraint well-formedness at 3n/4o: `one_of` non-empty; range min <= max, bounds are numbers, inclusive flags are booleans and appear only with their bound. Vectors: J.8.6, J.8.17, J.8.21, J.8.24.
5. (10) Chain `aud` (6c), plus a RequireChainAudience policy. Vectors: J.6.9, J.6.10, J.6.11, J.27.5.
6. (11) Step 7h nonce hook, and step 7i atomic check-and-record in an in-memory cache, per instance, for all tools. Document it as: "conformant only on a single instance; in a replicated deployment with side-effecting tools, it violates the MUST of §7.3". A retry needs a new PoP. Vectors: J.6.5, J.6.7, J.20.10.

**False DENYs**

7. (7) `optional`, the reserved `"*"`, and an empty map treated as `{"*": wildcard}`. This touches parsing, 6b and I4 p2-p4. At `729ebc2`, `"*"` is excluded from the omitted-key rule.
   - False DENYs: J.22.1, J.22.2, J.22.4, J.22.7, J.22.10, J.22.13, J.22.17, J.22.20, J.22.21.
   - Step-only: J.19.15, J.22.3, J.22.5, J.22.6, J.22.8, J.22.9, J.22.11, J.22.12, J.22.14, J.22.15, J.22.16, J.22.19, J.22.22.
8. (8) `all` lets one derived clause satisfy several parent clauses. Vectors: J.15.3, J.15.4.
9. (3, 12) Relaxations where Warden is stricter than -02 and no vector shows it:
   - Numbers in unrecognized claims and headers (G3). `jcs.CheckDuplicates` replaces `Canonicalize` as the duplicate check, admissibility applies only where -02 puts it, `1e400` in an unknown claim gets a test, and ADR 0002 is revised.
   - UUID case (G2).
   - `iat <= 0` (G8).

**Step-only**

10. (9) Exactly one AAT entry per token (4n), and foreign entries are read only through `type`. Vectors: J.25.3, J.25.4, J.25.5.
11. J.14.b, J.21.20, J.24.2: triage first, with the Phase 4 criterion, and fix only what is a Warden bug.

**Then**

12. (4) `Verify` takes the raw arguments (`json.RawMessage`): 6b checks duplicates and admissibility, 7f runs over raw bytes, and the proxy passes `rawArgs`.
13. (12) `MaxDelegationDepth` >= 8; rename `MaxStackSize` to `MaxChainSize`.
14. **Report to the author (Phase 4)**, then run `compare_results.py --steps` and triage the step divergences with the same criterion.
15. (13) Proxy: `_meta["dev.warden/presentation"]` carries the §7.4 object. Unknown members are ignored, which is a MUST at `729ebc2`. The old keys go, and `SpecVersion` becomes -02.
16. (14) `determinism/`: the expected failures become assertions that the admissibility gate refuses each case.
17. (15) Citations renumbered -01 → -02 (§7 → §8, §5 → §7, ...), as the last commit.

## Before merging into `main`

- Run `shakedown2` against a real server; until then it only compiles.

## Phase 5

- Update the README for -02.
- Regenerate `eval/results` and `interop/results`.
- Deliver the final `compare_results.py` output, `FINDINGS-02.md` and a summary of the changes.

## Open items

- **O1. Closed (`e30d7f4`).** DENY text depended on map iteration order: J.22.3, J.22.5 and J.22.22 named `head` in one run and `tail` in the next. Maps are now walked in key order.
- **O2.** Invalid UTF-8 in `params.name` reaches warden as U+FFFD, while the upstream receives the raw bytes.
- **O3.** The server-to-client direction has not been audited for parser differentials.
- **O4.** Passthrough mode: neither envelope fix applies there.
- **O5. Closed 2026-10-30.** The draft's Implementation Status describes Warden as an implementation of -01. The author was told by e-mail.
