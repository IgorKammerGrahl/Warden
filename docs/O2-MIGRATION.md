# -02 migration: what the published draft changes

**Status: assessment only.** Written 2026-12-05 against `feat/draft-02` at
`e700336`. Nothing under `internal/`, `cmd/` or `eval/` was changed to produce
it. The migration itself is planned in [`docs/PLAN-02.md`](PLAN-02.md), and the
findings for the author are in [`FINDINGS-02.md`](../FINDINGS-02.md). This file
adds only what the published -02 changes, which turns out to be nothing.

## Summary

- **The published -02 is the text the branch already targets.** The `.txt` on
  the IETF archive is byte-identical to the `.txt` that tenuo committed as
  "posted -02" (`ff35af17`). The `.md` at the pinned `729ebc2`, which is what
  PLAN-02 reads, is unchanged since before that post and matches the published
  text word for word apart from rendering (section 1).
- **The vector suite on tenuo `main` is the pinned suite.** At `f5948978` it has
  the same SHA-256, and no tenuo commit has touched `tests/vectors/` since
  `729ebc2`. There are no new vectors. Warden's results, measured today, are the
  PLAN-02 baseline: 229/0 by verdict, 223 + 6 step-only by verdict and step
  (section 2).
- **Q1 is unblocked, and nothing about `range` is left to implement.** -02
  keeps `range` numeric: its bounds are admissible numbers, a string bound is
  ill-formed, and values that need more precision are carried as strings. Warden
  already does all three. Q2 and Q4 are answered too, and both confirm a PLAN-02
  step that is already queued (9 and 12). Q3 is not addressed by the text, but it
  is moot: an -01 token fails -02's step 3a (`alg`, `typ`) before any
  admissibility check runs (section 3).
- **PLAN-02 needs no new step and no reordering.** Section 4 maps the answers
  onto the remaining steps and lists the two rows of PLAN-02 that this
  assessment makes stale.
- **Contradictions:** -02 contradicts ADR 0002's whole-payload scope (already
  known, already queued as step 9), and also two passages in O2-READINESS and
  one citation in ADR 0002's Context (section 5).

The draft is cited by section and by line of
[`docs/ref/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt`](ref/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt),
which is vendored in the same commit as this file.

---

## 1. Published -02 against tenuo `729ebc2`

| artifact | identity |
|---|---|
| Published -02, IETF archive (`www.ietf.org/archive/id/…-02.txt`), dated 26 October 2026, expires 29 April 2027, 73 pages | SHA-256 `a7e23c35362c1fb60018a63343f8b0fdc1ce4a8c01fbf73af4a85e7ecf79f0f2`, 179984 bytes, 4088 lines |
| tenuo `ietf/…-02.txt`, added by `ff35af17` ("ietf: add posted -02 xml, txt and html", 2026-10-27) | same SHA-256, at `ff35af17`, at `729ebc2` and at `main` (`f5948978`) |
| tenuo `ietf/…-02.md`, the text PLAN-02 reads | last changed by `aecf7b45` (2026-10-26), unchanged from then through `ff35af17`, `729ebc2` and `main`. SHA-256 at `729ebc2`: `b501c01d…b441041` |
| tenuo `ietf/…-02.xml` | unchanged from `ff35af17` through `main` |

There is no -03 on the archive yet: the `-03.txt` URL returns 404.

**The `.md` against the published `.txt`.** No kramdown-rfc or xml2rfc was
available, so the two were compared word by word. Both were lowercased and split
into alphanumeric words. The `.md` lost its YAML front matter and kramdown
attribute lines, and the `.txt` lost its page headers and footers. The two
sequences were then aligned with `difflib.SequenceMatcher` (with `autojunk`
off). This gave 135 hunks, and every one of them was read:

| kind | hunks |
|---|---|
| Section and appendix numbers, which the `.txt` prints and the `.md` gets from its headings | 78 |
| Table cells where the renderer wrapped columns side by side, so the same words come out in another order (Tables 1, 2, 3, 6 to 8) | 37 |
| Table captions (`Table N`) | 8 |
| Code-block language tags (`json`) | 7 |
| Front matter, Status of This Memo and Copyright, the BCP 14 paragraph, the reference entries, the author address | 5 |

**Classification of the differences: none are normative, none are editorial,
and no section is new.** The published -02 says exactly what the branch has been
implementing. The tenuo commits since `729ebc2` that touch `ietf/` change none
of the draft's files: they add `ietf/constraint-comparison/` (a cross-library
comparison of constraint narrowing, not cited by -02), extend
`ietf/vectors/INTEROP.md`, add a note on step 3c to `ietf/vectors/README.md`,
and add a step-agreement summary to `compare_results.py` (see section 4, step
14).

## 2. The vector suite on tenuo `main`

-02 Appendix E.5 (line 3950) cites the suite as
`tests/vectors/aat-jws-vectors.json` on tenuo's `main` branch, without pinning a
commit. At `main` = `f59489783a1c32557adcf38737829defb0ab8484` (fetched
2026-12-05) that file has SHA-256
`b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`, which is the
pin. `git log 729ebc2..f5948978 -- tests/vectors/` is empty. So there is nothing
to vendor next to the pinned copy. The check is recorded in
[`interop/vectors/testdata/README.md`](../interop/vectors/testdata/README.md),
next to the pin, and `729ebc2` remains the reproducible reference with no code
change.

**Measured against prediction.** The predictions were written to a file, with a
timestamp, before any of these runs (2026-12-05T17:24:08-03:00, HEAD `e700336`):

| run | predicted | measured |
|---|---|---|
| R1. `go run ./interop/vectors -suite <tenuo main's file> -out <scratch>` | the pin check accepts it; 229 PASS / 0 FAIL by verdict; 223 PASS, 0 verdict FAIL, 6 step-only FAIL (J.14.b, J.21.20, J.24.2, J.25.3, J.25.4, J.25.5); results byte-identical to `interop/vectors/results/729ebc2.json` | as predicted, on every point |
| R2. `go test ./...` | green apart from `determinism/` and its 2 expected failures; `TestRatchet` passes | as predicted: `TestNumericModelsAgreeOnCheckPredicate` and `TestNumericModelsAgreeOnRangeSubsumption` fail, every other package is ok |
| R3. `go run ./eval -n 5 -out <fresh dir>` | 85/85 ok | 85/85 ok |

The step-only rows match PLAN-02 step 10 (J.25.3 and J.25.5 at 6a, J.25.4 at
6b, where the suite expects 4n) and step 11 (J.14.b at 3b where the suite expects
3a; J.21.20 and J.24.2 at 2c where it expects 3j and 4b1).

Two checks ran without a written prediction, because they read files rather
than run Warden: the hash and `git log` comparisons in sections 1 and 2. The
word comparison in section 1 was predicted in the session ("rendering
differences only") but not written to the file.

## 3. Q1–Q4 and NOTES #7

The questions are those of [`docs/O2-READINESS.md`](O2-READINESS.md) §4. "Warden
today" cites the suite vectors that measure it, all of which agree on verdict
and step in R1. Site numbers refer to the table in O2-READINESS §1.

### Q1 — Does "convey as strings" cover ordered comparison? **Answered: no. Unblocked.**

-02 keeps `range` numeric, and its string escape for large values does not reach
it:

> Argument MUST be a number satisfying the specified bounds.
> — §3.4, Table 2, `range` row (lines 1019-1028)

> in a range, min and max are numbers, min is not greater than max, and
> min_inclusive and max_inclusive are booleans present only with the
> corresponding bound; every number in it is admissible (above)
> — §3.4, constraint well-formedness (lines 1102-1106)

> Values that need more precision, such as large identifiers, are carried as
> strings. — §3.4 (lines 1087-1088)

§4.5's `range` rule (lines 1631-1641) compares bounds as numbers and defines
nothing over strings.

This is resolution 1 of O2-READINESS Q1 (ADR 0002 calls it Branch A), with one
correction: the cap is not 2^53. The domain of a bound is the admissible
numbers. That includes `9007199254740994` and `1e20`, which §3.4 lists as
admissible (lines 1079-1083), and excludes `9007199254740993`. Ordered
comparison over values outside that domain is not expressible in the core types,
and -02 does not mention the loss.

**Warden today:** a string bound is denied at 3n (J.8.20, commit `29a8e3b`), and
so is an inadmissible constraint literal (J.8.9, `24aad6b`). The rest of range
well-formedness is J.8.6, J.8.21, J.8.22 and J.21.12 (`05ae18a`). The predicate
and subsumption are covered by J.17.7, J.17.8, J.19.7-J.19.9, J.19.11-J.19.13
and J.26.7-J.26.10. **Nothing
remains to do for `range`.**

### Q2 — What is the scope of the verify-time check? **Answered: arguments, constraint values and `hta`. Not the whole payload.**

> Arguments and constraint values MUST contain only admissible numbers.
> — §3.4 (line 1084)

> Enforcement points MUST ignore unrecognized top-level JWT claims; a token
> MUST NOT be rejected solely because it contains claims outside those defined
> in this specification. — §3.4 (lines 1131-1134)

> In AATs and PoP JWTs, NumericDate values and the integer claims del_depth and
> del_max_depth are JSON numbers with no fraction or exponent part.
> — §3.2 (lines 745-747)

So the recognized integer claims follow a syntactic rule instead of the
admissibility rule, and an unrecognized claim must not cause a denial. -02 chose
the narrow reading that O2-READINESS Q2 argued against.

**Warden today:** stricter than this. `aat.Parse` runs `jcs.CheckNumbers` over
the whole signed payload (`internal/aat/token.go:245`, site 5, ADR 0002), so an
inadmissible number in an unrecognized claim is denied at 3n where -02 permits
it. This is FINDINGS-02 G3a, and no vector exercises it. **It maps to PLAN-02
step 9**, which already plans the fix and the ADR 0002 revision.

One part is still open. **`1e400` in an unrecognized claim: -02 is silent**
(FINDINGS-02 G3d), and that case still waits on the author, as PLAN-02 says.

Narrowing the check removes admissibility from `exp`, `iat`, `del_depth` and
`del_max_depth`. -02 does not require it for them, and site 14 decodes them
straight into `int64` and `int` without passing through a float
(`internal/aat/token.go:71-75`). So narrowing opens no
collision on the read side. Step 9 should pin that with a test.

### Q3 — Does the rejection reach tokens issued before -02? **Unanswered, and moot.**

-02 contains no rule for -01 tokens. What it does say makes the question
unreachable:

> This revision reorganizes the specification and makes normative changes that
> break -01 implementations: JWT processing now requires explicit typ, uses
> Ed25519 rather than EdDSA, […]
> — Appendix F (lines 3965-3971)

> Ed25519 is "Ed25519", and the deprecated polymorphic "EdDSA" MUST NOT be used
> or accepted. — §9.11 (lines 3072-3074)

-01 signs with `EdDSA` and defines no `typ`. So an -01 token is denied at step 3a
(commits `c040c30` and `cdf206f`) before any admissibility check runs.
PLAN-02's target is "-02 only, with no -01 compatibility", so the selector
option that ADR 0002 rejected does not come back.

### Q4 — Where is the argument-side check placed, and against what bytes? **Answered: at the enforcement point, at step 6b, against the arguments as written.**

> b. Verify tool is present in leaf_aat.tools, and that every number in args,
> as written in the invocation, is admissible (Section 3.4).
> — §8 step 6b (lines 2502-2504)

> A parser or protocol binding MUST preserve the exact mathematical value until
> this check is complete; once an input has been reduced to a double, lost
> precision cannot be recovered. — §3.4 (lines 1084-1087)

> f. Verify that every number in pop_jwt.hta, as written in the PoP JWT, is
> admissible (Section 3.4), and that pop_jwt.hta, when JCS-canonicalized,
> equals the JCS-canonical form of the args map for this invocation.
> — §8 step 7f (lines 2556-2559)

-02 has both halves that Q4 asked about. §3.4's MUST applies to the content
whoever produces it, and step 6b is an unconditional DENY at the enforcement
point. So an enforcement point is not permitted to accept such an invocation
from a client it trusts.

The note attached to Q4 ("the check cannot be written against `hta`") is
obsolete under -02: "PoP payloads no longer need to be JCS-canonical" (Appendix
F, lines 4002-4003), so `hta` as written can carry the evidence and 7f checks
it.

**Warden today:** the arguments are checked before decoding, in
`proxy.Enforcer.bind` (`internal/proxy/enforce.go:347`, site 3), and the denial
carries step 6b (J.8.7, J.8.14). `hta` is checked at 7f
(`internal/aat/chain.go:543`, site 7, `08f7365`; J.20.17). Two things remain.
The check sits in the proxy and not inside the verifier's 6b, because
`Verifier.Verify` and `VerifyReport` still take `map[string]any` (site 11).
**That is PLAN-02 step 12.** And the denial's text still cites "§7 step 7f",
the -01 number, which is **PLAN-02 step 17**.

### NOTES #7 — resolved in draft-02

-02 §3.4 adopts the admissibility rule (lines 1075-1088) and applies it at
three verification steps: to constraint values (3n and 4o, through
well-formedness), to arguments as written (6b), and to `hta` as written (7f). Of
the two fixes NOTES #7 offered, it chose the first family: a MUST on the content,
checked by the enforcement point. It did not choose "enforcement points MUST
forward the canonical form". It also reverses the entry's original disposition,
"refused at mint, deliberately not at verify", which ADR 0002 had already
superseded. The status line in [`docs/ref/NOTES.md`](ref/NOTES.md) now says so.

The NOTES status lines for #9, #11 and #12, written against the `.md`, were
checked word for word against the published `.txt`. All three quotes are there,
at §7.3 (line 2226), §3.3 (line 855) and §4.5 (line 1647). #11's quote differs
only in the backticks it puts around `optional` and `true`.

Two more entries look settled by §3.4's well-formedness list (lines 1090-1110),
but this assessment did not check them and left their statuses alone. **#3**
(unrecognized members inside a constraint object) is covered by "it has no
members other than constraint_type, optional, and the members its type defines".
**#4** (a `range` whose bounds cross) is covered by "min is not greater than
max".

## 4. Mapping onto PLAN-02's remaining steps

There are no -02 text changes to map, so this section maps the Q answers onto
the steps they touch. The estimated blast radius covers only the part this
assessment bears on.

| PLAN-02 step | what the published -02 adds | blast radius of that part |
|---|---|---|
| 9. Relaxations (G3, G2, G8) | Q2 confirms G3 from the published text: admissibility applies to arguments and constraint values, and unrecognized claims are ignored. The ADR 0002 revision should also fix the Context citation (section 5). G3d is still unanswered, so `1e400` still waits. G2 and G8 are untouched | Small. One production site, `aat.Parse` (`token.go:245`), plus the duplicate check PLAN-02 names (`jcs.CheckDuplicates`). The design point step 9 must settle is where constraint-value admissibility runs once it is no longer whole-payload. `core` may not import `jcs` (O2-READINESS §2), so it is either inside `aat` over the `authorization_details` bytes or a new raw-bytes hook. That is a decision, not mechanical work |
| 10. One AAT entry per token (4n) | nothing new | — |
| 11. J.14.b, J.21.20, J.24.2 triage | nothing new | — |
| 12. `Verify` takes raw arguments | Q4 confirms the target: 6b checks the arguments "as written", and 7f checks `hta` "as written" | Medium, and mostly mechanical. One production caller (`proxy.Enforcer.Decide`, `enforce.go:156`, plus how `bind` builds `b.args`); the `Verify` and `VerifyReport` signatures; 30 test call sites (26 in `internal/aat/chain_test.go`, 4 in `derive_test.go`) |
| 13. `MaxDelegationDepth` >= 8 | confirmed by Appendix F ("MAX_DELEGATION_DEPTH is at least 8", line 3996) | — |
| 14. Report to the author | `compare_results.py` on tenuo `main` now prints "steps: N of M agreed denials at the expected step" itself. Run `main`'s copy (`f5948978`) for the report, or say which copy produced it. Warden is not listed in `ietf/vectors/INTEROP.md`, and the report can supply that | — |
| 15. §7.4 presentation object | nothing new | — |
| 16. `determinism/` | nothing new; R2 measured the 2 expected failures | — |
| 17. Citations -01 → -02 | they can now resolve against the vendored `.txt`. The citation rule in `docs/ref/README.md` moves to it at this step | — |

**Order.** Keep PLAN-02's. Its order already puts the smallest verifiable work
first within each group, and nothing here changes a dependency. If step 9 is to
start without waiting on G3d, which PLAN-02 already allows, its first commit can
be the narrowing alone. Its measurement is a new PERMIT test for FINDINGS-02 G3a
(inadmissible number in an unrecognized claim) with every vector still agreeing.

**PLAN-02 rows this assessment makes stale.** They were not edited, pending
review:

- "Draft text": the text is now vendored at
  `docs/ref/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt`, so cloning
  tenuo is no longer needed to read it.
- "Pinned": add that tenuo `main` at `f5948978` carries the same suite (checked
  2026-12-05).

## 5. Where -02 contradicts our own records

| record | what it says | what -02 says | disposition |
|---|---|---|---|
| ADR 0002, "What the change is" | admissibility over the **whole payload**, including unrecognized claims | §3.4: arguments and constraint values only; unrecognized claims MUST NOT cause rejection (lines 1084, 1131-1134) | Known: FINDINGS-02 G3a, PLAN-02 step 9 |
| ADR 0002, Context | "§5.2 requires the AAT payload to be canonicalized under RFC 8785" | -01 §5.2 is the **PoP** payload (NOTES #7, correction of 2026-09-01). -02 makes AAT payload JCS a **SHOULD** on issuers and derivers and forbids re-canonicalizing before verification (§3.5, lines 1193-1199) | Found in passing. Fix it in step 9's ADR revision |
| ADR 0002, Decision, reason 2, and the conformance sentence | "there is no -02 to select"; "-02 does not exist" | -02 is published | Superseded by PLAN-02's target. Revise in step 9 |
| O2-READINESS §1 site 6 and the Q4 note | `hta` can never carry an uncollapsed literal, so a check on it is vacuous | the PoP payload need not be JCS, and 7f checks `hta` as written (Appendix F, lines 4002-4003; step 7f) | Implemented by `08f7365`. O2-READINESS is history, and a line at its top marking it superseded by PLAN-02 and this file would stop it misleading |
| O2-READINESS §2 "Moves" and "What happens next" | `aat.Parse` over the whole payload is "the right site" | as in the first row | as in the first row |
| ADR 0001 on `"*"`; ARCHITECTURE's closed-world rules | -01 semantics | §3.3 defines `optional` and `"*"` | Known: PLAN-02 Phase 5 |

None of NOTES' entries is contradicted. -02 settles #7, #9, #11 and #12 the way
those entries asked.
