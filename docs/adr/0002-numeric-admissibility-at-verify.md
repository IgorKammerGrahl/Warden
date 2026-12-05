# ADR 0002 — Refusing inadmissible number literals at verify

Status: **Accepted** (warden design), **revised 2026-12-05** for the published
-02. The draft author confirmed the finding, and
`draft-niyikiza-oauth-attenuating-agent-tokens-02` (October 2026) adopts it:
its §3.4 makes admissible numbers part of constraint well-formedness, checked at
steps 3n and 4o, and scopes the rule to arguments and constraint values. The
proposal it grew from is [`docs/O2-PROPOSED-TEXT.md`](../O2-PROPOSED-TEXT.md).
Date: 2026-09-05; revised 2026-12-05 (PLAN-02 step 9, FINDINGS-02 G3).
Supersedes: the disposition recorded in `docs/ref/NOTES.md` #7 — "refused at
mint, deliberately not at verify."
Spec under discussion when written: `draft-niyikiza-oauth-attenuating-agent-tokens-01`,
N. A. Niyikiza (Tenuo), 15 June 2026. Bare "§" references are to that draft;
references to -02 say so.

---

## Revision, 2026-12-05

What -02 changed, and what changed here with it:

- **Scope.** As first decided, `aat.Parse` scanned the whole payload (see "What
  the change is" for the argument). Draft-02 §3.4 says "Arguments and
  constraint values MUST contain only admissible numbers", lists "every number
  in it is admissible" among the conditions for a well-formed constraint, and
  says "Enforcement points MUST ignore unrecognized top-level JWT claims; a
  token MUST NOT be rejected solely because it contains claims outside those
  defined in this specification." So the check now runs over the constraint
  maps only. `core.ParseCapabilities` runs `jcs.CheckNumbers` over the bytes of
  each top-level entry of the attenuating_agent_token entry's constraint maps,
  as signed and before the entry is decoded, and a failure denies at 3n (root)
  or 4o (derived). Numbers anywhere else in a token are not checked:
  FINDINGS-02 G3 (a)-(c) are PERMIT, and an entry of another type is not
  scanned (G4). The commit that narrowed it (`c67557d`) inventories what the
  whole-payload scan used to refuse and what refuses it now; no verdict changed
  outside G3.
- **The whole-payload argument** does not survive -02. It held that a profile
  may read a numeric claim this package does not know about. -02 makes such a
  claim the profile's business, admissibility included. Warden's one extension
  member, `invocation_constraints`, is refused outright at the stage-5 gate
  whatever it holds, so nothing in warden reads a number the check no longer
  covers.
- **Citation.** The Context below said "§5.2 requires the AAT payload to be
  canonicalized under RFC 8785". -01 §5.2 does not say that. It requires the
  **PoP** payload to be JCS-canonical, and step 7f compares `hta` with the
  invocation's arguments in JCS form. -02 drops the PoP requirement, and its
  §3.5 says only that issuers and derivers SHOULD serialize AAT payloads as JCS.
  The argument never depended on which payload: JCS, wherever it applies,
  writes every number through binary64. The Context now cites what -01 says.
- **-02 exists.** Decision reason 2 and the conformance sentence under
  "Decision" were written when it did not. They are kept as the record of why
  there was no selector. On `feat/draft-02`, which targets -02 only, this check
  is conformance, not a divergence.
- **`determinism/` is green.** PLAN-02 step 16 (`c01ad60`) rewrote it against
  -02. Each input on which the binary64 and exact models disagree is asserted
  to be refused at 3n/4o, and the controls must still agree.
- **`1e400` outside constraint values** is still refused, but by
  `jcs.Canonicalize` while claims or headers are parsed, not by this check.
  -02 gives no verdict there. Warden holds reading (i) of FINDINGS-02 G3d
  pending the author, under a characterization test.

## Context

§3.4 requires that "two independent implementations MUST produce identical
results when evaluating either predicate against the same inputs." §5.2 requires
the PoP payload to be canonicalized under RFC 8785, and step 7f compares the
arguments a PoP commits to with the invocation's in that form. RFC 8785
§3.2.2.3 serializes numbers through the ECMAScript `Number::toString`
algorithm, which is IEEE 754 binary64. The draft never says what numeric model
a constraint literal is evaluated in.

So `{"constraint_type":"exact","value":9007199254740993}` has two conforming
readings. An implementation that parses into binary64 holds it and
`9007199254740992` as the same constraint. One that parses exactly holds them as
two. Both are reading -01 correctly, and §3.4 says they must agree. On this
input they cannot.

The general form: a JSON number token is **inadmissible** when its RFC 8785
serialization denotes a value other than the one the token names, or when RFC
8785 prescribes no serialization for it at all. Four families of literal are
inadmissible and every one of them is reachable from a keyboard:

| literal | canonicalizes to | why |
|---|---|---|
| `9007199254740993` | `9007199254740992` | integer above 2^53 |
| `18446744073709551615` | `18446744073709552000` | integer above 2^53 |
| `0.1000000000000000055511151231257827021181583404541015625` | `0.1` | the double nearest 0.1, spelled out |
| `1e-400` | `0` | underflow; binary64 fails **open** |
| `1e400` | — | overflow to +Inf; §3.2.2.3 cannot write it |

Before this ADR, warden refused these where it issued (`aat.Mint`,
`aat.Deriver`) and where it bound invocation arguments (`§7 step 7f`), but not
where it verified a chain minted elsewhere. NOTES #7 argued that position
explicitly: a collapsed literal in a token that arrives from elsewhere is a
defect in that issuer's output, not an escalation against warden, and refusing
it at verify would deny a token another conforming implementation accepts.

That argument was wrong about the escalation. The token is signed by an issuer
warden anchors, so the literal is not attacker-controlled — but *the value it
authorizes is not determined by the token*. Whether the call carrying
`9007199254740992` is inside the grant depends on which numeric model the
verifier happens to have been written in. warden's answer is "permit," and
"permit" here is not the issuer's decision; it is an artifact of Go's
`encoding/json` decoding into `float64`. The token does not mean one thing. That
is the defect, and it is at the verifier, because the verifier is what turns a
literal into an authorization.

## What the change is

Since the revision: `core.ParseCapabilities` runs `jcs.CheckNumbers` over each
top-level constraint-map entry of the attenuating_agent_token entry, through a
literal-check parameter that `aat` sets and that panics when nil. It runs after
the signature verifies and before the entry is decoded, and a refusal is a
constraint error, 3n for the root and 4o for a derived token, with ref `§3.4,
RFC 8785 §3.2.2.3`:

- **Constraint values only.** Draft-02 §3.4 scopes admissibility to arguments
  and constraint values, and the arguments have their own gate (6b, 7f).
  *As first decided*, the scan covered the whole payload, because "§3.4
  requires unrecognized top-level claims to be ignored, so a profile may read
  a numeric claim this package does not know about; a narrower scan would
  leave a collapsed literal reachable through any of them". -02 answers that
  differently; see the Revision above.
- **Before the decode**, because the decode destroys the evidence. Afterwards
  both members of a colliding pair are the same `float64` and a check applied to
  that value is constantly true. Admissibility is a property of the received
  text, and can only be evaluated there. `json.RawMessage` carries each entry's
  bytes to the check verbatim; a test nests `9007199254740993` three levels
  down and requires the refusal to name it as written.
- **After signature verification**, on both paths that reach it (the root in
  step 3, each link in step 4), so this refuses literals in a token some issuer
  really signed, never in attacker bytes never anchored.

Two supporting changes went with it. `jcs.CheckNumbers` now reports the literal
with *no* canonical form (`1e400`) rather than deferring it to `Canonicalize`,
which matters at the invocation-argument gate where nothing canonicalizes
afterwards. And `core.decodeRange` now denies a non-numeric bound with a
citation instead of a bare unmarshal error, because the -02 direction tells
issuers to carry out-of-domain values as strings and a `range` is the one place
that escape does not exist.

## What this rejects that -01 permits

A chain warden now denies and a binary64 -01 implementation accepts:

```json
{"type":"attenuating_agent_token",
 "tools":{"echo":{"n":{"constraint_type":"exact","value":9007199254740993}}}}
```

Verified: denied at stage `verify`, step 3n as a root and 4o as a derived token,
with ref `§3.4, RFC 8785 §3.2.2.3`. The adversarial corpus carries it as
`jcs-ambiguous-constraint-literal`; until this ADR it was a declared non-block.
Vector J.8.9 of the -02 suite carries the same literal as a `range` bound in the
root, for a tool the invocation does not call, expects DENY at 3n, and agrees.

Since the revision, the rejection is as narrow as -02's rule. An inadmissible
number in `exp`, `iat`, an unrecognized claim, a header parameter or an entry
of another type no longer denies a chain by itself. An integer claim beyond
2^53 is held exactly and judged by that claim's own check. `1e400` anywhere is
still refused, by `jcs.Canonicalize` (FINDINGS-02 G3d, reading (i)), so an issuer
that writes `"exp":1e400` still produces tokens warden will not verify.

Three things bound the cost:

1. **It is receive-side only.** warden already refused these at `Mint` and at
   `Deriver`, so no token warden ever issued contains one. warden cannot have
   produced a token that a peer would now find warden rejecting.
2. **It is fail-closed.** warden denies where another implementation permits,
   never the reverse. The divergence can cost availability. It cannot grant
   authority.
3. **It does not touch ordinary tokens.** Every integer of magnitude ≤ 2^53 and
   every decimal whose shortest round-trip form is itself is admissible.
   Unix timestamps, depths, limits and counts are all far inside that. The
   literals this denies have to be written deliberately.

## Decision

**Option (b): unconditional, with one line in README.** Rejected: option (a),
the same check behind a draft-version selector defaulting to -01 behaviour.

Reasons, in the order they decided it (2026-09-05, before -02 was published):

1. **A selector ships the gate off by default.** The deployments that would set
   it to -02 are the ones already reading this file. The ones that need it are
   the ones that will not. A security gate whose default is the unsafe reading
   is a gate that is documented, not deployed.
2. **There is no -02 to select.** The direction is agreed with the draft author
   and drafted in `docs/O2-PROPOSED-TEXT.md`; it is not published, and its text
   can still move. A `-draft-version=02` flag would name a document that does
   not exist and assert conformance to a moving target — a worse interop claim
   than a stated divergence from a fixed one. *(Since October 2026 -02 is
   published and adopts the direction; `feat/draft-02` targets it alone.)*
3. **warden already carries unconditional fail-closed divergences from -01, with
   no selector for any of them.** The §7 step 7f refusal of an ambiguous
   *argument* — the other half of this very finding — is one. Rejecting a chain
   that carries `invocation_constraints` rather than ignoring it (ADR 0001 §5) is
   another. Refusing an empty constraint clause is a third. Adding a version
   selector for this divergence alone would say the codebase is
   version-parameterized, which it is not, and would leave the other three
   unconditional anyway.
4. **Two code paths through the trust boundary is the wrong thing to build**,
   and the -01 path is the one with the ambiguity in it. It would have to be
   tested, and the eval corpus would have to declare which mode it scores.

The cost of (b) is that warden's conformance claim gets longer, and that is the
part worth stating plainly rather than burying. As written on 2026-09-05:

> **As published today, warden does not cleanly implement -01, and -02 does not
> exist.** It implements -01 with one deliberate, fail-closed, receive-side
> divergence on numeric admissibility, which anticipates a -02 direction agreed
> with the draft author but not yet published.

Anywhere warden appears in a draft's implementation status, that sentence was
the honest entry for the -01 build, not "implements -01". Against -02 the check
is what the draft requires, and the divergence it describes goes away.

## Consequences

- A conforming -01 issuer whose tokens carry inadmissible constraint literals
  cannot interoperate with warden. The failure is a clear denial citing `§3.4,
  RFC 8785 §3.2.2.3`, not a silent misreading, and the fix on the issuer's side
  is to carry the value as a string under `exact`, `one_of` or `not_one_of`,
  which warden accepts today and -02 §3.4 prescribes ("Values that need more
  precision, such as large identifiers, are carried as strings").
- `range` has no string form. A value outside the admissible domain cannot be a
  range bound, because §4.5 compares bounds by ordering and the only ordering
  available over strings is lexicographic, under which `"9"` exceeds `"10"` and
  subsumption would widen authority. This is Branch A of
  `docs/O2-PROPOSED-TEXT.md` §1.6 and it is a real expressiveness loss, recorded
  here as accepted rather than solved. -02 keeps `range` numeric.
- The numeric gates stand on both sides of every comparison: constraint literals
  at 3n/4o, invocation arguments at 6b and `§7 step 7f`. Over two admissible
  operands the binary64 and exact-arithmetic models provably agree — an
  admissible literal round-trips through its shortest form, so equality of
  doubles is equality of literals, and binary64 is order-preserving. That
  agreement is a property of today's call graph, not a structural guarantee: a
  future numeric claim compared without passing one of these gates would reopen
  the divergence.
- Integer claims are not one of those gates' inputs, and -02 does not make them
  one. `iat`, `exp`, `del_depth` and `del_max_depth` decode exactly into Go
  integers. A comparison between two of them beyond 2^53 (a child `exp` of
  2^53 + 1 against a parent's 2^53, say) could come out differently in an
  implementation that holds them as doubles. Every such value is millions of
  years past any real timestamp, and no depth limit comes near it.
- `determinism/numeric_model_test.go` is green. When this ADR was written it
  stayed red on purpose, modelling two conforming readings of -01. PLAN-02 step
  16 rewrote it against -02: each of its diverging inputs is now an assertion
  that the verifier refuses a token carrying it at 3n/4o, and a mutation check
  shows those refusals come from the constraint-map check.
- One attribution wart is left standing: `1e400` in a constraint value is
  refused by `jcs.Canonicalize` while the claims are parsed, before the
  constraint maps are read. It denies at 3b (root) or 4b (derived) with ref
  `§7 step 3b` and the message `jcs: Infinity is not permitted in JSON (RFC
  8785 §3.2.2.3)`, not at 3n/4o. Under reading (i) of FINDINGS-02 G3d, which
  parses claims as I-JSON, that is the right step; under reading (ii) it would
  be 3n/4o. The verdict is DENY either way, and the author's answer decides
  the step.
