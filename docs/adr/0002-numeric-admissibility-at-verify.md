# ADR 0002 — Refusing inadmissible number literals at verify

Status: **Accepted** (warden design). As a change to
`draft-niyikiza-oauth-attenuating-agent-tokens`: the **finding is confirmed by
the draft author and the direction below is agreed for -02**; the normative text
is drafted in [`docs/O2-PROPOSED-TEXT.md`](../O2-PROPOSED-TEXT.md) and is not
yet published.
Date: 2026-09-05.
Supersedes: the disposition recorded in `docs/ref/NOTES.md` #7 — "refused at
mint, deliberately not at verify."
Spec under discussion: `draft-niyikiza-oauth-attenuating-agent-tokens-01`,
N. A. Niyikiza (Tenuo), 15 June 2026. All bare "§" references are to that draft.

---

## Context

§3.4 requires that "two independent implementations MUST produce identical
results when evaluating either predicate against the same inputs," and §5.2
requires the AAT payload to be canonicalized under RFC 8785. RFC 8785 §3.2.2.3
serializes numbers through the ECMAScript `Number::toString` algorithm, which is
IEEE 754 binary64. The draft never says what numeric model a constraint literal
is evaluated in.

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

`aat.Parse` runs `jcs.CheckNumbers` over the whole signed payload, after the
signature verifies and before the decode:

- **Whole payload**, not `authorization_details` alone. §3.4 requires
  unrecognized top-level claims to be ignored, so a profile may read a numeric
  claim this package does not know about; a narrower scan would leave a
  collapsed literal reachable through any of them. It costs one pass over bytes
  already in hand and covers `exp` and `iat` for free.
- **Before the decode**, because the decode destroys the evidence. Afterwards
  both members of a colliding pair are the same `float64` and a check applied to
  that value is constantly true. Admissibility is a property of the received
  text, and can only be evaluated there.
- **After signature verification**, on both paths that reach `Parse`
  (`chain.go`'s step-4 loop and `verifyRoot`), so this refuses literals in a
  token some issuer really signed, never in attacker bytes never anchored.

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

Verified: `aat.Parse` denies with ref `§3.4, RFC 8785 §3.2.2.3` at stage
`verify`. The adversarial corpus carries it as `jcs-ambiguous-constraint-literal`
and it was, until this ADR, a declared non-block.

The rejection is not narrow. **Any** inadmissible number token anywhere in the
payload denies the chain — including in `exp`, `iat`, or a claim warden does not
recognize. An issuer that writes `"exp":1e400` produces tokens warden will not
verify.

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

Reasons, in the order they decided it:

1. **A selector ships the gate off by default.** The deployments that would set
   it to -02 are the ones already reading this file. The ones that need it are
   the ones that will not. A security gate whose default is the unsafe reading
   is a gate that is documented, not deployed.
2. **There is no -02 to select.** The direction is agreed with the draft author
   and drafted in `docs/O2-PROPOSED-TEXT.md`; it is not published, and its text
   can still move. A `-draft-version=02` flag would name a document that does
   not exist and assert conformance to a moving target — a worse interop claim
   than a stated divergence from a fixed one.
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
part worth stating plainly rather than burying:

> **As published today, warden does not cleanly implement -01, and -02 does not
> exist.** It implements -01 with one deliberate, fail-closed, receive-side
> divergence on numeric admissibility, which anticipates a -02 direction agreed
> with the draft author but not yet published.

Anywhere warden appears in a draft's implementation status, that sentence is the
honest entry — not "implements -01". This ADR and the README line exist so the
claim is checkable by someone who did not write it.

## Consequences

- A conforming -01 issuer whose tokens carry inadmissible literals cannot
  interoperate with warden. The failure is a clear denial citing `§3.4, RFC 8785
  §3.2.2.3`, not a silent misreading, and the fix on the issuer's side is to
  carry the value as a string under `exact`, `one_of` or `not_one_of`, which
  warden accepts today.
- `range` has no string form. A value outside the admissible domain cannot be a
  range bound, because §4.5 compares bounds by ordering and the only ordering
  available over strings is lexicographic, under which `"9"` exceeds `"10"` and
  subsumption would widen authority. This is Branch A of
  `docs/O2-PROPOSED-TEXT.md` §1.6 and it is a real expressiveness loss, recorded
  here as accepted rather than solved.
- The numeric gates now stand on both sides of every comparison: constraint
  literals through `aat.Parse`, invocation arguments through `§7 step 7f`. Over
  two admissible operands the binary64 and exact-arithmetic models provably
  agree — an admissible literal round-trips through its shortest form, so
  equality of doubles is equality of literals, and binary64 is order-preserving.
  That agreement is a property of today's call graph, not a structural
  guarantee: a future numeric claim compared without passing one of these two
  gates would reopen the divergence.
- `determinism/numeric_model_test.go` stays red, and correctly so. It feeds
  entry bytes to `core.ParseCapabilities` directly, modelling two conforming
  readings of **-01**, which this change does not alter. Its 11 divergences are
  a statement about the specification, not about whether warden happens to gate
  its inputs. It goes green when -02 publishes and the test is rewritten against
  it, not before.
- One attribution wart is left standing: `1e400` in an AAT payload is refused by
  `jcs.Canonicalize` before `CheckNumbers` sees it, so it denies with the
  message `jcs: Infinity is not permitted in JSON (RFC 8785 §3.2.2.3)` and an
  empty `core.RefOf`. The denial is correct and the text cites the right clause;
  only the machine-readable ref is missing. Reordering the two calls in `Parse`
  would change which message a structurally malformed payload gets, so it is
  recorded rather than done.
