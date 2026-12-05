# Spec ambiguities found while implementing

Places where `draft-niyikiza-oauth-attenuating-agent-tokens-01` underdetermines
behaviour — that is, where two conformant implementations can disagree. Not a
bug list and not a divergence list: a divergence from the draft gets an ADR;
this file records where the draft does not say enough to diverge *from*.

Written while building [warden](../../README.md), an independent Go
implementation of the draft. Every entry came out of an implementation decision
that had to be made and could not be made from the text — several of them out of
running the result against real MCP servers driven by a real client, which is
where the last two came from. Section citations resolve against
[the vendored draft](draft-niyikiza-oauth-attenuating-agent-tokens-01.txt),
never against a quotation.

**Each entry is structured the same way:** what the text says, what it leaves
open, what warden does and why, and whether it is worth raising. "What warden
does" is a choice made under the ambiguity, not a reading of the draft, and it
is labelled as one wherever the two could be confused.

**Each entry carries a status**, which qualifies the evidence behind it and
nothing else:

| status | means |
|---|---|
| **resolved in draft-02** | the published -02 settles it. The status line quotes [the vendored -02](draft-niyikiza-oauth-attenuating-agent-tokens-02.txt) and says what warden does now; the rest of the entry is the draft-01 record |
| **accepted by the draft author** | reported, and the author has said it will be addressed in -02 |
| **reported** | raised with the author; no disposition yet |
| **open observation** | not reported. Found while implementing, written up, not sent to anyone |
| **our own record** | not a spec question at all — a note on what warden's own claims rest on. The two of these are separated out below under *Notes on the evidence base* |

An open observation is the weakest kind of entry in this file: one implementer's
reading, unreviewed. Several are marked "worth raising: low priority" or
"marginally" in their own text, and that assessment is the entry's, not a
solicitation.

---

## 1. "a UUID" is undefined for the `jti` lowercase rule

**Status: open observation.**

**Where.** §3.2 Table 1, `jti`: REQUIRED, and "if it is a UUID it MUST be the
lowercase hyphenated form of RFC 9562". UUIDv7 is a SHOULD, not a MUST, so a
`jti` that is not a UUID at all is explicitly permitted.

**What is open.** The draft never says what makes a `jti` "a UUID". The rule is
conditional on a predicate it does not define. Candidates an implementer will
reach for, in increasing strictness:

1. 36 characters, hyphens at 8/13/18/23, hex elsewhere — case-insensitive.
2. The above, plus a valid RFC 9562 version nibble (1–8) at position 14.
3. The above, plus a valid variant (`8`/`9`/`a`/`b`) at position 19.

They disagree on real inputs. `0195...-Bf3A-...` in uppercase is rejected under
all three. But a 36-character hex-and-hyphen string with version nibble `0` or
`f` — `00000000-0000-0000-0000-000000000000`, the nil UUID, or a random hex
identifier that happens to be shaped like one — is "a UUID" under reading 1 and
is not under readings 2 and 3. An issuer using reading 2 may mint such a `jti`
in uppercase, believing the rule does not apply; a verifier using reading 1
denies the token. Both are conformant.

The consequence is not cosmetic. `jti` is the replay-cache key (§7 step 2c,
§8.4), so a disagreement about case normalization is a disagreement about
whether two presentations are the same token.

**What warden does.** Reading 1, the loosest predicate, in
`checkUUIDCase`/`looksLikeUUID` (`internal/aat/token.go`). Rationale: it makes
the MUST apply to the largest set of inputs, so warden rejects a superset of
what stricter readings reject and never accepts a token another implementation
would deny on this rule. Version and variant nibbles are deliberately not
inspected — validating them would *narrow* the rule.

**Worth raising.** Yes, and cheap to fix in the draft: one sentence pinning the
predicate, or dropping the conditional entirely in favour of "MUST be lowercase
if it matches the RFC 9562 textual format".

---

## 2. An empty `constraints` array is only forbidden for a derived `any`

**Status: open observation.**

**Where.** §4.5, the `any` bullet: "The derived `any` MUST contain at least one
clause." §3.4 Table 2 says only that `all` and `any` carry `constraints
(array)`.

**What is open.** Three of the four positions are unlegislated: a *parent*
`any` with `constraints: []`, and `all` with `constraints: []` in either
position. They are not degenerate curiosities — they have opposite meanings.
An empty `all` is a vacuous conjunction and accepts **every** value, so it is a
`wildcard` spelled obscurely. An empty `any` is a vacuous disjunction and
accepts **no** value, so it is an unsatisfiable constraint that makes the tool
call it guards permanently undeniable-by-omission.

They disagree on real inputs. An issuer emitting `{"constraint_type":"all",
"constraints":[]}` for "no restrictions configured" — a natural thing for a
policy compiler to produce from an empty rule list — is emitting a wildcard.
An implementation that rejects the token and one that treats it as a wildcard
are both conformant, and the difference is the difference between denial and
unrestricted access to that argument. Worse, a parent `any: []` accepts
nothing, so *every* derived constraint vacuously satisfies I4 against it; an
implementation that permits it has a chain link where subsumption is
meaningless.

**What warden does.** Rejects `constraints: []` at parse time for both `all`
and `any`, in either position (`decodeClauses`, `internal/core/constraint.go`).
Rationale: the one thing the draft *does* say is a MUST NOT, and neither empty
form expresses an intent that cannot be written unambiguously — `wildcard` for
the first, omitting the capability entirely for the second. Rejecting is
fail-closed and costs an issuer nothing. It does mean warden denies a token
another conformant implementation accepts, which is an interop risk, not a
security one.

**Worth raising.** Yes. One sentence generalising the existing MUST to both
composite types and both positions would close it.

---

## 3. Unrecognized *members* inside a constraint object are unlegislated

**Status: resolved in draft-02.** -02 §3.4 makes it a well-formedness rule. A
constraint is well-formed when "it has no members other than constraint_type,
optional, and the members its type defines (the table above, or the type's
registration for an extension type)", and "Enforcement points MUST reject a
token containing a constraint that is not well-formed (Section 8, steps 3n and
4o)". That is the deny reading, which warden already took under -01. Vector
J.21.12 (a `range` with an undefined member) pins it at 3n, and warden agrees
on both verdict and step. What follows is the draft-01 record.

**Where.** §3.4: "Enforcement points MUST deny authorization if they encounter
a `constraint_type` they do not recognize (fail-closed behavior)", immediately
followed by "Enforcement points MUST ignore unrecognized top-level JWT claims".

**What is open.** The draft legislates unknown constraint *types* (deny) and
unknown *top-level claims* (ignore), and says nothing about an unknown member
inside a recognized constraint object — `{"constraint_type": "range", "min": 0,
"step": 2}`. Reading it by analogy to the top-level claim rule gives "ignore
`step`". Reading it by analogy to the fail-closed rule one sentence earlier
gives "deny".

They disagree on a real input, and the disagreement is not symmetric in risk.
Every unrecognized member an implementation ignores is a restriction the issuer
wrote and the enforcement point did not apply — which is exactly the failure
§3.5.2 spells out for unrecognized extension types: "Silently omitting that
check would violate the attenuation guarantee." The top-level-claim analogy
would licence exactly that omission inside `authorization_details`, where the
fail-closed rule is explicitly in force.

**What warden does.** Rejects any member a core type does not define, per §3.4
Table 2 (`parseConstraint`, `internal/core/constraint.go`). The §3.5.2 argument
is the deciding one: a constraint object is the place where an ignored member
is a dropped restriction.

**Worth raising.** Yes. The fail-closed sentence is about `constraint_type`
specifically; it should also say what to do with members.

---

## 4. A `range` whose bounds cross is not addressed

**Status: resolved in draft-02.** -02 §3.4 makes it a well-formedness rule: a
constraint is well-formed only if, "in a range, min and max are numbers, min is
not greater than max", and "Enforcement points MUST reject a token containing a
constraint that is not well-formed (Section 8, steps 3n and 4o)". Crossed bounds
are therefore refused, not accepted as an empty range. That is the opposite of
what warden did under -01, and warden has refused them at 3n and 4o since Phase
3 step 4 of the migration (docs/PLAN-02.md, `05ae18a`). Vector J.8.6 pins it,
and warden agrees on both verdict and step. -02 still allows one kind of empty
range: equal bounds with an exclusive flag. For that case the §4.5 point in the
second paragraph below stands as -01 left it, because -02's §4.5 `range` rule
has the same wording as -01's. What follows is the draft-01 record.

**Where.** §3.4 Table 2, `range`: "Argument MUST be a number satisfying the
specified bounds. Both bounds are optional."

**What is open.** `{"constraint_type": "range", "min": 10, "max": 5}` satisfies
every stated requirement — both members are numbers — and denotes the empty
interval. One implementation rejects it as malformed at parse; another accepts
it as a constraint that no argument satisfies. Both are conformant.

The disagreement is visible in §4.5 too. An empty parent range is subsumed by
everything semantically (nothing satisfies it, so the implication holds
vacuously), but warden's bound comparison will reject most derived ranges
against it — conservative, and permitted by §3.5.1 property 2, but a second
implementation doing the semantic thing would accept a chain warden denies.

**What warden does.** Accepts it and lets `check` reject every argument. The
draft states no well-formedness rule relating the two bounds, and inventing one
would reject a token another implementation accepts for no security gain — an
empty range is already the most restrictive constraint expressible.

**Worth raising.** Low priority. It is a corner an issuer reaches only by
mistake, and both readings are safe. One sentence would still settle it.

## 5. §4.5 declares no rule for pairs that are plausibly sound attenuations

**Status: open observation.**

**What the draft says.** §4.5 gives a subsumption rule per (derived, parent)
type pair: three rules for a derived `exact`, seven same-type rules, the
wildcard row, and one explicit prohibition ({`one_of`, `not_one_of`}). §3.5.1
property 2 makes everything else default-deny: an undeclared pair is not
subsumption, so the derivation is rejected.

**What it leaves open.** Whether the undeclared pairs are undeclared because
they are unsound, or only because nobody wrote them down. The draft does not
say, and the two are not distinguishable from the text.

`TestCompletenessProbe` measures the gap. Over 200,000 rapid checks it searched
for a *witness* behind every `Subsumes` false — a value the derived constraint
accepts and the parent rejects, which proves the rejection was right. Of the
151,286 rejections that came from default-deny rather than from a declared
rule, **46,071 (30.5%) had no witness**. Some of that is the sampled value
space being too small to contain one, but the shape of the residue is
suggestive: a derived `exact` under a parent `not_one_of` that does not exclude
its value, an array-valued `exact` under a parent `subset` that allows its
elements, an `all` whose every clause narrows a single-typed parent. Each is a
real attenuation by the plain meaning of §3.4, and each is denied.

**What warden does.** Denies them, exactly as written. Default-deny is the
safe direction — §3.5.1 property 2 constrains only false positives, and
warden's `permitted` matrix is an allowlist for that reason. The cost is
interop: an issuer that mints a semantically attenuating derivation across an
undeclared pair produces a chain warden rejects, and a more liberal
implementation might not.

**Worth raising.** Yes, as an observation rather than a defect report. The
question for the WG is whether §4.5's table is meant to be exhaustive — in
which case a sentence saying so would close it — or whether the missing pairs
are an oversight to be filled in. Either answer is implementable; the silence
is what costs.

## 6. §7 never states that prefix presentation is safe, and it is safe only by PoP

**Status: open observation.**

**What the draft says.** §7 verifies the chain it is given. Step 3c requires the
root's `del_depth` to be 0, step 4d requires each child to increment it by
exactly one, and step 5 then checks `len(chain) == leaf.del_depth + 1` — a check
the draft itself labels "(Defense in depth)", and which the two preceding rules
have already made unreachable.

**What it leaves open.** The consequence. **Any prefix of a valid chain is
itself a valid chain under §7.** An intermediate holder can present the chain
truncated at its own token and be authorized for that prefix-leaf's capability
set — which is *wider* than the real leaf's, since every link attenuates. The
draft never says this, and never says why it is acceptable.

It is acceptable, and the reason is a single mechanism: step 7b requires a PoP
signed under the presented leaf's `cnf.jwk`. Only the holder of that key can
produce one, and that holder legitimately held that authority — presenting the
prefix grants it nothing it did not already have. The property is sound.

What is missing is that the draft relies on this without noting the reliance.
Compare §4.6, where `par_hash` exists *precisely because* a signature plus I1 do
not bind a child to a unique parent instance — the draft identifies the gap and
adds a redundant binding to close it. Here the same class of reasoning applies
and no second mechanism appears: authority containment across prefixes rests
entirely on PoP, with nothing behind it. A conformant implementation that added
a PoP-less "verify the chain only" mode — for an audit tool, a dry-run
endpoint, a debugging CLI — would silently lose the property, and §7 gives its
author no reason to suspect that mode is different in kind.

**What warden does.** Accepts prefixes, because §7 says to.
`TestChainPrefixIsItselfAValidChain` asserts the acceptance rather than leaving
it as an untested emergent behaviour, and records the reasoning above at the
call site. `Verifier.Verify` takes the PoP as a required argument, not an
optional one: there is no code path through it that authorizes without step 7.

**Worth raising.** Yes. One sentence in §7 or §8 — "note that any prefix of a
valid chain is a valid chain; containment of the wider prefix authority depends
on the §5.3 proof of possession" — costs the draft nothing and closes the trap
for the implementer who is about to write the dry-run mode.

**M4:** prefix presentation belongs in the adversarial corpus, alongside the
I1–I6 violations. The attacker case is not the legitimate holder truncating
their own chain; it is a holder who has obtained a *downstream* token's chain
and truncates it to a prefix whose PoP key they control, and the test asserts
that only the PoP stops them.

## 7. RFC 8785 collapses integers a tool can still act on, and §7 step 7f inherits it

**Status: resolved in draft-02.** -02 §3.4 defines the rule: "A JSON number
is admissible when the JCS serialization of its double-precision value denotes
the same mathematical value as the input number", "Arguments and constraint
values MUST contain only admissible numbers", and "A parser or protocol binding
MUST preserve the exact mathematical value until this check is complete". §8
applies it to constraint values through well-formedness (steps 3n and 4o), to
"every number in args, as written in the invocation" (6b), and to "every number
in pop_jwt.hta, as written in the PoP JWT" (7f). Of the two fixes offered under
"Worth raising" below, -02 takes the first family, and enforcement points are
not asked to forward the canonical form. Values that need more precision "are
carried as strings", and a `range` bound must be an admissible number, so there
is no string form of `range`. warden denies at all three steps (vectors J.8.7,
J.8.9, J.8.14, J.20.17 and J.8.20). It is still stricter than -02 in one
respect: it checks the whole payload, unrecognized claims included, and that
check is narrowed in Phase 3 step 9 of the migration (docs/PLAN-02.md;
FINDINGS-02 G3). The answers to the four questions put to the author are in
docs/O2-MIGRATION.md §3. What follows is the draft-01 record.

**What the draft says.** §5.2 defines `hta` as the invocation's argument map and
§7 step 7f binds the invocation to the PoP by comparing canonical forms:
canonicalize the presented arguments per RFC 8785 and compare against the
canonicalization of `pop_jwt.hta`. §3.3 checks constraints against the same
argument values. Nothing anywhere restricts what a JSON number may be.

**What it leaves open.** RFC 8785 §3.2.2.3 serializes numbers through ES6
`Number::toString`, i.e. through IEEE 754 binary64. Every JSON number outside
binary64's exactly-representable range therefore has a canonical form that is
not its own value, and — the part that matters — **two distinct numbers can
share one canonical form.** `9007199254740993` and `9007199254740992` are both
`9007199254740992` canonically. So are `1e400` and `2e400`, as `null`.

Step 7f cannot tell them apart. A PoP that committed to one matches an
invocation carrying the other, and it matches *correctly* by the letter of the
step: the two canonical forms are equal, because canonicalization is where the
distinction was lost. The same collapse reaches §3.3: a `range` or an `exact`
over such a value is checked against a number the client did not send.

Whether that is exploitable depends on something outside the draft — what the
enforcement point forwards. An enforcement point that reconstructs the request
from the canonical bytes is safe, because then the value the tool executes is
the value that was checked. A proxy that relays the client's original bytes,
which is what transparency requires and what warden does, is not: the upstream
server parses `9007199254740993` with whatever precision it has, and acts on a
value no PoP committed to and no constraint ever saw. The draft describes an
enforcement point without saying which of the two it is, so both readings are
conformant and only one of them is safe.

This is not an artifact of any one language's JSON decoder. Go's
`encoding/json` decodes numbers into `float64` and loses the same information,
but that loss is invisible to step 7f — both sides of the comparison pass
through the same transform and agree, which we confirmed byte-for-byte
(`TestCanonicalizeIsUnchangedByAGoValueRoundTrip`, over ±2^53, 1e21, 5e-324 and
30-digit integers). The gap is in the canonicalization the draft normatively
requires, and an implementation that never touches a float has it too.

**What warden does.** Rejects, at bind, before any signature work, citing §7
step 7f: `jcs.CheckNumbers` re-serializes each number literal through binary64
and denies the call when the result is not numerically equal to what arrived.
`TestBindDeniesAmbiguousNumbers` pins it.

Deliberately **not** folded into `jcs.Canonicalize`. That function's contract is
RFC 8785's own test vectors — the property M0a exists to establish — and a
canonicalizer that refuses inputs the RFC canonicalizes is no longer the thing
the vectors validate. Keeping the check separate is also what keeps a future
interop failure attributable: a mismatch against another AAT implementation is
then a disagreement about the protocol, not about a policy we baked into a
primitive.

**Addendum, M3.** The same collapse applies to constraint *literals*, not only
to invocation arguments, and warden is now the party producing them. §6 mints a
child token whose `authorization_details` carries §3.4 constraint objects, and
warden canonicalizes an AAT payload before signing it — warden's own choice, not
the draft's, which requires JCS only of the PoP payload (§5.2). So a `range`
bound of `9007199254740993` would leave warden signed as `9007199254740992`. The
token then constrains something its issuer did not ask for, and no holder or
enforcement point downstream can tell, because the number they receive is the
only one that was ever signed. `Deriver.Derive` runs `jcs.CheckNumbers` over the
capability entry before signing and refuses;
`TestDeriveRefusesAmbiguousConstraintNumbers` pins it.

The draft-level defect does not depend on that choice, and is broader than it.
§3.4 requires of the core constraint types that "two independent implementations
MUST produce identical results when evaluating either predicate against the same
inputs." A constraint literal outside binary64's exactly-representable range
defeats that sentence with no canonicalization anywhere in the picture. An
implementation that parses JSON numbers into binary64 — the numeric model RFC
8785 makes interoperable, and the one step 7f's own note about `1.0` versus `1`
already assumes — holds `exact: 9007199254740993` and `exact: 9007199254740992`
as the same constraint; an implementation that parses exactly holds them as two.
They disagree on the check predicate for one argument value, and on §4.5's
`range` subsumption for one pair of bounds. Neither is non-conforming, because
-01 never says which numeric model the predicates are evaluated in. That is the
hook for the constraint half of this entry: unlike the argument half, it needs
no canonicalization, no forwarding choice and no proxy behaviour to bite.

Refused at mint, deliberately not at verify. A collapsed literal in a token that
arrives from elsewhere is a defect in that issuer's output, not an escalation —
warden already refuses ambiguous arguments at bind, so nothing can exploit the
collision from the invocation side. Adding a verify-time rejection would deny
tokens another conforming implementation considers valid, which is an interop
divergence and would need an ADR rather than a commit.

**Correction, 2026-09-01.** The addendum above originally read "an AAT payload is
JCS-canonicalized before it is signed (§3.1)". §3.1 does not say that, and
nothing else in -01 does: the only JCS requirement in the draft is §5.2's, on the
PoP JWT payload, together with the comparison in §7 step 7f. AAT payload
canonicalization is warden's own choice. The observation stands — a collapsed
constraint literal is unrecoverable once signed, and warden's mint path is what
made that concrete — but the draft-level argument is §3.4's determinism
requirement, given above, and it holds against an implementation that
canonicalizes nothing. The version of this entry sent to the author carries the
wrong citation. `docs/O2-PROPOSED-TEXT.md` argues from §3.4 throughout.

**Worth raising.** Yes, and this is the strongest of these entries. The fix in
the draft is one sentence in §5.2 or §7 — either "arguments MUST NOT contain
numbers outside the range exactly representable per RFC 8785 §3.2.2.3" or
"enforcement points MUST forward the canonical form" — and without it, argument
binding is exact for every value except the ones an attacker would choose.

## 8. Audience binding is delegated to deployment policy, so the default is unspecified

**Status: open observation.**

**What the draft says.** `aat_aud` is OPTIONAL (§5.2). §5.3 item 3 and §7 step
7d both condition it identically: "when deployment policy requires PoP audience
binding". §8.5 adds a SHOULD for deployments with multiple enforcement points,
and states the consequence of going without — a PoP captured at one enforcement
point is replayable at another that accepts the same chain, tool and arguments
inside the timestamp window.

**What it leaves open.** What an enforcement point does when its deployment
policy says nothing. The draft delegates rather than underspecifies, which is a
reasonable thing for a protocol to do; the effect on interop is the same as an
ambiguity, because the delegation has no default. One implementation requires
`aat_aud` always and rejects every PoP that omits it; another ignores the claim
entirely; both are conformant, and a client that works against one fails against
the other for reasons neither's error message will explain.

**What warden does.** `-audience` is the deployment policy, made explicit:
set it and `aat_aud` is required and must match; leave it unset and the claim is
not consulted. This is a **choice**, not a reading — the draft permits the
opposite default and warden is not entitled to claim otherwise. The asymmetry is
deliberate in one direction only: a proxy that required an audience nobody
configured would deny every call at startup, and a fail-closed default that is
guaranteed to fail is a broken default rather than a safe one. The safety is
moved to where §8.5 puts the risk — an operator running more than one
enforcement point over one chain population needs the flag, and that is stated
in the flag's own help text rather than left to be discovered.

**Worth raising.** Marginally. A sentence naming the default for deployments
that have not decided would help, but the draft's position is defensible and the
cost here is configuration, not correctness.

## 9. §8.5's replay MUST is conditioned on a fact the protocol never carries

**Status: resolved in draft-02.** -02 §7.3 keeps the MUST for tools with
side effects and settles who knows which tools those are: "The enforcement
point determines which of its tools have side effects; tokens do not carry
this." Step 7i is the check-and-record. warden tracks the PoP `jti` for every
tool, in memory and per instance, since Phase 3 step 6 of the migration
(docs/PLAN-02.md), so the classification never has to be made. What follows
is the draft-01 record.

**What the draft says.** §8.5 is unusually direct. The timestamp window gives
"probabilistic replay resistance and is appropriate only for idempotent,
read-only tool invocations where duplicate execution is harmless." For
invocations that are irreversible or have significant side effects, enforcement
points "MUST implement stateful jti tracking for PoP JWTs and MUST NOT rely
solely on the timestamp window." §7 step 7g specifies only the window.

**What it leaves open.** How an enforcement point learns which invocations those
are. Nothing in an AAT chain, a PoP, or the invocation says whether a tool
writes; the capability names a tool and constrains its arguments, and §3.3's
vocabulary has no notion of a side effect. So the MUST is conditioned on a
classification the protocol provides no way to obtain, and an enforcement point
fronting tools it did not author — which is warden's entire premise, and MCP's —
cannot even apply it selectively the way the text directs. It can track every
`jti`, track none, or take the classification from somewhere outside the
protocol. §8.5's closing paragraph then declines to define the storage backend
or the consistency model, which is fair for a protocol document but means the
one mechanism the draft mandates is also the one it specifies least.

**What warden does.** §7 step 7g only: the PoP's `iat` is checked against the
clock tolerance window, and nothing is remembered between requests. Replay
resistance is therefore probabilistic, bounded by roughly twice the skew, and
warden does not currently satisfy §8.5's MUST for side-effecting tools. Stated
plainly rather than left to be inferred from an absence.

Deferred to M3 as two separate pieces, because they are two problems: the
per-tool irreversibility configuration (operator-supplied, since the protocol
cannot carry it) and the replay state itself. The second is the same class of
problem as the `dev.warden/budget` counters — a key, a location, a loss policy,
and a consistency requirement that depends on deployment topology — and there
are four unresolved ADR 0001 issues about exactly that class. Adding a second
state store before the first one is settled doubles the debt for no gain in
conformance.

**Worth raising.** Yes, as a question rather than a defect: how is an
enforcement point that did not author its tools meant to obtain the
irreversibility classification §8.5's MUST depends on? If the answer is "out of
band, by configuration", the draft should say so, because the current text reads
as though the enforcement point already knows.

## 10. §8.9 asks for trust anchor rotation without downtime and offers nothing to build it with

**Status: open observation.**

**What the draft says.** §8.9 puts per-token revocation outside the
specification: "The offline delegation model trades per-token revocation
granularity for verifiability without authorization server availability. This
tradeoff is inherent in the verification model." What it offers instead is two
things. Short lifetimes — "Deployments SHOULD use short token lifetimes to bound
exposure after key compromise, token theft, or scope misconfiguration" — and
anchor rotation: "Root trust anchor rotation (replacing the trust anchor signing
key and re-issuing root tokens) is the appropriate response to a root key
compromise. Enforcement points SHOULD support configurable trust anchor sets to
enable rotation without downtime." §8.3 states the broader form of the same
thing and is equally explicit that "the specific mechanism for root key
revocation, including revocation list formats, distribution protocols, and
enforcement point update procedures, is outside the scope of this
specification."

**What it leaves open.** The gap between the two halves of that last SHOULD.
"Configurable trust anchor sets" is satisfied by a list on disk. "Without
downtime" is not: it requires the anchor set to change while the enforcement
point is running and deciding, which is a live mutation of the trust root in
front of the authorization decision. The draft asks for that in a SHOULD and
then declines to specify any of it — no signal, no transport, no ordering
guarantee about in-flight requests, and no statement of what a verification
concurrent with a rotation is entitled to observe. An implementation left to
invent those answers is inventing revocation semantics, which is precisely what
§8.3 and §8.9 say is out of scope.

**What warden does.** The half that is specified. `-max-token-lifetime`
(default 90 days, §4.4's RECOMMENDED upper bound) is a flag rather than a
constant, because §8.9 makes it the only mitigation that exists for a stolen
leaf; `-trust-anchors` already takes a set rather than a single key, so a
rotation is a file edit. Applying that edit requires a restart. warden does not
satisfy "without downtime" and does not claim to.

Deliberately not built in M3. A SIGHUP reload is perhaps twenty lines, and the
twenty lines are not the problem: swapping the trust root underneath a running
verifier is a concurrency and failure-mode design (what happens to a chain
mid-verification, whether a failed reload keeps the old set or denies
everything, whether an operator can tell which set decided a given record) that
belongs in its own pass with its own ADR. Shipping it as a side item of a
delegation milestone would put the least-reviewed code in the tree directly in
front of the authorization decision.

Lineage-scoped cascading revocation — the thing that would actually make a
delegation chain revocable — is named in §8.9 as future work: "A companion
document may define lineage-scoped cascading revocation." warden will not invent
it. Anything warden built here would be a private protocol wearing the draft's
vocabulary, and the ROADMAP promise of "revoking the root lineage kills B's and
C's mid-run" was written before that sentence was read; it has been corrected.

**Worth raising.** Yes, narrowly: §8.9's "without downtime" is an unimplementable
SHOULD as written. Either the draft should describe the minimum an enforcement
point must guarantee during a rotation — most usefully, that a chain accepted at
step 3 is decided against the anchor set it was accepted under — or it should
soften to a MAY and leave the whole mechanism to the companion document, which
is where the rest of revocation already lives.

---

## 11. §3.3 defers optional arguments to extension types that cannot express them

**Status: resolved in draft-02.** -02 §3.3: "A top-level entry in a
constraint map MAY carry the member `optional` with the boolean value
`true`", with the reserved `"*"` key for unnamed arguments and §4.5's key
rules for how both attenuate. warden implements them since Phase 3 step 7 of
the migration (docs/PLAN-02.md). What follows is the draft-01 record.

**Where.** §3.3 closed-world mode, §7 step 6b, and the extension constraint
type registry in §3.5 / §10.3.

**What the text says.** §3.3 is not vague here, and this note is not about
ambiguity. It states the rule and defends it: "A constrained argument that is
absent from the invocation MUST also be rejected... This is a security
property, not a configuration option." It then acknowledges the consequence by
name — "There is no 'optional constraint' mechanism" — and defers: "Optional
constrained arguments are outside the core constraint model; profiles or
extension constraint types that require such behavior must define it
explicitly." §7 step 6b implements both halves without exception: an argument
in `args` but not in the constraint map is denied, and an argument in the
constraint map but not in `args` is denied.

**What is open.** The deferral names two escape routes and neither one exists.

*Extension constraint types cannot reach this.* §3.5.2 defines an extension
type as a check predicate "evaluated against an argument value at invocation
time", and §3.4 step 3 evaluates it "against the presented argument value".
The §10.3.2 registration template asks for additional members, a check
predicate over a value, a subsumes procedure, cross-type pairs, and security
considerations. Nothing in that template is reached when the argument is
absent: step 6b denies before any predicate runs, and it branches on presence
in the constraint map, not on the constraint's type. A registered type named
`optional_wildcard` would be denied for absence exactly as `wildcard` is. So
the sentence pointing implementers at extension constraint types points at a
mechanism that is structurally incapable of the behavior, and the draft
supplies a worked extension example (§3.5.3, `path_containment`) that does not
exhibit the problem, which makes the deferral look more actionable than it is.

*The remaining route is a profile, and §3.3's own guidance for it is wrong.*
"Issuers who wish to permit an argument to be omitted MUST NOT include a
constraint for it in the constraint map." Omitting an argument from the map
does not permit the invocation to omit it — it forbids the invocation to
*carry* it, by the closed-world rule three sentences earlier. The sentence
conflates omission from the constraint map with omittability from the
invocation, and they are opposites. The next sentence, "To authorize an
argument without restricting its value, use a wildcard constraint", reads as
the remedy but makes the argument mandatory, since step 6b exempts no type.
Between the two, an argument a tool treats as optional has three possible
policies and all three deny one of its two legal call shapes: absent from the
map denies the call that carries it; `wildcard` in the map denies the call that
omits it; a real constraint in the map denies the call that omits it. So a
profile author is not merely unassisted — the guidance they would follow is
inverted, and only §7 step 6b reveals it.

**Why it matters more than it reads.** §3.3 frames the cost as losing the
ability to constrain one argument. The actual cost is losing the tool: a single
capability cannot admit both call shapes, so a tool with an optional argument
is unusable through an enforcement point unless every caller happens to agree
on one shape. That is not a corner. Against
`@modelcontextprotocol/server-filesystem` 2026.7.10, driven by a real MCP
client and enforced with a capability minted from that very workload with the
intent of permitting it, 37 of 72 `tools/call` invocations were denied by this
rule alone — 24 for an absent `tail`, 13 for an absent `head`. Constraining a
line limit is ordinary operator hygiene. Both directions were confirmed against
the same server: with a capability naming only `path`, `read_text_file(path)`
is permitted and `read_text_file(path, head)` is denied; add `head` and `tail`
and the first is denied instead.

There is an attenuation consequence too. §4.5 presents constraint narrowing as
restriction, and for a mandatory argument it is. For an optional one, adding a
constraint does not shrink the permitted value set — it changes the required
invocation shape, and breaks callers that were conformant by omission. A
delegator narrowing a child's authority has no way to learn that from §4.5.

**What warden does.** Implements §3.3 and §7 step 6b as written, both halves,
with no exemption for `wildcard`, and denies. It does not treat an absent
argument as vacuously satisfied: that would silence the first half and make
every constraint evadable by omission, which is the attack the closed world
exists to stop, and §3.3 is explicit that it is not a configuration option. The
denials above were recorded, not engineered away. The audit trace distinguishes
the two halves in words — `constrained argument "tail" is absent from the
invocation` against `argument "head" is not named in the constraint map` — so
an operator can tell a policy-expressivity problem from a bad token without
reading the enforcement code.

**Worth raising.** Yes, in two parts, and the first is cheap. §3.3's
"Issuers who wish to permit an argument to be omitted MUST NOT include a
constraint for it" is incorrect as written and should be struck or corrected;
it is the one sentence in the section that a reader will act on. Second, the
deferral to "profiles or extension constraint types" should drop the extension
half, because the registry cannot carry it, and should say what a profile is
permitted to override — step 6b's presence rule is the only lever, and a
profile that moves it is changing the verification algorithm, not adding a
type. If the working group would rather keep this in the core, the smallest
change that preserves the security property is a `required` marker on the
constraint map entry, defaulting to true: absence then denies exactly as it
does today unless the issuer has said otherwise, and the closed world still
rejects arguments the map never named, which is the half that carries the
value.

## 12. §4.5's one-to-one clause assignment for `all` is stricter than soundness needs, and the draft's own repository does not implement it

**Status: resolved in draft-02.** -02 §4.5 says "A single derived clause MAY
satisfy more than one parent clause", gives the existence check this note
argued for as `check_all_subsumption`, and makes the same containment
argument and the same `all([wildcard, wildcard])` to `all([exact(5)])`
example. Vectors J.15.3 and J.15.4 pin it. warden follows -02 since Phase 3
step 8 of the migration (docs/PLAN-02.md): `allSubsumes` is the existence
check, and the two `interop/` rows below now agree with tenuo. What follows
is the draft-01 record.

**What the draft says.** §4.5, in the `all` row (draft-01 lines 1606-1613):

> Clause matching for `all` is subsumption-based: for each clause C_p in the
> parent array, the enforcement point MUST find at least one clause C_d in the
> derived array such that C_d subsumes C_p per this section. **Each parent
> clause MUST be matched to a distinct derived clause (one-to-one assignment);
> a single derived clause MUST NOT be used to satisfy more than one parent
> clause.** If any parent clause cannot be matched, the check MUST fail.
> Unmatched additional clauses in the derived array are permitted.

The pseudocode that follows carries a `used` set and backtracks. The prose
around it explains why *backtracking* is needed — a greedy match can dead-end —
but never says why *distinctness* is required. The requirement is unchanged
from draft-00; only the same-`constraint_type` restriction on candidate clauses
was dropped between 00 and 01.

**What it leaves open.** Nothing about the rule's meaning; it is one of the
most explicit sentences in §4.5. What is open is the rule's purpose, because
distinctness is not needed for soundness and the draft does not claim it is.

An `all` accepts a value iff every clause accepts it. Let `m` map each parent
clause `P_i` to a derived clause `D_m(i)` that subsumes it, injective or not.
For any `v` the derived `all` accepts, every `D_j` accepts `v`, so
`D_m(i)` accepts `v`, so `P_i` accepts `v` — for every `i`. Therefore the
parent `all` accepts `v`. The derived set is contained in the parent set
whether or not `m` is injective. Distinctness rejects derivations that are
genuine attenuations by §3.4's own semantics; it never admits one that is not.

**What the comparison found.** `interop/` runs the same (parent, derived) pairs
through warden's `core.Subsumes` and through tenuo's
`Constraint::validate_attenuation`. Forty-eight pairs, weighted toward the
rules that require interpretation. Two disagree, and both are this rule:

| pair | warden | tenuo |
|---|---|---|
| parent `all[range[0,100], range[0,50]]`, derived `all[range[0,10]]` | deny | permit |
| parent `all[wildcard, wildcard]`, derived `all[exact 5]` | deny | permit |

tenuo's `All::validate_attenuation` is `for parent_c { child.constraints.iter()
.any(|c| parent_c.validate_attenuation(c).is_ok()) }` — the draft's rule with
the `used` set removed. Sound, per the argument above, and strictly more
complete.

This is weaker evidence than "two independent readers of §4.5 disagreed", and
should not be reported as that. tenuo's Rust cites no draft section and
implements a different token format entirely; its constraint vocabulary lines
up with §3.4 because both come from the same author, not because anyone
implemented the section twice. What it *is* evidence of is narrower and, for a
spec review, more useful: the draft's own repository carries `ietf/draft-01`
and a constraint engine that does not enforce the section's most explicit MUST
NOT, and has not since draft-00.

**What warden does.** Enforces distinctness, as written. `allSubsumes` runs
Kuhn's augmenting-path algorithm rather than the draft's backtracking, which
§4.5 permits explicitly ("Implementations MAY employ Hopcroft-Karp or similar
maximum matching algorithms"); maximum matching finds an assignment exactly
when one exists, so the two agree on every input. The `all-greedy-dead-end`
case in `interop/corpus.go` covers the input where a greedy scan strands a
parent clause and only search finds the matching — both implementations permit
it, but tenuo permits it without needing a matching at all, so that row is
agreement for unrelated reasons and is annotated as such in the report.

**Worth raising.** Yes, and it is the one finding from this pass that is worth
the author's time. Two questions, in order. First, is the distinctness MUST NOT
intentional? If it is, the draft should say what it buys, because it is not
soundness and a reader who works out the containment argument will otherwise
assume the sentence is an error. If it is not, striking it simplifies the rule
to a per-clause existence check and removes the need for backtracking, matching
maximum, or the pseudocode's `used` set entirely. Second, either way, the
constraint engine in the same repository disagrees with the text, and one of
the two should move.

## 15. The capability model has one noun, and a real protocol reaches the same data through several

**Status: open observation.**

**Where.** §3.3 `authorization_details`, §7 step 6b, and §5.2's `aat_tool`.

**What the text says.** An `attenuating_agent_token` entry carries a `tools`
member "that maps tool names to argument constraint" maps, tool identifiers
"are the keys of the tools map", `aat_tool` is "the tool identifier being
invoked" and "MUST exactly match a key in the tools map", and §7 step 6b
verifies "tool is present in leaf_aat.tools". Every clause that grants
authority in draft-01 grants it over a tool. The draft never uses the word
"resource" for anything but an OAuth resource server, and never says what an
enforcement point should do with a request that is not a tool invocation.

**What is open.** The draft is silent on the scope of enforcement, and the
silence has a direction. An enforcement point sits on a transport, and a
transport carries more than tool invocations. Two implementers can read §7 as
"decide tool invocations, relay the rest" or as "decide tool invocations, deny
the rest", both conformant, with opposite security properties — and the first
reading is the natural one, because §7 is written as a procedure for a single
invocation and says nothing about anything else.

The consequence is not theoretical, and it is not about exotic messages. MCP —
the protocol the draft's whole motivating section describes without naming —
gives a server three ways to publish the same bytes: a tool, a resource, and a
prompt. `@modelcontextprotocol/server-memory` uses two of them for one graph:
the `read_graph` tool, and the resource `memory://knowledge-graph`. Against a
leaf token that did not authorize `read_graph`, warden denied it six times at
§7 step 6b and forwarded one `resources/read` that returned the entire graph,
with no decision and no audit record. Every argument constraint in the chain
was intact and irrelevant. A capability language whose only noun is "tool"
cannot attenuate a server that does not put everything behind tools.

Note what this is *not*. It is not the closed-world problem: nothing was
underconstrained. It is not a framing failure: the message was ordinary,
well-formed and correctly parsed. The token said exactly what it meant to say,
and what it meant to say could not reach the door the data came through.

**What warden does.** Denies, and the allow-list is the point. In enforcing
mode `tools/call` is decided and every other method is refused at the frame
citing ARCHITECTURE §3.2, except a fixed set that carries no server-held
content: `initialize`, `notifications/initialized`, `notifications/cancelled`,
`ping`, `tools/list`, `resources/list`, `resources/templates/list`,
`prompts/list`, and responses to server-initiated requests. It is an allow-list
rather than a list of dangerous methods for the same reason the framing rule is
— the bypass was a method nobody had listed — and the refusal is answered on
the message's own id, because warden read the method perfectly well and is
refusing it, not failing to parse it.

The cost is real and belongs in the record: warden is now unusable in front of
a server whose primary interface is resources or prompts, and correctly so.
There is nothing an issuer could write in a token that would authorize
`resources/read` for one uri, so the only sound answer is no.

**Worth raising.** Yes. Two things, and the first is cheap. The draft should
state the scope of §7 explicitly — that a token authorizes tool invocations and
an enforcement point MUST NOT relay other access paths to the same authority
without a separate grant — because implementations will otherwise ship the
permissive reading, silently, and it will not show up in any block-rate number.
The second is a design question the working group actually has to answer: if
AATs are meant for MCP, `tools` is one of at least three nouns, and the
registry in §10 has no slot for a second one. An extension constraint type
cannot help — extensions constrain argument *values* inside a tool entry, not
what kinds of thing may be authorized.

## 16. Table 2 cannot describe an object, and `exact` is not the way out

**Status: open observation.**

**Where.** §3.4 Table 2, the `exact`, `one_of`, `subset` and `contains` rows.

**What the text says.** `exact` takes "value (any scalar)". `one_of` takes
"values (array)" and requires the argument to "be a member of values", with no
statement about what those members may be. `subset` and `contains` require the
argument to "be an array" and are likewise silent on element type. No row
mentions objects, and the section's own framing explains why: the core set is
"intentionally limited to constraint types with simple, deterministic,
format-independent check and subsumes rules".

**What is open.** Whether `one_of` and `subset` may hold objects at all. It
matters, because for an argument that *is* an object they are the only
candidates: `exact` is closed by its own type restriction. Read strictly —
Table 2's silence means unspecified, and §3.4's "two independent
implementations MUST produce identical results" then has nothing to enforce —
an issuer has no way to say anything about an object-valued argument except
`wildcard`. Read permissively, the members may be objects, equality is
whatever the implementation's deep equality is, and the two implementations
agree only by luck.

Both readings were priced against a real server. Six of
`@modelcontextprotocol/server-memory`'s nine tools take an array of objects as
their single argument; the thing that decides what gets written is a field
three levels down. On the same 71-call workload:

| what Table 2 allows | chain, depth 1 | permitted | overhead p50 |
|---|---|---|---|
| `wildcard` on every object argument | 1240 B | 71/71 | 0.271 ms |
| `subset` over observed *elements* | 16363 B | 71/71 | 0.925 ms |
| `one_of` over observed whole values | 16556 B | 71/71 | 1.965 ms |

The middle row is the best available and it is 13× the chain for the same
verdicts. All three permit the whole workload, and the reason differs: the
first permits it because it inspects nothing, the other two because they carry
a literal copy of it. Neither of the expressive rows is a policy — they are the
recording, notarized. An issuer cannot write "an entity whose `entityType` is
`algorithm`" or "an observation shorter than 200 characters"; the only
alternatives are "any object" and "these objects".

The permissive reading is at least worth more than the strict one: element-wise
`subset` permits recombinations the recording never contained, where `one_of`
over whole argument values permits exactly the recorded calls and nothing else.
That difference is the entire distance between a constraint and a transcript,
and it rests on a sentence the draft did not write.

**What warden does.** Enforces the `exact` restriction — `decodeScalar` rejects
an object or an array as an `exact` value, citing "value (any scalar)" — and
takes the permissive reading for `one_of`, `subset` and `contains`, comparing
elements by deep equality. Both choices are guesses about text that is not
there, and the second one is the kind of guess §3.4's identical-results
sentence exists to prevent.

**Worth raising.** Yes, and it is small. Table 2's set-valued rows should say
whether their members may be non-scalars, and if they may, the draft should
name the equality relation the way it names RFC 8785 for canonicalization. If
they may not, the answer to object-valued arguments is `wildcard`, which is a
defensible answer the draft should state rather than leave implementers to
infer — because as note 11 found for absent arguments, the deferral to
extension types does not reach this either: an extension constrains one
argument value, and cannot describe the shape of the object it finds there
without re-inventing a schema language inside a constraint registry.

---

# Notes on the evidence base

Not spec items. These record what warden's conformance claims currently rest
on, so a later reader does not overestimate them. Kept here because the
question they answer — *how do we know our reading of the draft is right?* — is
the same question the entries above are asking one section at a time.

## 13. No independent implementation of the draft-01 token format exists, so the independent-conformance claim is unbacked at that layer

**Status: our own record — not a spec question.**

**What we assumed.** That `github.com/tenuo-ai/tenuo`, described in Appendix E
of the draft as a reference implementation, implements draft-01's token format,
and that feeding it a warden-minted chain would test warden's reading of §6 and
§7 against a second reader.

**What is actually there.** It does not implement the format. tenuo issues CBOR
(RFC 8949) warrants in a `SignedWarrant` envelope over Ed25519 with a
domain-separated signing context, with a time-bucketed proof of possession of
its own design. There is no JWS, no JOSE dependency, no RFC 8785 JCS
canonicalization, and no RFC 7638 thumbprint. `authorization_details`,
`attenuating_agent_token`, `par_hash`, `del_depth`, and `cnf` do not appear
anywhere in the Rust outside the checked-in copies of the draft itself. There
is nothing to hand a chain to. Its own `docs/thesis.md` says as much:
"Tenuo's implementation aligns with these principles, but it is not presented
as full conformance to the draft while the specification is still evolving."

**What this costs.** Every existing test in this project verifies warden
against warden's own reading of the draft, and the structure guarantees it:
`Derive` goes through `core.CheckLink`, so no chain warden mints can fail the
invariants warden wrote. `eval/METHOD.md` already records the false-positive
consequence — a corpus written by the author of the code under test. The
missing piece was an outside reader, and at the token layer there is not one to
be had. Until a second implementation of the wire format exists, warden's
conformance to §6 and §7 is a claim about warden's reading, tested thoroughly
against itself.

**What the §4.5 comparison does substitute for, and what it does not.** The
`interop/` harness runs (parent, derived) constraint pairs through
`core.Subsumes` and through tenuo's `Constraint::validate_attenuation` and
diffs the verdicts. That is a real second opinion on the *semantics* of §3.4's
constraint vocabulary and §4.5's attenuation rules, from an engine written
without reference to the section — see entry 12 for what it found and for the
limits on how independent "independent" is here, given the shared author.

It substitutes for nothing else. A shared reading of the subsumption rules is
not a shared wire format. It says nothing about JCS canonical bytes, float
formatting, UTF-16 code-unit ordering in string escapes, RFC 7638 thumbprint
computation, `par_hash` over the JWS Signing Input, the §5.2 PoP JWT, or the §7
step ordering — which is where the divergences most likely to break a real
deployment would live, because they fail as an authentication error rather than
as a policy disagreement and are correspondingly hard to attribute. The
comparison is also confined to types both engines have; the value model was
deliberately flattened (every JSON number crosses as a float) so that tenuo's
`Integer`/`Float` split could not masquerade as a §4.5 disagreement.

**Worth raising.** No. This is our record, not a spec question.

## 14. tenuo's own documentation disagrees about whether it is a reference implementation — internal record only

**Status: our own record — not a spec question.**

**Do not raise this with the author.** The spec review in flight is a spec
review and should stay one. This entry exists so that a later reader of entry
13 does not re-derive the contradiction, conclude it is news, and mention it.

`docs/index.html` describes the draft and adds: "Tenuo is the canonical
reference implementation." `docs/thesis.md`, in the same repository, says the
implementation "is not presented as full conformance to the draft while the
specification is still evolving." Both are current at rev
`4d6f26e8607fb4c2596300ed746bd8ac4afca2d9`.

The second is the accurate one, and entry 13 records why. The first is a
project page describing a body of work, not a conformance statement, and
reading it as one is what sent this pass looking for a token-layer interop that
does not exist. That was our inference to correct, and we have corrected it.
