# Findings: draft-niyikiza-oauth-attenuating-agent-tokens-02 and its JWS vectors

From Warden, an independent Go implementation of the JWS profile, while
migrating from -01 to -02.

| | |
|---|---|
| Draft | `ietf/draft-niyikiza-oauth-attenuating-agent-tokens-02.md`, tenuo `729ebc2` |
| Suite | `tests/vectors/aat-jws-vectors.json`, SHA-256 `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`, 229 vectors (54 PERMIT, 175 DENY) |
| Warden | 229/229 by verdict and 223/229 by verdict and step on the suite at `729ebc2`, Warden commit `6ea92dd`. The 6 step-only disagreements are listed in Section 2. |
| Status | Sections 1-4 come from reading the suite and the draft. Each **Warden today** line gives what Warden does at `6ea92dd`, checked with a freshly signed token for each case, run through its enforcement path. Warden's migration to -02 is not finished, so some of those lines are still stricter than -02. |
| Scope | Only the PERMIT vectors for the Appendix F relaxations and for the boundary values were probed. Other classes of gap were not searched for. |

## Summary

**Answered**

- T1. Duplicate members in the JWS Protected Header: answered, the intent is to reject (Section 3).

**Needs author decision**

- T2. Comparing `typ`: exact strings, or media-type equivalence per RFC 7515 Section 4.1.9 (Section 3).
- G3d. `1e400` in an unrecognized claim: the verdict depends on the parser (Section 1).
- G4b/c. A typeless or non-object `authorization_details` element: ignored or malformed (Section 1).
- G5d. A `kid` that matches no configured trust anchor (Section 1).
- B1. Whether the PoP clock window is inclusive (Section 4).
- D1. J.21.21: step 3l or step 7a (Section 2).

**Coverage gaps, proposed vectors**

- G1. A PoP payload that is not JCS-canonical.
- G2. `jti` values that are not lowercase UUIDs.
- G3a-c. Inadmissible numbers in unrecognized claims, header parameters and PoP claims.
- G4a. An entry of another type whose members have an arbitrary shape.
- G5a-c. Header `jku`, `x5u` and `x5c`.
- G6. A PoP `nonce` the enforcement point did not ask for.
- G7. Constraint literals in number syntax that JCS rewrites.
- G8. NumericDate values of zero or below.
- B2. MAX_TOKEN_LIFETIME at equality.
- B3. MAX_TOKEN_SIZE and MAX_CHAIN_SIZE at the limit.
- A `crit` that lists a registered parameter, e.g. `"crit":["alg"]` (base J.7.6): Section 3.5 rejects only a parameter the enforcement point does not understand, RFC 7515 Section 4.1.11 lets a recipient reject this one (MAY), and no vector covers it. **Warden today:** DENY at 3a.
- `"aud": null`, `"aud": []`, `"aat_aud": ""` and `"aat_aud": null` (bases J.6.8 and J.1): each is present and identifies no enforcement point, so steps 6c and 7d read as DENY, and no vector in the suite covers them. **Warden today:** DENY on all four: both `aud` values at 6c, both `aat_aud` values at 7d.

Every proposed vector below changes one thing in an existing vector, named as
its base, so that change is its only fault or its only relaxation.

## 1. Relaxations no PERMIT vector exercises

`--mutation-check` shows every check in the generator's verifier is load-bearing.
It cannot show the opposite: a check the -02 text *removed*, or never had, that a
verifier still applies. Each item below is something -02 requires a verifier to
accept. No vector accepts it, so a verifier that rejects it still agrees with
all 229 vectors. Warden's -01 code applies the checks behind G1, G2, G3a and G8,
and nothing in the suite would have flagged them.

### G1. A PoP payload that is not JCS-canonical (high)

- **Draft:** Appendix F ("PoP payloads no longer need to be JCS-canonical"); Section 3.5 ("MUST verify the signature over the JWS Signing Input exactly as presented and MUST NOT re-serialize or canonicalize"); Section 7.2 no longer requires JCS.
- **Suite:** only three PoPs have `payload_jcs_canonical: false`: J.20.12, J.20.14 and J.20.17. All three are DENY for another fault, and a verifier that requires a canonical PoP denies them anyway, at 7b. J.27.2 covers non-JCS *AAT* payloads only; its PoP is canonical.
- **Proposed vector:** base J.1. Replace the PoP payload with the same members in issue order, with spaces after the separators. Re-sign it, and keep `aat_hash` over the unchanged leaf:
  `{"jti": "019471f8-0000-7000-8000-000000000a01", "iat": 1704067500, "aat_id": "019471f8-0000-7000-8000-000000000001", "aat_hash": "qz05CjO1S-iTk93CGKmiB8y7bRUdUAe67kXzUwyMzUU", "aat_tool": "read_file", "hta": {"path": "/data/q3-report.pdf"}, "aat_aud": "https://tools.example.com"}`
  Expected: **PERMIT**.
- **Warden today:** PERMIT. The JCS requirement on PoP payloads is gone. The finding stands: no PERMIT vector would have detected it.

### G2. `jti` values that are not lowercase UUIDs (medium)

- **Draft:** Section 3.2, Table 1 (`jti` SHOULD be a UUIDv7, and a UUID MUST be lowercase); Section 7.2 (the same rule for the PoP `jti`); the Section 8 notes ("The lowercase form of UUID `jti` values (Section 3.2) binds producers and has no verification step").
- **Suite:** every `jti` in every vector, AAT and PoP, is a lowercase UUID.
- **Proposed vectors** (base J.1):
  - (a) root `jti` `019471F8-0000-7000-8000-000000000001`, with the PoP `aat_id` matching. Expected: **PERMIT**.
  - (b) root `jti` `aat-root-1`, which is not a UUID, with `aat_id` matching. Expected: **PERMIT**.
  - (c) PoP `jti` `019471F8-0000-7000-8000-000000000A01`. Expected: **PERMIT**.
- **Text:** the Section 8 note cites Section 3.2 only. Whether "no verification step" also covers the PoP rule in Section 7.2 is not stated. Suggest "AAT and PoP `jti` values".
- **Warden today:** (a) DENY at 3j, (b) PERMIT, (c) DENY at 7c. On (a) and (c) Warden is still stricter than -02; this is a Warden bug and will be fixed.

### G3. Numbers in unrecognized claims and header parameters (high)

- **Draft:** Section 3.4 ("Arguments and constraint values MUST contain only admissible numbers"; "Enforcement points MUST ignore unrecognized top-level JWT claims; a token MUST NOT be rejected solely because it contains claims outside those defined"); Section 3.5 ("MUST ignore other header parameters they do not recognize"). Steps 3b, 4b and 7b require duplicate-member rejection but no admissibility check.
- **Suite:** the unrecognized members in J.27.1 (claims) and J.7.12 (headers) are strings. No vector has an unrecognized claim on a PoP JWT.
- **Proposed vectors:**
  - (a) base J.27.1. Change the root's extra claim to `"urn:example:seq": 9007199254740993`. Expected: **PERMIT**. The number is inadmissible, but Section 3.4 scopes admissibility to arguments and constraint values. Warden under -01 denied this on purpose; -02 reverses that.
  - (b) base J.7.12. Change the header parameter to `"urn:example:trace": 9007199254740993`. Expected: **PERMIT**.
  - (c) base J.1. Add `"urn:example:seq": 9007199254740993` to the PoP payload. Expected: **PERMIT**.
  - (d) as (a), with `"urn:example:big": 1e400`. **Verdict undetermined by the text.** RFC 8259 Section 9 lets a parser limit the range of numbers it accepts. A verifier whose parser rejects `1e400`, as Go's `encoding/json` does when decoding into `float64`, fails "parse the root token's claims" at 3b and denies. A verifier whose parser returns infinity, or skips the member, permits. Suggest either (i) claims and headers are parsed as I-JSON (RFC 7493 Section 2.2), which makes (d) DENY at 3b/3a, or (ii) only members the algorithm reads must be representable, which makes (d) PERMIT. Then add (d) with whichever verdict is chosen.
- **Warden today:** (a), (b) and (c) PERMIT. (a) was DENY at 3n until PLAN-02 step 9, which moved the admissibility check from the whole payload to the constraint values, at 3n and 4o. (d) DENY at 3b. `1e400` is also DENY in an unrecognized claim of a derived token (4b), in an unrecognized header parameter (3a, 4a), and in an unrecognized PoP claim or header parameter (7b, 7a). In each case `jcs.Canonicalize` refuses the number while the claims or the header are parsed.
- **Warden's reading of (d), pending the author:** (i). The DENYs above are pinned by a characterization test, `TestAwaitingAuthorG3d_CanonicalizeDenies1e400OutsideConstraints`. If the author chooses (ii), they become PERMIT; until then a change that permits any of them is a Warden bug.

### G4. Entries of other types: arbitrary member shapes, missing `type`, non-objects (high)

- **Draft:** Section 3.3 ("Enforcement points ... process only entries with `type` set to `attenuating_agent_token` and MUST ignore entries of other types"); steps 3m, 4n ("Entries of other types are ignored") and 6a.
- **Suite:** J.25.1-J.25.3 use one foreign entry, `{"type":"https://example.com/tool_access","tools":{...}}`, whose `tools` has the same shape as an AAT entry's. A verifier that decodes every entry into one struct shape passes all three.
- **Proposed vectors** (base J.25.1):
  - (a) foreign entry `{"type":"https://example.com/tool_access","tools":["delete_file"]}`. Expected: **PERMIT**. Members of an entry of another type are not this specification's to validate.
  - (b) foreign entry with no `type`: `{"tools":{"delete_file":{}}}`. **Verdict undetermined.**
  - (c) a non-object element: `"authorization_details": [{...AAT entry...}, "x"]`. **Verdict undetermined.**
- **Text:** RFC 9396 Section 2 requires every entry to be an object with `type`. Whether a typeless or non-object element is "an entry of another type" (ignored) or a malformed `authorization_details` (DENY at 3m/4b3) is not stated. Suggest one sentence in Section 3.3 plus vectors (b) and (c).
- **Warden today:** (a) DENY at 3m, because Warden decodes `tools` in every entry before reading `type`; this is a Warden bug and will be fixed. (b) PERMIT, ignored as an entry of another type. (c) DENY at 3m.

### G5. Header key parameters other than `jwk`, and `kid` (medium)

- **Draft:** Section 3.5 ("MUST NOT use a key supplied by a header parameter such as `jwk`, `jku`, `x5c`, or `x5u`; a token carrying one is verified as if it were absent. Enforcement points MAY use `kid` only to select among configured trust anchors").
- **Suite:** only `jwk` appears: J.7.13 and J.7.14 (PERMIT) and J.14.c (DENY). No vector carries `jku`, `x5c`, `x5u` or `kid`.
- **Proposed vectors** (base J.7.13, with the header `jwk` replaced):
  - (a) `"jku": "https://attacker.example/.well-known/jwks.json"`. Expected: **PERMIT**; a verifier must neither fetch it nor deny because of it.
  - (b) `"x5u": "https://attacker.example/cert.pem"`. Expected: **PERMIT**.
  - (c) `"x5c": [<a self-signed certificate for the Attacker key>]`. Expected: **PERMIT**.
  - (d) root header `"kid": "no-such-anchor"`. **Verdict depends on a MAY.** The suite's trust anchors carry no `kid`. A verifier that selects anchors by `kid` finds no candidate and denies; one that ignores `kid` permits. Suggest saying that a `kid` matching no configured anchor does not by itself cause denial, then adding (d) as PERMIT.
- **Warden today:** (a), (b), (c) and (d) PERMIT. Warden uses none of the four: every configured anchor is tried, whatever `kid` says.

### G6. A PoP `nonce` the enforcement point did not ask for (low)

- **Draft:** Section 7.2 (`nonce` OPTIONAL, "a value previously supplied by this enforcement point"); step 7h applies only "if this enforcement point requires a nonce".
- **Suite:** `nonce` appears only in J.6.5-J.6.7, all of which have a nonce policy.
- **Proposed vector:** base J.1. Add `"nonce": "e1c8a7f4-3b2d-4c5e-9f6a-7b8c9d0e1f2a"` to the PoP, with an empty policy. Expected: **PERMIT**. The claim description ("previously supplied by this enforcement point") reads like a validity condition, while step 7h does not check it. The vector settles which one governs.
- **Warden today:** PERMIT. With no nonce required, Warden does not check the claim.

### G7. Constraint literals in number syntax that JCS rewrites (medium)

- **Draft:** Section 3.4 ("Constraint values and arguments are compared by their JSON Canonicalization Scheme (JCS) serializations"). The admissibility definition makes `1.0`, `1E2` and `-0` admissible.
- **Suite:** no constraint literal in any vector, PERMIT or DENY, has a fraction, an exponent or `-0`. Comparison across spellings is exercised only between arguments and `hta`, by J.8.12 (args `1e20`, `hta` in JCS form, step 7f). A verifier that compares a constraint value with an argument as text, or that requires constraint literals in canonical form, agrees with all 229 vectors.
- **Proposed vectors** (base J.1, tool `read_file` with an argument `n`):
  - (a) leaf `{"n":{"constraint_type":"exact","value":1.0}}`, args `{"n":1}`. Expected: **PERMIT** (step 6b).
  - (b) leaf `{"n":{"constraint_type":"range","max":1E2}}`, args `{"n":100}`. Expected: **PERMIT**.
  - (c) parent `{"n":{"constraint_type":"one_of","values":[1.0,2]}}`, child `{"n":{"constraint_type":"exact","value":1}}`. Expected: **PERMIT** (step 4p4).
- **Warden today:** (a), (b) and (c) PERMIT.

### G8. NumericDate values of zero or below (low)

- **Draft:** Section 3.2 ("NumericDate values ... are JSON numbers with no fraction or exponent part"). RFC 7519 puts no sign restriction on NumericDate.
- **Suite:** every vector uses `now` 1704067500, and no `iat` is 0 or negative. Warden's -01 code rejects `iat <= 0`, and no vector notices.
- **Proposed vector:** base J.1 with vector-level `now` 100: root `iat` 0, root `exp` 3600, PoP `iat` 100. Expected: **PERMIT**, unless the author intends NumericDates to be positive, in which case Section 3.2 should say so and the vector is DENY at 3b. This case cannot arise with a real clock, so it is listed only for completeness.
- **Warden today:** DENY at 3b. Unless NumericDates are meant to be positive, Warden is still stricter than -02; this is a Warden bug and will be fixed.

## 2. Divergence in the cited step only

### D1. J.21.21: step 3l or step 7a (low)

- **Vector:** a single-token chain whose root `cnf.jwk` is `{"kty":"RSA","crv":"Ed25519","x":"..."}`. Expected DENY at 3l.
- **Text:** step 3l requires that the `jwk` "encodes a public key", and its parenthetical lists only private-key members. That JWK has none. A verifier that reads 3l as "no private members" passes 3l and denies at 7a, because `alg` `Ed25519` is inconsistent with `kty` `RSA`. A verifier that validates the JWK against its `kty` denies at 3l: an RSA JWK requires `n` and `e` (RFC 7518 Section 6.3.1). The verdict is the same either way.
- **Suggest:** steps 3l and 4b2 say "is a well-formed public JWK for its `kty` (RFC 7517, RFC 7518, RFC 8037)". The vector's own description already calls it an "invalid public JWK".
- **Warden today:** DENY at 3l, agreeing with the vector: `cnf.jwk` must be an OKP Ed25519 key.

### Step-only disagreements in Warden

Warden and the suite agree on the verdict of these 6 vectors and disagree on the step, at `6ea92dd`.

| Vector | Expected | Warden | What Warden does |
|---|---|---|---|
| J.14.b | 3a | 3b | Refuses the empty signature segment before it reads `alg`. |
| J.21.20 | 3j | 2c | Refuses the root's empty `jti` during the step 2c extraction. |
| J.24.2 | 4b1 | 2c | The same, for L1's empty `jti`. |
| J.25.3 | 4n | 6a | Has no 4n check: L1, holding only a foreign entry, passes as an empty capability set, and is refused as the leaf. |
| J.25.4 | 4n | 6b | Has no 4n check: L1, with empty `authorization_details`, passes, and the leaf's `tools` is `{}`. |
| J.25.5 | 4n | 6a | Has no 4n check: L1, with empty `authorization_details`, is refused as the leaf. |

J.25.3-J.25.5 are a Warden bug and will be fixed. J.14.b, J.21.20 and J.24.2 are not yet triaged.

## 3. Draft text

### T1. Duplicate members in the JWS Protected Header (medium)

- **Status:** answered. The author confirmed by e-mail on 2026-11-09 that the intent is to reject. Already raised in tenuo-ai/tenuo#1042.
- **Draft:** Appendix F says -02 "rejects duplicate JSON members". The Section 8 closing note limits the rule to "in claims and in arguments" (steps 3b, 4b, 6b and 7b). Steps 3a, 4a and 7a, and Section 3.5, say nothing about the header.
- **Consequence:** RFC 7515 Section 4 lets a JWS parser either reject duplicate header parameter names or keep the lexically last one. Take a validly signed root with protected header `{"alg":"Ed25519","typ":"aat-pop+jwt","typ":"aat+jwt"}`: a last-wins verifier reads `typ` as `aat+jwt` and permits, and a rejecting verifier denies. Both conform to -02 today, so no vector can pin the verdict. This is a determinism problem rather than a type-confusion attack, because RFC 7515 does not allow first-wins.
- **Suggest:** steps 3a, 4a and 7a reject duplicate header member names, for the reason Section 8 gives for claims. Add the root above as DENY at 3a, and the same with a PoP header (DENY at 7a).
- **Warden today:** rejects a repeated member name in the protected header, whichever member it is and even when one spelling uses a `\u` escape: DENY at 3a (root), 4a (derived token) and 7a (PoP).

### T2. Comparing `typ` values (medium)

- **Draft:** Section 3.5 ("Enforcement points MUST reject an AAT whose `typ` is absent or is not `aat+jwt`, and MUST reject a PoP JWT whose `typ` is absent or is not `aat-pop+jwt`"); steps 3a, 4a and 7a ("Verify the JWS typ header equals").
- **Consequence:** RFC 7515 Section 4.1.9 requires a recipient to treat a `typ` value with no "/" as if "application/" were prepended, and media type names are case-insensitive (RFC 6838 Section 4.2). Read that way, `application/aat+jwt` and `AAT+JWT` both name the type `aat+jwt`, and a verifier accepts them. Read as "equals", the same tokens are rejected. Both readings conform to -02 today, so no vector can pin the verdict. RFC 9068 settles the question for its own type: the first validation step in Section 4 requires the resource server to verify that `typ` is "`at+jwt`" or "`application/at+jwt`" and to reject any other value. Its own example in Section 3 (Figure 2) carries `"typ":"at+JWT"`, which passes that rule only if the comparison ignores case, as the media type calls for. Case variants occur in practice, then, even in the reference RFC.
- **Suite:** every header carries `aat+jwt`, `aat-pop+jwt` or a deliberately wrong value; none carries `application/aat+jwt` or a case variant.
- **Proposed vectors** (base J.1): (a) root `typ` `application/aat+jwt`; (b) root `typ` `AAT+JWT`; (c) PoP `typ` `application/aat-pop+jwt`; (d) PoP `typ` `AAT-POP+JWT`. The verdict is whichever Section 3.5 chooses. Suggest stating the rule there, for example RFC 9068's (accept the bare and the `application/` form) or exact strings only.
- **Warden today:** compares exactly: (a) and (b) DENY at 3a, (c) and (d) DENY at 7a.

## 4. Boundary values without a PERMIT vector (found in passing)

The suite pins several inclusive bounds with PERMIT vectors (J.13.f, J.21.19, J.10.f, J.8.15). These three are pinned only from the failing side, so a verifier with an off-by-one error passes:

- **B1. PoP clock window (step 7g, Section 9.9).** DENY at `iat - now` of -31 and +31 (J.20.4, J.20.15), PERMIT at +20 (J.20.16), nothing at ±30. Section 9.9 says "±30 seconds" and step 7g says "within the clock tolerance window"; neither says whether the bound is inclusive. Proposed: base J.1 with PoP `iat` at `now - 30`, and again at `now + 30`, both PERMIT if the window is inclusive, and say so in 7g.
  - **Warden today:** PERMIT at both, so it treats the bound as inclusive.
- **B2. MAX_TOKEN_LIFETIME (step 3h, I3: `exp <= iat + MAX_TOKEN_LIFETIME`).** DENY at +1 (J.21.5), no PERMIT at equality. Proposed: base J.1 with root `exp = iat + 7776000`. Expected: PERMIT.
  - **Warden today:** PERMIT at equality.
- **B3. MAX_TOKEN_SIZE and MAX_CHAIN_SIZE (steps 2a and 2b, "does not exceed").** DENY above the limit (J.23.2, J.23.3), no PERMIT at the limit. Proposed: base J.3 with vector `params` `max_token_size` equal to its largest token and `max_chain_size` equal to the chain's total length. Expected: PERMIT.
  - **Warden today:** PERMIT at both limits, on a two-token chain. One byte over is DENY at 2a or 2b.

## 5. Verdict disagreements after implementation

None at `6ea92dd`: Warden and the suite agree on all 229 verdicts.
