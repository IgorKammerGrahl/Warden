package aat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/igorkg/warden/internal/aat/jcs"
	"github.com/igorkg/warden/internal/aat/jws"
	"github.com/igorkg/warden/internal/core"
	"github.com/igorkg/warden/internal/exactjson"
)

// DefaultMaxStackSize is the value draft §4.3.1 RECOMMENDS for MAX_STACK_SIZE.
const DefaultMaxStackSize = 262144

// MaxStackSize bounds the total encoded size of a chain (§4.3.1, §7 step 2b).
// Operator configuration, on the same terms as MaxTokenSize: set once at
// startup, and a non-positive value is a misconfiguration rather than
// "unlimited".
var MaxStackSize = DefaultMaxStackSize

// DefaultPoPSkew is the ±30 seconds §5.3 RECOMMENDS as the PoP clock tolerance.
const DefaultPoPSkew = 30

// Verifier runs the §7 chain verification algorithm. Its fields are the
// deployment policy the algorithm takes as given: who is trusted, what the
// finite limits are, and whether PoP audience binding is required.
type Verifier struct {
	// TrustAnchors are the root issuers this deployment trusts. A root token
	// must verify under the Key of at least one (step 3b), and its iss must
	// equal the Issuer of one that verified it (step 3k).
	TrustAnchors []TrustAnchor

	// Limits are the §4.3/§4.4 bounds. The zero value is a misconfiguration;
	// use core.DefaultLimits as a starting point.
	Limits core.Limits

	// PoPSkew is the §5.3 clock tolerance window in seconds, applied
	// symmetrically around now.
	PoPSkew int64

	// Audience is this enforcement point's audience identifier: an aat_aud
	// (step 7d) identifies the enforcement point when identical to it, by
	// exact string comparison (draft-02 §3.2). Empty means no identifier is
	// configured, so a PoP that carries aat_aud identifies nothing and is
	// refused.
	Audience string

	// RequireChainAudience refuses a chain in which no token carries aud
	// (step 6c). A token that carries one is checked against Audience either
	// way. Like RequirePoPAudience it needs Audience.
	RequireChainAudience bool

	// RequirePoPAudience refuses a PoP without aat_aud (step 7d). A present
	// aat_aud must identify the enforcement point whatever this says; the
	// policy decides only whether an absent one is acceptable. It needs
	// Audience: without an identifier no aat_aud could pass.
	RequirePoPAudience bool

	// AcceptNonce, when set, requires every PoP to carry a nonce (step 7h)
	// and reports whether this enforcement point issued a value and still
	// accepts it. nil means no nonce is required, and one a PoP carries
	// anyway is not looked at.
	AcceptNonce func(string) bool

	// Now overrides the clock, for tests. nil means time.Now.
	Now func() int64
}

func (v *Verifier) now() int64 {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now().Unix()
}

// Report is what a verification run observed besides its decision. Nothing in
// it is a reason to deny: §6 permits an enforcement point to log these, and a
// caller that turns one into a refusal rejects chains the draft declares valid.
//
// A Report is returned on the error path too, carrying whatever was observed
// before the denial. It is a record of the run, not of the permit.
type Report struct {
	// SameScope holds the chain indices of tokens whose derivation narrowed no
	// authority dimension (§6, final paragraph). The index is the CHILD's
	// position, so 1 is the first derivation and a root-only chain can never
	// appear here. Empty when every link attenuated something.
	SameScope []int
}

// Verify executes draft §7 steps 1 through 8 in order and returns nil only on
// step 8, PERMIT. Any error is a DENY; the caller must not distinguish between
// them to a remote peer.
//
// It is VerifyReport with the report dropped, for callers that only need the
// decision.
func (v *Verifier) Verify(chain []string, tool string, args map[string]any, popJWT string) error {
	_, err := v.VerifyReport(chain, tool, args, popJWT)
	return err
}

// VerifyReport is Verify, additionally reporting what the run observed. The
// error is the authorization decision; the Report is never part of it.
//
// The ordering is normative, not incidental. The chain (steps 1-5) is
// verified whole before the PoP is looked at, and a valid PoP against an
// invalid chain MUST NOT authorize. The PoP signature (7a, 7b) is then
// checked before step 6, as draft-02 §8 says enforcement points SHOULD, so
// that a presenter who does not hold the leaf key cannot make warden evaluate
// argument constraints. The rest of step 7 follows step 6.
func (v *Verifier) VerifyReport(chain []string, tool string, args map[string]any, popJWT string) (Report, error) {
	var rep Report
	// Step 1.
	if len(chain) == 0 {
		return rep, core.DenyAt("1", "§7 step 1", "aat: empty chain")
	}
	now := v.now()

	// Step 2a, 2b.
	total := 0
	for i, compact := range chain {
		if err := checkSize(fmt.Sprintf("chain[%d]", i), len(compact)); err != nil {
			return rep, core.DenyAt("2a", "§7 step 2a, §4.3.1", "aat: %w", err)
		}
		total += len(compact)
	}
	if MaxStackSize <= 0 {
		return rep, core.Deny("§4.3.1", "aat: MaxStackSize is %d; a finite positive limit is required",
			MaxStackSize)
	}
	if total > MaxStackSize {
		return rep, core.DenyAt("2b", "§7 step 2b", "aat: chain is %d bytes, exceeds MaxStackSize %d",
			total, MaxStackSize)
	}

	// Step 2c. The sole parse permitted before signature verification, and only
	// for the jti string. What comes out is untrusted and is used for nothing
	// but cycle detection: every later comparison against a jti reads it from a
	// token whose signature has verified.
	seen := make(map[string]struct{}, len(chain))
	for i, compact := range chain {
		jti, err := extractJTI(compact)
		if err != nil {
			return rep, core.DenyAt("2c", "§7 step 2c", "aat: chain[%d]: %w", i, err)
		}
		if _, dup := seen[jti]; dup {
			return rep, core.DenyAt("2c", "§7 step 2c, cycle detection",
				"aat: jti %q appears more than once in the presented chain",
				jti)
		}
		seen[jti] = struct{}{}
	}

	// Step 3.
	rootTok, anchorIssuers, err := v.verifyRoot(chain[0])
	if err != nil {
		return rep, err
	}
	rootDom, err := project(rootTok)
	if err != nil {
		return rep, core.AtStep(tokenStep(rootClaimStep, err), fmt.Errorf("aat: root: %w", err)) // project cites its own clause
	}
	if err := core.CheckRoot(rootDom, anchorIssuers, now, v.Limits); err != nil {
		return rep, err
	}
	// 3d. Position, not shape: par_hash is forbidden here because this token is
	// chain[0], which is the only thing that makes it a root.
	if rootTok.Claims.ParentHash != "" {
		return rep, core.DenyAt("3d", "§7 step 3d",
			"aat: root carries par_hash %q; §3.2 Table 1 forbids it on a root token",
			rootTok.Claims.ParentHash)
	}

	// Step 4. The public-key shape of 4b2 and the claim-presence half of
	// 4b1-4b5 are enforced inside Parse, which every token here goes through
	// after its signature verifies.
	parentTok, parentDom := rootTok, rootDom
	toks := []*Token{rootTok} // every verified token, for step 6c
	for i := 1; i < len(chain); i++ {
		// 4a, 4b: the child is signed by the parent's holder key, so choosing
		// that key is what step 4 does and why the loop cannot be reordered.
		if half, err := verifySignature(chain[i], TokenType, parentTok.Claims.Confirmation.JWK); err != nil {
			return rep, core.DenyAt("4"+half, "§7 steps 4a-4b, I1", "aat: chain[%d]: %w", i, err)
		}
		// 4b1-4b5: "after signature verification, verify required claims are
		// present". A claim defect is not a key-binding defect, and citing 4a-4b
		// for one tells the operator the signature failed when it verified.
		childTok, err := Parse(chain[i])
		if err != nil {
			return rep, core.DenyAt(tokenStep(childClaimStep, err), "§7 steps 4b1-4b5", "aat: chain[%d]: %w", i, err)
		}
		// 4b5, the half Parse cannot answer: par_hash is REQUIRED here because
		// this token has a parent, not because of anything in its own claims.
		if childTok.Claims.ParentHash == "" {
			return rep, core.DenyAt("4b5", "§7 step 4b5",
				"aat: chain[%d]: par_hash MUST be present on a derived token (§3.2 Table 1)", i)
		}
		// 4n, 4o.
		childDom, err := project(childTok)
		if err != nil {
			return rep, core.AtStep(tokenStep(childClaimStep, err), fmt.Errorf("aat: chain[%d]: %w", i, err))
		}
		// 4c-4p.
		if err := core.CheckLink(parentDom, childDom, now, v.Limits); err != nil {
			return rep, fmt.Errorf("aat: chain[%d]: %w", i, err)
		}
		// 4q (I5). par_hash commits the child to one parent token instance,
		// which the signature and I1 together do not do when a holder key holds
		// several compatible parents.
		if want := ParentHash(parentTok); childTok.Claims.ParentHash != want {
			return rep, core.DenyAt("4q", "§7 step 4q, I5",
				"aat: chain[%d] par_hash %q does not match SHA-256 of the parent signing input %q",
				i, childTok.Claims.ParentHash, want)
		}
		// §6, final paragraph. A derivation that narrows nothing is valid and
		// merely consumes a delegation depth; the draft permits logging it as
		// anomalous. Recorded after the link has passed, never instead of
		// passing it — this is an observation, not a check.
		if core.SameScope(childDom, parentDom) {
			rep.SameScope = append(rep.SameScope, i)
		}
		parentTok, parentDom = childTok, childDom
		toks = append(toks, childTok)
	}

	// Step 5.
	leafTok, leafDom := parentTok, parentDom
	if len(chain) != leafDom.Depth+1 {
		return rep, core.DenyAt("5", "§7 step 5", "aat: chain has %d tokens, leaf del_depth is %d",
			len(chain), leafDom.Depth)
	}

	// Steps 7a and 7b, ahead of step 6 (see the ordering note above).
	pop, err := verifyPoPSignature(popJWT, leafTok)
	if err != nil {
		return rep, err
	}

	// Step 6a.
	if leafDom.Caps == nil {
		return rep, core.DenyAt("6a", "§7 step 6a",
			"aat: leaf carries no %q entry; §3.3 requires exactly one in a leaf token",
			core.CapabilityType)
	}
	// Step 6b.
	if err := leafDom.Caps.CheckInvocation(tool, args); err != nil {
		return rep, err
	}

	// Step 6c.
	if err := v.checkChainAudience(toks); err != nil {
		return rep, err
	}

	// Steps 7c-7h.
	if err := v.checkPoP(pop, leafTok, tool, args, now); err != nil {
		return rep, err
	}

	return rep, nil // Step 8. PERMIT.
}

// TrustAnchor is a root issuer as draft-02 §2 defines one: a public key bound
// to the issuer identifier of the party that holds its private key.
type TrustAnchor struct {
	Issuer string `json:"iss"`
	Key    *JWK   `json:"jwk"`
}

// verifyRoot is §7 steps 3a and 3b: the root verifies under some trust anchor,
// with the algorithm/key consistency check applied per candidate key. It
// returns the issuers of every anchor whose key verified, for step 3k. Every
// anchor is tried, not just up to the first that verifies: when one key is
// configured under two issuers, both pairs are trusted, and the root may name
// either.
func (v *Verifier) verifyRoot(compact string) (*Token, []string, error) {
	if len(v.TrustAnchors) == 0 {
		return nil, nil, core.DenyAt("3b", "§7 step 3b", "aat: no trust anchors configured")
	}
	var last error
	lastHalf := ""
	var issuers []string
	for _, anchor := range v.TrustAnchors {
		if half, err := verifySignature(compact, TokenType, anchor.Key); err == nil {
			issuers = append(issuers, anchor.Issuer)
		} else {
			last, lastHalf = err, half
		}
	}
	if len(issuers) == 0 {
		return nil, nil, core.DenyAt("3"+lastHalf, "§7 steps 3a-3b, I1",
			"aat: root verifies under no trust anchor: %w", last)
	}
	// 3b, second sentence: "After signature verification succeeds, parse the
	// root token's claims." Kept separate from the loop above so a malformed
	// root is not reported as an untrusted one — and so the operator is not
	// handed the last anchor's error for a token no anchor was ever the problem
	// with.
	tok, err := Parse(compact)
	if err != nil {
		return nil, nil, core.DenyAt(tokenStep(rootClaimStep, err), "§7 step 3b", "aat: root: %w", err)
	}
	return tok, issuers, nil
}

// verifySignature enforces §7's ordering for one token: algorithm and type,
// then signature. On failure it also returns which half of the draft-02 step
// failed: "a" for the protected header (alg, key type, typ, crit), "b" for
// the signature itself. Parsing the claims is the caller's next step and a different
// clause — 3b's second sentence for the root, 4b1-4b5 for a link — so the two
// failures never share one citation.
//
// jws.Parse splits the compact serialization and decodes the protected header.
// That is not the "application-layer claim deserialization" the step-8 note
// defers — the payload comes back as bytes, and nothing reads a claim out of it
// until Parse runs, which is after ed25519.Verify has succeeded over exactly
// those bytes.
func verifySignature(compact, typ string, key *JWK) (string, error) {
	msg, err := jws.Parse(compact)
	if err != nil {
		if seg := (*jws.SegmentError)(nil); errors.As(err, &seg) && seg.Part == "signature" {
			return "b", err
		}
		return "a", err
	}
	// Before the signature check, not after: §7 requires denial on an
	// alg/key-type mismatch regardless of whether the bytes would verify under
	// an alternate interpretation.
	if err := key.checkAlgorithm(msg.Header.Alg); err != nil {
		return "a", err
	}
	// The typ half of draft-02 steps 3a, 4a and 7a, also before the
	// signature. Compared exactly: the draft names one value per role.
	if msg.Header.Typ != typ {
		return "a", fmt.Errorf("aat: typ is %q, want %q (draft-02 §3.5)", msg.Header.Typ, typ)
	}
	pub, err := key.PublicKey()
	if err != nil {
		return "b", err
	}
	if err := msg.Verify(pub); err != nil {
		return "b", err
	}
	return "", nil
}

// rootClaimStep and childClaimStep turn what one token was refused for (a
// claimError's name) into the draft-02 step of the token's position. The ""
// entry is the payload as a whole, and the fallback for any other name.
var rootClaimStep = map[string]string{
	"": "3b", "iat": "3b", "exp": "3b", "del_depth": "3c", "par_hash": "3d",
	expAfterIat: "3g", "del_max_depth": "3i", "jti": "3j", "iss": "3k", "cnf": "3l",
	"authorization_details": "3m", aatEntry: "3m", constraintValues: "3n",
}

var childClaimStep = map[string]string{
	"": "4b", "jti": "4b1", "cnf": "4b2", "authorization_details": "4b3",
	"del_depth": "4b4", "del_max_depth": "4b4", "iss": "4b5", "par_hash": "4b5",
	"iat": "4b5", "exp": "4b5", expAfterIat: "4l", aatEntry: "4n", constraintValues: "4o",
}

// popClaimStep is the same for the PoP JWT: its claims are 7c's, apart from the
// payload as a whole (7b, where its claims are parsed) and aat_aud (7d).
var popClaimStep = map[string]string{"": "7b", "aat_aud": "7d", "*": "7c"}

func tokenStep(table map[string]string, err error) string {
	var ce *claimError
	name := ""
	if errors.As(err, &ce) {
		name = ce.claim
	}
	if step, ok := table[name]; ok {
		return step
	}
	if step, ok := table["*"]; ok {
		return step
	}
	return table[""]
}

// project maps a verified token onto the domain. The thumbprint URI is computed
// here rather than in core because only this layer knows what a JWK is; §3.3
// parsing and MAX_CONSTRAINT_DEPTH (steps 3n, 4o) come from core.
func project(t *Token) (*core.Token, error) { return projectClaims(t.Claims) }

// projectClaims is project over claims that are not (yet) a signed token. Derive
// needs it: the child it is about to mint must be checked against the parent
// before it is signed, and until it is signed there is no Token to project.
func projectClaims(t Claims) (*core.Token, error) {
	uri, err := t.Confirmation.JWK.ThumbprintURI()
	if err != nil {
		return nil, claimErr("cnf", core.Deny("§7 steps 3l, 4b2", "aat: cnf.jwk: %w", err))
	}
	// Steps 3n and 4o include draft-02 §3.4's admissibility rule, checked over
	// the constraint maps' bytes as signed. It is the one place a token's
	// numbers are held to it: a number anywhere else is not an argument or a
	// constraint value (FINDINGS G3).
	caps, err := core.ParseCapabilities(t.AuthorizationDetails, jcs.CheckNumbers)
	if err != nil {
		if core.IsConstraintError(err) {
			return nil, claimErr(constraintValues, err)
		}
		return nil, claimErr(aatEntry, err)
	}
	return &core.Token{
		JTI:          t.JTI,
		Issuer:       t.Issuer,
		IssuedAt:     t.IssuedAt,
		Expires:      t.Expires,
		Depth:        t.DelegationDepth,
		MaxDepth:     t.MaxDelegationDepth,
		HolderKeyURI: uri,
		Caps:         caps,
	}, nil
}

// verifyPoP is §7 step 7 and the §5.3 rejection list (I6).
// checkChainAudience is step 6c. Every aud in the chain is checked, so a
// holder further down need not know where the chain will be presented: one
// token naming another enforcement point is enough to refuse it here.
func (v *Verifier) checkChainAudience(toks []*Token) error {
	carried := false
	for i, tok := range toks {
		if tok.Claims.Audience == nil {
			continue
		}
		carried = true
		var values []string
		var one string
		if err := json.Unmarshal(tok.Claims.Audience, &one); err == nil {
			values = []string{one}
		} else if err := json.Unmarshal(tok.Claims.Audience, &values); err != nil || values == nil {
			return core.DenyAt("6c", "draft-02 §8 step 6c",
				"aat: chain[%d] aud %s is not a string or an array of strings", i, tok.Claims.Audience)
		}
		// Exact comparison (draft-02 §3.2). With no identifier configured,
		// no value identifies this enforcement point.
		if v.Audience == "" || !slices.Contains(values, v.Audience) {
			return core.DenyAt("6c", "draft-02 §8 step 6c",
				"aat: chain[%d] aud %s does not identify this enforcement point %q", i, tok.Claims.Audience, v.Audience)
		}
	}
	if !carried && v.RequireChainAudience {
		return core.DenyAt("6c", "draft-02 §8 step 6c",
			"aat: no token in the chain carries aud, and this enforcement point requires chain audience restriction")
	}
	return nil
}

// verifyPoPSignature is steps 7a and 7b: the PoP verifies under the leaf
// holder's key, and only then are its claims parsed.
func verifyPoPSignature(compact string, leaf *Token) (*PoP, error) {
	if half, err := verifySignature(compact, PoPType, leaf.Claims.Confirmation.JWK); err != nil {
		return nil, core.DenyAt("7"+half, "§7 steps 7a-7b, I6", "aat: PoP: %w", err)
	}
	pop, err := ParsePoP(compact)
	if err != nil {
		return nil, core.DenyAt(tokenStep(popClaimStep, err), "§7 steps 7a-7b, I6", "aat: PoP: %w", err)
	}
	return pop, nil
}

// checkPoP is steps 7c to 7h, over a PoP whose signature has verified.
func (v *Verifier) checkPoP(pop *PoP, leaf *Token, tool string, args map[string]any, now int64) error {
	// 7c. leaf.Claims.JTI comes from a verified token, not from step 2c.
	if pop.Claims.TokenID != leaf.Claims.JTI {
		return core.DenyAt("7c", "§7 step 7c", "aat: PoP aat_id %q is not the leaf jti %q",
			pop.Claims.TokenID, leaf.Claims.JTI)
	}
	// 7c, aat_hash: the proof names this leaf token instance, not merely its
	// jti, which a sibling derived by the same holder can share.
	if want := ParentHash(leaf); pop.Claims.AATHash != want {
		return core.DenyAt("7c", "§7 step 7c", "aat: PoP aat_hash %q is not the leaf's %q",
			pop.Claims.AATHash, want)
	}
	// 7d. A present aat_aud must identify this enforcement point whatever the
	// policy says; the policy decides only whether an absent one is
	// acceptable.
	switch {
	case pop.Claims.Audience != "" && pop.Claims.Audience != v.Audience:
		return core.DenyAt("7d", "§7 step 7d", "aat: PoP aat_aud %q does not identify this enforcement point %q",
			pop.Claims.Audience, v.Audience)
	case pop.Claims.Audience == "" && v.RequirePoPAudience:
		return core.DenyAt("7d", "§7 step 7d",
			"aat: PoP carries no aat_aud, and this enforcement point requires PoP audience binding")
	}
	// 7e. Exact string comparison, per §3.3.1: no normalization of any kind.
	if pop.Claims.Tool != tool {
		return core.DenyAt("7e", "§7 step 7e, §3.3.1", "aat: PoP aat_tool %q is not the invoked tool %q",
			pop.Claims.Tool, tool)
	}
	// 7f.
	if err := sameCanonicalArgs(pop, args); err != nil {
		return err
	}
	// 7g.
	if v.PoPSkew <= 0 {
		return core.Deny("§5.3", "aat: PoPSkew is %d; a finite positive tolerance window is required",
			v.PoPSkew)
	}
	if delta := pop.Claims.IssuedAt - now; delta > v.PoPSkew || delta < -v.PoPSkew {
		return core.DenyAt("7g", "§7 step 7g, §5.3",
			"aat: PoP iat %d is %ds from now %d, outside the ±%ds tolerance",
			pop.Claims.IssuedAt, delta, now, v.PoPSkew)
	}
	// 7h. A nonce is not single-use: every proof may carry one this
	// enforcement point still accepts. Stopping one proof from being accepted
	// twice is 7i's job.
	if v.AcceptNonce != nil {
		if pop.Claims.Nonce == "" {
			return core.DenyAt("7h", "draft-02 §8 step 7h, §9.5",
				"aat: PoP carries no nonce, and this enforcement point requires one")
		}
		if !v.AcceptNonce(pop.Claims.Nonce) {
			return core.DenyAt("7h", "draft-02 §8 step 7h, §9.5",
				"aat: PoP nonce %q is not one this enforcement point issued and still accepts", pop.Claims.Nonce)
		}
	}
	return nil
}

// sameCanonicalArgs is §7 step 7f: pop_jwt.hta and the invocation args must
// agree as JCS byte sequences.
//
// Both sides are canonicalized independently and the BYTES are compared. Not
// the raw JSON, which two conformant producers spell differently for the same
// value; not the decoded maps, because reflect.DeepEqual over any would give
// this security check its own private notion of equality, distinct from the one
// the signature covers. hta is read back out of the payload rather than
// re-marshalled from PoPClaims.Args so that what is compared is what was signed.
func sameCanonicalArgs(pop *PoP, args map[string]any) error {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(pop.Payload(), &payload); err != nil {
		return core.DenyAt("7f", "§7 step 7f", "aat: PoP payload: %w", err)
	}
	hta, ok := payload["hta"]
	if !ok {
		return core.DenyAt("7c", "§5.2 Table 4", "aat: PoP has no hta member")
	}
	// Every number in hta, as written in the PoP, is admissible (draft-02
	// step 7f): a literal that JCS would collapse onto another value makes the
	// comparison below unable to tell two arguments apart.
	if err := jcs.CheckNumbers(hta); err != nil {
		return core.DenyAt("7f", "§7 step 7f", "aat: PoP hta: %w", err)
	}
	htaCanonical, err := jcs.Canonicalize(hta)
	if err != nil {
		return core.DenyAt("7f", "§7 step 7f", "aat: canonicalize PoP hta: %w", err)
	}

	if args == nil {
		args = map[string]any{}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return core.DenyAt("7f", "§7 step 7f", "aat: marshal invocation args: %w", err)
	}
	argsCanonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return core.DenyAt("7f", "§7 step 7f", "aat: canonicalize invocation args: %w", err)
	}

	if !bytes.Equal(htaCanonical, argsCanonical) {
		return core.DenyAt("7f", "§7 step 7f", "aat: PoP hta does not match the invocation arguments: "+
			"hta canonicalizes to %s, args to %s", htaCanonical, argsCanonical)
	}
	return nil
}

// extractJTI is §7 step 2c: decode the base64url payload segment and read only
// the jti string, before any signature has been verified.
//
// Nothing else is read out. The draft permits this single extraction for cycle
// detection and requires the result be treated as untrusted until that token's
// signature verifies — which is why the returned value never leaves the
// duplicate-detection set in Verify.
func extractJTI(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWS compact serialization")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("payload is not base64url: %w", err)
	}
	var probe struct {
		JTI *string `json:"jti"`
	}
	if err := exactjson.Unmarshal(payload, &probe); err != nil {
		return "", fmt.Errorf("payload is not valid JSON: %w", err)
	}
	if probe.JTI == nil {
		return "", errors.New("payload has no string-valued jti")
	}
	if *probe.JTI == "" {
		return "", errors.New("payload jti is empty")
	}
	return *probe.JTI, nil
}
