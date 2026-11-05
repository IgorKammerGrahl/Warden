package aat

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/igorkg/warden/internal/aat/jws"
	"github.com/igorkg/warden/internal/core"
)

// The clock every chain test runs against. Fixed so that iat/exp are literals
// in the fixtures and a failure never depends on wall time.
const chainNow int64 = 1741600100

// hop is one token in a test chain: the claims, the key that signs it (the
// parent holder's, per I1), and the key it names as its own holder in cnf.jwk.
type hop struct {
	claims Claims
	signer ed25519.PrivateKey
	holder ed25519.PrivateKey

	// omitParentHash stops mint from filling par_hash in, which is the only way
	// to build the §7 step 4b5 case: a derived token with no par_hash at all.
	omitParentHash bool

	// forge signs the claims exactly as written, past Mint's issuance guards.
	// Mint refuses to sign a token whose par_hash and del_depth disagree about
	// its position, which is precisely the shape the position tests need on the
	// wire. That guard is issuance-side; the point of these tests is that §7
	// catches the same shape when someone else signs it.
	forge bool
}

// mintRaw is Mint without the issuance guards. It still routes through Parse,
// so the token is structurally valid — only its position in a chain is wrong.
func mintRaw(t testing.TB, c Claims, key ed25519.PrivateKey) *Token {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("mintRaw: marshal: %v", err)
	}
	compact, err := jws.Sign(jws.Header{Alg: jws.Ed25519, Typ: TokenType}, raw, key)
	if err != nil {
		t.Fatalf("mintRaw: sign: %v", err)
	}
	tok, err := Parse(compact)
	if err != nil {
		t.Fatalf("mintRaw: parse: %v", err)
	}
	return tok
}

// chainFixture is a three-token chain plus everything a test needs to bend one
// link of it: root issuer -> orchestrator -> worker.
type chainFixture struct {
	rootPriv, workerPriv ed25519.PrivateKey
	anchor               *JWK
	hops                 []hop
}

func thumbURI(t testing.TB, pub ed25519.PublicKey) string {
	t.Helper()
	uri, err := NewJWK(pub).ThumbprintURI()
	if err != nil {
		t.Fatalf("ThumbprintURI: %v", err)
	}
	return uri
}

func details(entries ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(entries))
	for i, e := range entries {
		out[i] = json.RawMessage(e)
	}
	return out
}

// caps builds one §3.3 attenuating_agent_token entry from a tools-map literal.
func caps(tools string) string {
	return `{"type":"attenuating_agent_token","tools":` + tools + `}`
}

const (
	// The root authorizes two tools. read_file is constrained (closed-world:
	// path and mode are the required invocation shape), list_dir is
	// unconstrained (open-world).
	rootTools = `{"read_file":{"path":{"constraint_type":"one_of",` +
		`"values":["/data/q3.pdf","/data/q4.pdf","/etc/shadow"]},` +
		`"mode":{"constraint_type":"exact","value":"r"}},` +
		`"list_dir":{}}`
	// The orchestrator drops list_dir and narrows path to two of the three.
	midTools = `{"read_file":{"path":{"constraint_type":"one_of",` +
		`"values":["/data/q3.pdf","/data/q4.pdf"]},` +
		`"mode":{"constraint_type":"exact","value":"r"}}}`
	// The worker narrows path to exactly one file.
	leafTools = `{"read_file":{"path":{"constraint_type":"exact","value":"/data/q3.pdf"},` +
		`"mode":{"constraint_type":"exact","value":"r"}}}`
)

// newChainFixture builds the happy-path three-token chain.
func newChainFixture(t testing.TB) *chainFixture {
	t.Helper()
	rootPriv, rootPub := keypair(t)
	midPriv, midPub := keypair(t)
	workerPriv, workerPub := keypair(t)

	f := &chainFixture{rootPriv: rootPriv, workerPriv: workerPriv, anchor: NewJWK(rootPub)}
	f.hops = []hop{
		{
			claims: Claims{
				JTI:                  "01957a41-0081-7c20-bf3a-00a0c91e0001",
				Issuer:               rootIssuer,
				IssuedAt:             chainNow - 100,
				Expires:              chainNow + 3600,
				Confirmation:         Confirmation{JWK: NewJWK(rootPub)},
				DelegationDepth:      0,
				MaxDelegationDepth:   3,
				AuthorizationDetails: details(caps(rootTools)),
			},
			signer: rootPriv,
			holder: rootPriv,
		},
		{
			claims: Claims{
				JTI:                  "01957a41-0081-7c20-bf3a-00a0c91e0002",
				Issuer:               thumbURI(t, rootPub),
				IssuedAt:             chainNow - 50,
				Expires:              chainNow + 1800,
				Confirmation:         Confirmation{JWK: NewJWK(midPub)},
				DelegationDepth:      1,
				MaxDelegationDepth:   3,
				AuthorizationDetails: details(caps(midTools)),
			},
			signer: rootPriv, // the parent HOLDER signs the child (I1)
			holder: midPriv,
		},
		{
			claims: Claims{
				JTI:                  "01957a41-0081-7c20-bf3a-00a0c91e0003",
				Issuer:               thumbURI(t, midPub),
				IssuedAt:             chainNow - 10,
				Expires:              chainNow + 900,
				Confirmation:         Confirmation{JWK: NewJWK(workerPub)},
				DelegationDepth:      2,
				MaxDelegationDepth:   2,
				AuthorizationDetails: details(caps(leafTools)),
			},
			signer: midPriv,
			holder: workerPriv,
		},
	}
	return f
}

// mint signs the fixture's hops in order, filling in each par_hash from the
// token actually minted for the parent. A test that wants a broken par_hash
// overrides it after this returns.
func (f *chainFixture) mint(t testing.TB) []string {
	t.Helper()
	compact := make([]string, len(f.hops))
	var parent *Token
	for i, h := range f.hops {
		c := h.claims
		if i > 0 && c.ParentHash == "" && !h.omitParentHash {
			c.ParentHash = ParentHash(parent)
		}
		var tok *Token
		if h.forge {
			tok = mintRaw(t, c, h.signer)
		} else {
			var err error
			if tok, err = Mint(c, h.signer); err != nil {
				t.Fatalf("Mint hop %d: %v", i, err)
			}
		}
		compact[i] = tok.Compact()
		parent = tok
	}
	return compact
}

func (f *chainFixture) verifier() *Verifier {
	return &Verifier{
		TrustAnchors: []TrustAnchor{{Issuer: rootIssuer, Key: f.anchor}},
		Limits:       core.DefaultLimits,
		PoPSkew:      DefaultPoPSkew,
		Now:          func() int64 { return chainNow },
	}
}

// pop signs a PoP JWT under the worker's key for the leaf of the given chain.
func (f *chainFixture) pop(t testing.TB, chain []string, tool string, args map[string]any) string {
	t.Helper()
	leaf, err := Parse(chain[len(chain)-1])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	compact, err := SignPoP(PoPClaims{
		JTI:      "c980f2a1-4a37-4e88-bb3c-9defd37c0001",
		IssuedAt: chainNow,
		TokenID:  leaf.Claims.JTI,
		AATHash:  ParentHash(leaf),
		Tool:     tool,
		Args:     args,
	}, f.hops[len(chain)-1].holder)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	return compact
}

var goodArgs = map[string]any{"path": "/data/q3.pdf", "mode": "r"}

// TestChainVerifies is the milestone's exit criterion: a three-token chain
// mints and verifies end to end, PoP included.
func TestChainVerifies(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	if err := f.verifier().Verify(chain, "read_file", goodArgs, f.pop(t, chain, "read_file", goodArgs)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// denies runs a mutated fixture and requires a DENY mentioning want.
func denies(t *testing.T, f *chainFixture, tool string, args map[string]any, want string) {
	t.Helper()
	chain := f.mint(t)
	err := f.verifier().Verify(chain, tool, args, f.pop(t, chain, tool, args))
	if err == nil {
		t.Fatalf("Verify permitted; want DENY mentioning %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("Verify error = %v, want one mentioning %q", err, want)
	}
	// Every DENY must be attributable. ARCHITECTURE §6 makes the citation the
	// substance of the audit trace, so a denial that cannot name the clause it
	// fired on is a bug in the check, not a gap in the log format — and this
	// helper runs on every I1-I6 denial in the file, which is what keeps a
	// newly added check from arriving uncited.
	if ref := core.RefOf(err); ref == "" {
		t.Errorf("Verify error = %v carries no core.Denial; the trace would have no ref", err)
	}
}

// I1: delegation authority. Two ways to break it, and both must DENY: the
// child's iss naming a key that is not the parent holder's, and the child
// signed by a key that is not the parent holder's.
func TestDenyI1IssuerMismatch(t *testing.T) {
	f := newChainFixture(t)
	_, strangerPub := keypair(t)
	f.hops[2].claims.Issuer = thumbURI(t, strangerPub)
	denies(t, f, "read_file", goodArgs, "step 4c, I1")
}

func TestDenyI1SignedByStranger(t *testing.T) {
	f := newChainFixture(t)
	strangerPriv, _ := keypair(t)
	f.hops[2].signer = strangerPriv
	denies(t, f, "read_file", goodArgs, "steps 4a-4b, I1")
}

// Table 1's position-dependent rules, each cited at the step that knows the
// position. Parse cannot check any of these on one token without guessing which
// end of the chain it came from, and a guess names the wrong defect: see the
// comment on Claims.validate.
func TestDenyRootCarriesParHash(t *testing.T) {
	f := newChainFixture(t)
	f.hops[0].claims.ParentHash = strings.Repeat("A", 43)
	f.hops[0].forge = true
	denies(t, f, "read_file", goodArgs, "step 3d")
}

func TestDenyRootNonZeroDepth(t *testing.T) {
	f := newChainFixture(t)
	f.hops[0].claims.DelegationDepth = 3
	f.hops[0].forge = true
	denies(t, f, "read_file", goodArgs, "step 3c")
}

func TestDenyDerivedOmitsParHash(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].omitParentHash = true
	f.hops[2].forge = true
	denies(t, f, "read_file", goodArgs, "step 4b5")
}

// A parent at del_depth == del_max_depth is terminal (§4.3): the child's depth
// clears its own ceiling but not its parent's, so 4e is the clause, not 4m.
func TestDenyTerminalParentDelegates(t *testing.T) {
	f := newChainFixture(t)
	f.hops[1].claims.MaxDelegationDepth = 1
	f.hops[2].claims.MaxDelegationDepth = 1
	f.hops[2].forge = true
	denies(t, f, "read_file", goodArgs, "step 4e, I2")
}

// I2: depth monotonicity. A child that skips a depth, and a child that raises
// the ceiling its parent set.
func TestDenyI2DepthSkip(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.DelegationDepth = 3
	f.hops[2].claims.MaxDelegationDepth = 3
	denies(t, f, "read_file", goodArgs, "step 4d, I2")
}

func TestDenyI2RaisedCeiling(t *testing.T) {
	f := newChainFixture(t)
	f.hops[1].claims.MaxDelegationDepth = 9
	denies(t, f, "read_file", goodArgs, "step 4g, I2")
}

// I3: TTL monotonicity. A child outliving its parent.
func TestDenyI3ChildOutlivesParent(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.Expires = f.hops[1].claims.Expires + 1
	denies(t, f, "read_file", goodArgs, "step 4h, I3")
}

func TestDenyI3ChildPredatesParent(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.IssuedAt = f.hops[1].claims.IssuedAt - 1
	denies(t, f, "read_file", goodArgs, "step 4j, I3")
}

// I4: capability monotonicity. Three distinct ways to widen authority.
func TestDenyI4AddsTool(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"exact","value":"/data/q3.pdf"},` +
			`"mode":{"constraint_type":"exact","value":"r"}},` +
			`"write_file":{}}`))
	denies(t, f, "read_file", goodArgs, "step 4p1, I4")
}

func TestDenyI4WidensConstraint(t *testing.T) {
	f := newChainFixture(t)
	// The orchestrator had dropped /etc/shadow; the worker puts it back.
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"one_of",` +
			`"values":["/data/q3.pdf","/etc/shadow"]},` +
			`"mode":{"constraint_type":"exact","value":"r"}}}`))
	denies(t, f, "read_file", goodArgs, "step 4p4, I4")
}

// 4p2: mode is required in the parent, so the child may not drop it, and the
// parent has no "*", so the child may not add a key. Dropping mode would let
// the worker invoke read_file without the argument the orchestrator required.
func TestDenyI4DropsConstrainedKey(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"exact","value":"/data/q3.pdf"}}}`))
	denies(t, f, "read_file", goodArgs, "step 4p2, I4")
}

func TestDenyI4AddsConstrainedKey(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"exact","value":"/data/q3.pdf"},` +
			`"mode":{"constraint_type":"exact","value":"r"},` +
			`"encoding":{"constraint_type":"wildcard"}}}`))
	denies(t, f, "read_file", goodArgs, "step 4p2, I4")
}

// The root's list_dir map is empty, which is {"*": wildcard} (draft-02 §3.3),
// so a child MAY name keys there: 4p2 admits them under the parent's "*".
func TestPermitI4OpenWorldParentGainsKeys(t *testing.T) {
	f := newChainFixture(t)
	f.hops[1].claims.AuthorizationDetails = details(caps(
		`{"list_dir":{"path":{"constraint_type":"wildcard"}}}`))
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"list_dir":{"path":{"constraint_type":"exact","value":"/data"}}}`))

	chain := f.mint(t)
	args := map[string]any{"path": "/data"}
	if err := f.verifier().Verify(chain, "list_dir", args, f.pop(t, chain, "list_dir", args)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// I5: cryptographic linkage. A par_hash committing to the wrong parent
// instance, with everything else — signature, issuer, depth — still valid.
func TestDenyI5WrongParentHash(t *testing.T) {
	f := newChainFixture(t)
	sibling := f.hops[1].claims
	sibling.JTI = "01957a41-0081-7c20-bf3a-00a0c91e0009"
	sibling.ParentHash = ParentHash(mustMint(t, f.hops[0].claims, f.rootPriv))
	f.hops[2].claims.ParentHash = ParentHash(mustMint(t, sibling, f.rootPriv))
	denies(t, f, "read_file", goodArgs, "step 4q, I5")
}

func mustMint(t testing.TB, c Claims, key ed25519.PrivateKey) *Token {
	t.Helper()
	tok, err := Mint(c, key)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	return tok
}

// I6: proof of possession. A PoP signed by a key that is not the leaf holder's.
// TestDenyWrongTyp is draft-02 §3.5 explicit typing, checked with the alg at
// steps 3a, 4a and 7a: a token is "aat+jwt", a PoP JWT is "aat-pop+jwt", and
// an absent typ is not either. Each case re-signs one JWS with its own key, so
// the signature verifies and typ is the only fault.
func TestDenyWrongTyp(t *testing.T) {
	f := newChainFixture(t)
	resign := func(compact, typ string, key ed25519.PrivateKey) string {
		t.Helper()
		msg, err := jws.Parse(compact)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		out, err := jws.Sign(jws.Header{Alg: jws.Ed25519, Typ: typ}, msg.Payload, key)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return out
	}
	const popSlot = -1
	for _, tc := range []struct {
		name            string
		hop             int
		typ, want, step string
	}{
		{"root without typ", 0, "", "steps 3a-3b", "3a"},
		{"root typed as a PoP", 0, PoPType, "steps 3a-3b", "3a"},
		{"leaf without typ", 2, "", "steps 4a-4b", "4a"},
		{"leaf typed as a plain JWT", 2, "JWT", "steps 4a-4b", "4a"},
		{"PoP without typ", popSlot, "", "steps 7a-7b", "7a"},
		{"an AAT in the PoP slot", popSlot, TokenType, "steps 7a-7b", "7a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := f.mint(t)
			pop := f.pop(t, chain, "read_file", goodArgs)
			if tc.hop == popSlot {
				pop = resign(pop, tc.typ, f.hops[2].holder)
			} else {
				chain[tc.hop] = resign(chain[tc.hop], tc.typ, f.hops[tc.hop].signer)
			}
			err := f.verifier().Verify(chain, "read_file", goodArgs, pop)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "typ") {
				t.Errorf("Verify error = %v, want a typ denial citing %q", err, tc.want)
			}
			if step := core.StepOf(err); step != tc.step {
				t.Errorf("step = %q, want %q", step, tc.step)
			}
		})
	}
}

// TestDenialsNameTheDraft02Step: each denial carries the draft-02 §8 step it
// failed at as data. Position-dependent cases (a bad constraint at the root
// and in a derived token) prove the chain verifier, not the shared check,
// chose the step.
func TestDenialsNameTheDraft02Step(t *testing.T) {
	strangerPriv, strangerPub := keypair(t)
	bogus := `{"type":"attenuating_agent_token","tools":{"read_file":{"path":{"constraint_type":"bogus"}}}}`
	for _, tc := range []struct {
		name   string
		mutate func(f *chainFixture)
		tool   string
		popFor string
		want   string
	}{
		{"root del_depth not 0", func(f *chainFixture) {
			f.hops[0].claims.DelegationDepth, f.hops[0].forge = 1, true
		}, "read_file", "read_file", "3c"},
		{"constraint the root cannot parse", func(f *chainFixture) {
			f.hops[0].claims.AuthorizationDetails, f.hops[0].forge = details(bogus), true
		}, "read_file", "read_file", "3n"},
		{"child signed by a stranger", func(f *chainFixture) { f.hops[2].signer = strangerPriv },
			"read_file", "read_file", "4b"},
		{"child iss names a stranger", func(f *chainFixture) {
			f.hops[2].claims.Issuer = thumbURI(t, strangerPub)
		}, "read_file", "read_file", "4c"},
		{"constraint a derived token cannot parse", func(f *chainFixture) {
			f.hops[1].claims.AuthorizationDetails, f.hops[1].forge = details(bogus), true
		}, "read_file", "read_file", "4o"},
		{"tool the leaf does not authorize", func(*chainFixture) {}, "delete_file", "delete_file", "6b"},
		{"PoP for another tool", func(*chainFixture) {}, "read_file", "list_dir", "7e"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t)
			tc.mutate(f)
			chain := f.mint(t)
			err := f.verifier().Verify(chain, tc.tool, goodArgs, f.pop(t, chain, tc.popFor, goodArgs))
			if got := core.StepOf(err); err == nil || got != tc.want {
				t.Errorf("Verify error = %v, step %q; want step %q", err, got, tc.want)
			}
		})
	}
}

// TestRootIssuerMustNameTheVerifyingAnchor is draft-02 step 3k: the key that
// verified the root vouches for the issuer it is configured under, not for
// whichever issuer the root names. The fixture's root names rootIssuer.
func TestRootIssuerMustNameTheVerifyingAnchor(t *testing.T) {
	_, otherPub := keypair(t)
	const other = "https://other.example"
	for _, tc := range []struct {
		name    string
		anchors func(f *chainFixture) []TrustAnchor
		want    string // the step of the denial, "" for PERMIT
	}{
		{"root key configured under another issuer", func(f *chainFixture) []TrustAnchor {
			return []TrustAnchor{{Issuer: other, Key: f.anchor}}
		}, "3k"},
		{"root names an anchor whose key did not sign it", func(f *chainFixture) []TrustAnchor {
			return []TrustAnchor{{Issuer: other, Key: f.anchor}, {Issuer: rootIssuer, Key: NewJWK(otherPub)}}
		}, "3k"},
		{"one key under two issuers, root names the second", func(f *chainFixture) []TrustAnchor {
			return []TrustAnchor{{Issuer: other, Key: f.anchor}, {Issuer: rootIssuer, Key: f.anchor}}
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t)
			chain := f.mint(t)
			v := f.verifier()
			v.TrustAnchors = tc.anchors(f)
			err := v.Verify(chain, "read_file", goodArgs, f.pop(t, chain, "read_file", goodArgs))
			if got := core.StepOf(err); (err == nil) != (tc.want == "") || got != tc.want {
				t.Errorf("Verify error = %v, step %q; want step %q", err, got, tc.want)
			}
		})
	}
}

func TestDenyI6PoPSignedByStranger(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	strangerPriv, _ := keypair(t)
	popJWT, err := SignPoP(PoPClaims{
		JTI:      "c980f2a1-4a37-4e88-bb3c-9defd37c0002",
		IssuedAt: chainNow,
		TokenID:  leaf.Claims.JTI,
		AATHash:  ParentHash(leaf),
		Tool:     "read_file",
		Args:     goodArgs,
	}, strangerPriv)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	err = f.verifier().Verify(chain, "read_file", goodArgs, popJWT)
	if err == nil {
		t.Fatal("Verify permitted a PoP signed by a stranger")
	}
	if !strings.Contains(err.Error(), "I6") {
		t.Errorf("Verify error = %v, want one mentioning I6", err)
	}
}

// §5.3: chain verification completes BEFORE the PoP is evaluated, and a valid
// PoP over an invalid chain MUST NOT authorize. The PoP here is impeccable —
// right key, right jti, right tool, right args, right clock — and the chain is
// broken at I4. The failure must name the chain, not the PoP.
func TestPoPDoesNotRescueAnInvalidChain(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"one_of",` +
			`"values":["/data/q3.pdf","/etc/shadow"]},` +
			`"mode":{"constraint_type":"exact","value":"r"}}}`))
	chain := f.mint(t)
	popJWT := f.pop(t, chain, "read_file", goodArgs)

	err := f.verifier().Verify(chain, "read_file", goodArgs, popJWT)
	if err == nil {
		t.Fatal("Verify permitted an invalid chain carrying a valid PoP")
	}
	if !strings.Contains(err.Error(), "I4") {
		t.Errorf("Verify error = %v, want the I4 chain failure, not a PoP failure", err)
	}
}

// §7 step 2c: token-instance cycle detection, on jti extracted before any
// signature is verified.
func TestDenyRepeatedJTI(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.JTI = f.hops[1].claims.JTI
	denies(t, f, "read_file", goodArgs, "step 2c")
}

// §7 step 5 is labelled "(Defense in depth)" by the draft, and it is: step 3c
// pins the root at del_depth 0 and step 4d increments by exactly one at every
// link, so len(chain) == leaf.del_depth + 1 holds for every chain that reaches
// it. There is no chain that fails step 5 and passes steps 3 and 4, which is
// why this test asserts the truncation is ACCEPTED rather than denied — a
// prefix of a valid chain is a valid chain, and step 5 agrees.
func TestChainPrefixIsItselfAValidChain(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)[:2]
	args := map[string]any{"path": "/data/q3.pdf", "mode": "r"}
	if err := f.verifier().Verify(chain, "read_file", args, f.pop(t, chain, "read_file", args)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// §7 step 3b: a root that verifies under no trust anchor.
func TestDenyUntrustedRoot(t *testing.T) {
	f := newChainFixture(t)
	_, strangerPub := keypair(t)
	f.anchor = NewJWK(strangerPub)
	denies(t, f, "read_file", goodArgs, "no trust anchor")
}

// §7 step 6a: a leaf carrying zero attenuating_agent_token entries. Legal for a
// non-leaf (the empty capability set), never for a leaf.
func TestDenyLeafWithoutCapabilityEntry(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details()
	denies(t, f, "read_file", goodArgs, "step 6a")
}

// The other half of the same rule: a non-leaf MAY carry zero entries, and then
// authorizes nothing, so its descendants authorize nothing either.
func TestDenyEmptyCapabilityParentCannotRegrant(t *testing.T) {
	f := newChainFixture(t)
	f.hops[1].claims.AuthorizationDetails = details()
	denies(t, f, "read_file", goodArgs, "step 4p1, I4")
}

func TestEmptyCapabilityMidChainIsAcceptedUntilTheLeafNeedsIt(t *testing.T) {
	f := newChainFixture(t)
	f.hops[1].claims.AuthorizationDetails = details()
	f.hops[2].claims.AuthorizationDetails = details()
	// The link is valid (empty derives empty); the DENY comes from step 6a.
	denies(t, f, "read_file", goodArgs, "step 6a")
}

// §3.3: more than one attenuating_agent_token entry is invalid.
func TestDenyTwoCapabilityEntries(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(caps(leafTools), caps(leafTools))
	denies(t, f, "read_file", goodArgs, "more than one")
}

// §3.3: entries of other types are ignored, not rejected.
func TestOtherAuthorizationDetailsTypesAreIgnored(t *testing.T) {
	f := newChainFixture(t)
	f.hops[2].claims.AuthorizationDetails = details(
		`{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"123.50"}}`,
		caps(leafTools),
	)
	chain := f.mint(t)
	if err := f.verifier().Verify(chain, "read_file", goodArgs, f.pop(t, chain, "read_file", goodArgs)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// §7 step 6b, closed-world: an argument the constraint map does not name, and a
// constrained argument the invocation omits.
func TestDenyClosedWorldViolations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"unknown argument", map[string]any{"path": "/data/q3.pdf", "mode": "r", "follow": true},
			"not named in the constraint map"},
		{"omitted constrained argument", map[string]any{"path": "/data/q3.pdf"},
			"absent from the invocation"},
		{"value violates constraint", map[string]any{"path": "/data/q4.pdf", "mode": "r"},
			"does not satisfy its constraint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t)
			denies(t, f, "read_file", tc.args, tc.want)
		})
	}
}

// §7 step 7f: hta and args are compared as JCS bytes, never as raw JSON. Two
// spellings of the same map must agree; a different map must not.
func TestPoPArgumentComparisonIsCanonical(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	// SignPoP canonicalizes, so hta reaches the wire in sorted-key form. The
	// invocation passes its args in the other order: the bytes differ before
	// canonicalization and must match after.
	popJWT := f.pop(t, chain, "read_file", map[string]any{"mode": "r", "path": "/data/q3.pdf"})
	if err := f.verifier().Verify(chain, "read_file",
		map[string]any{"path": "/data/q3.pdf", "mode": "r"}, popJWT); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestDenyPoPArgumentMismatch(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	// The PoP commits to q3; the invocation presents q4. Both satisfy nothing
	// the leaf forbids on their own terms, so only step 7f catches this.
	popJWT := f.pop(t, chain, "read_file", map[string]any{"path": "/data/q3.pdf", "mode": "r"})
	err := f.verifier().Verify(chain, "read_file",
		map[string]any{"path": "/data/q3.pdf", "mode": "rw"}, popJWT)
	if err == nil {
		t.Fatal("Verify permitted an invocation the PoP did not commit to")
	}
	if !strings.Contains(err.Error(), "does not satisfy its constraint") &&
		!strings.Contains(err.Error(), "step 7f") {
		t.Errorf("Verify error = %v, want a step 6b or 7f failure", err)
	}
}

// The one that step 7f exists for: args the leaf permits, but not the args the
// holder signed.
func TestDenyPoPCommitsToDifferentPermittedArgs(t *testing.T) {
	f := newChainFixture(t)
	// Widen the leaf so both spellings pass step 6b; only 7f separates them.
	f.hops[2].claims.AuthorizationDetails = details(caps(
		`{"read_file":{"path":{"constraint_type":"one_of",` +
			`"values":["/data/q3.pdf","/data/q4.pdf"]},` +
			`"mode":{"constraint_type":"exact","value":"r"}}}`))
	chain := f.mint(t)
	popJWT := f.pop(t, chain, "read_file", map[string]any{"path": "/data/q3.pdf", "mode": "r"})
	err := f.verifier().Verify(chain, "read_file",
		map[string]any{"path": "/data/q4.pdf", "mode": "r"}, popJWT)
	if err == nil {
		t.Fatal("Verify permitted args the PoP did not commit to")
	}
	if !strings.Contains(err.Error(), "step 7f") {
		t.Errorf("Verify error = %v, want a step 7f failure", err)
	}
}

// §7 steps 7c-7g.
func TestDenyPoPClaimFailures(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}

	base := PoPClaims{
		JTI:      "c980f2a1-4a37-4e88-bb3c-9defd37c0003",
		IssuedAt: chainNow,
		TokenID:  leaf.Claims.JTI,
		AATHash:  ParentHash(leaf),
		Tool:     "read_file",
		Args:     goodArgs,
	}
	const here = "https://tools.example.com"

	for _, tc := range []struct {
		name     string
		mutate   func(*PoPClaims)
		audience string // this enforcement point's identifier
		require  bool   // RequirePoPAudience
		want     string
	}{
		{"aat_id names another token", func(c *PoPClaims) {
			c.TokenID = "01957a41-0081-7c20-bf3a-00a0c91e0002"
		}, here, false, "step 7c"},
		{"aat_hash names another instance of the leaf", func(c *PoPClaims) {
			c.AATHash = ParentHash(mintRaw(t, f.hops[2].claims, f.hops[2].signer))
		}, here, false, "step 7c"},
		{"aat_tool names another tool", func(c *PoPClaims) {
			c.Tool = "list_dir"
		}, here, false, "step 7e"},
		{"iat outside the tolerance window", func(c *PoPClaims) {
			c.IssuedAt = chainNow + DefaultPoPSkew + 1
		}, here, false, "step 7g"},
		{"audience required and absent", func(*PoPClaims) {}, here, true, "step 7d"},
		{"aat_aud names another enforcement point, no policy", func(c *PoPClaims) {
			c.Audience = "https://elsewhere.example"
		}, here, false, "step 7d"},
		{"aat_aud present, no identifier configured", func(c *PoPClaims) {
			c.Audience = here
		}, "", false, "step 7d"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			popJWT, err := SignPoP(c, f.workerPriv)
			if err != nil {
				t.Fatalf("SignPoP: %v", err)
			}
			v := f.verifier()
			v.Audience, v.RequirePoPAudience = tc.audience, tc.require
			err = v.Verify(chain, "read_file", goodArgs, popJWT)
			if err == nil {
				t.Fatalf("Verify permitted; want DENY mentioning %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Verify error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

// signPoPPayload signs a PoP payload exactly as written, for the cases that
// SignPoP, which always produces canonical JSON from a struct, cannot express.
func signPoPPayload(t *testing.T, payload string, key ed25519.PrivateKey) string {
	t.Helper()
	compact, err := jws.Sign(jws.Header{Alg: jws.Ed25519, Typ: PoPType}, []byte(payload), key)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return compact
}

// TestPoPPayloadNeedNotBeJCS: draft-02 dropped the requirement that a PoP
// payload be JCS-canonical (FINDINGS G1). Members out of order and spaces
// after separators verify like the canonical form.
func TestPoPPayloadNeedNotBeJCS(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	payload := `{"jti": "c980f2a1-4a37-4e88-bb3c-9defd37c0005", "iat": ` + fmt.Sprint(chainNow) +
		`, "aat_id": "` + leaf.Claims.JTI + `", "aat_hash": "` + ParentHash(leaf) +
		`", "aat_tool": "read_file", "hta": {"path": "/data/q3.pdf", "mode": "r"}}`
	if err := f.verifier().Verify(chain, "read_file", goodArgs, signPoPPayload(t, payload, f.workerPriv)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestPoPClaimNamesMatchExactly is the case-variant check PLAN-02 asked of the
// commit that dropped the PoP's JCS requirement, since only from here can a
// variant follow its exact claim in the payload. "aat_haſh" (U+017F) folds to
// aat_hash under Unicode simple folding; it must be an unknown member, so the
// exact aat_hash decides, whichever of the two carries the right value.
func TestPoPClaimNamesMatchExactly(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	right, wrong := ParentHash(leaf), ParentHash(mintRaw(t, f.hops[2].claims, f.hops[2].signer))
	payload := func(exact, variant string) string {
		return `{"jti":"c980f2a1-4a37-4e88-bb3c-9defd37c0006","iat":` + fmt.Sprint(chainNow) +
			`,"aat_id":"` + leaf.Claims.JTI + `","aat_hash":"` + exact + `","aat_haſh":"` + variant +
			`","aat_tool":"read_file","hta":{"path":"/data/q3.pdf","mode":"r"}}`
	}
	if err := f.verifier().Verify(chain, "read_file", goodArgs,
		signPoPPayload(t, payload(right, wrong), f.workerPriv)); err != nil {
		t.Errorf("exact aat_hash right, variant wrong: Verify = %v, want PERMIT", err)
	}
	err = f.verifier().Verify(chain, "read_file", goodArgs, signPoPPayload(t, payload(wrong, right), f.workerPriv))
	if core.StepOf(err) != "7c" {
		t.Errorf("exact aat_hash wrong, variant right: Verify = %v, want DENY at 7c", err)
	}
}

// TestPoPNonce is draft-02 step 7h. Where a nonce is required, the PoP must
// carry one the enforcement point accepts. Where none is required the claim is
// not looked at, whatever its value or shape (FINDINGS G6), since 7c lists the
// claims whose types it checks and nonce is not one of them.
func TestPoPNonce(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	const issued = "e1c8a7f4-3b2d-4c5e-9f6a-7b8c9d0e1f2a"
	accept := func(n string) bool { return n == issued }
	pop := func(nonce string) string { // nonce is the member's JSON, "" for none
		member := ""
		if nonce != "" {
			member = `,"nonce":` + nonce
		}
		return signPoPPayload(t, `{"jti":"c980f2a1-4a37-4e88-bb3c-9defd37c0007","iat":`+fmt.Sprint(chainNow)+
			`,"aat_id":"`+leaf.Claims.JTI+`","aat_hash":"`+ParentHash(leaf)+
			`","aat_tool":"read_file","hta":{"path":"/data/q3.pdf","mode":"r"}`+member+`}`, f.workerPriv)
	}

	for _, tc := range []struct {
		name     string
		nonce    string
		required bool
		want     string // "" for PERMIT, else the step that denies
	}{
		{"required, issued", `"` + issued + `"`, true, ""},
		{"required, absent", "", true, "7h"},
		{"required, not issued here", `"0b1c2d3e-0000-4000-8000-000000000000"`, true, "7h"},
		{"required, empty", `""`, true, "7h"},
		{"required, not a string", `42`, true, "7h"},
		{"required, null", `null`, true, "7h"},
		{"not required, carried anyway", `"` + issued + `"`, false, ""},
		{"not required, not a string", `{"x":1}`, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := f.verifier()
			if tc.required {
				v.AcceptNonce = accept
			}
			err := v.Verify(chain, "read_file", goodArgs, pop(tc.nonce))
			if got := core.StepOf(err); (err == nil) != (tc.want == "") || got != tc.want {
				t.Errorf("Verify = %v (step %q), want step %q", err, got, tc.want)
			}
		})
	}

	// SignPoP emits the claim and ParsePoP reads it back.
	compact, err := SignPoP(PoPClaims{
		JTI: "c980f2a1-4a37-4e88-bb3c-9defd37c0008", IssuedAt: chainNow, TokenID: leaf.Claims.JTI,
		AATHash: ParentHash(leaf), Tool: "read_file", Args: goodArgs, Nonce: issued,
	}, f.workerPriv)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	p, err := ParsePoP(compact)
	if err != nil {
		t.Fatalf("ParsePoP(SignPoP): %v", err)
	}
	if p.Claims.Nonce != issued {
		t.Fatalf("ParsePoP(SignPoP) nonce = %q, want %q", p.Claims.Nonce, issued)
	}
	v := f.verifier()
	v.AcceptNonce = accept
	if err := v.Verify(chain, "read_file", goodArgs, compact); err != nil {
		t.Errorf("Verify of a signed nonce = %v, want PERMIT", err)
	}
}

// TestPoPHTANumbersAreAdmissible is draft-02 step 7f's first half: hta
// 9007199254740993 canonicalizes to the same JCS as the argument
// 9007199254740992, so the comparison alone would accept a PoP that never
// committed to the value invoked.
func TestPoPHTANumbersAreAdmissible(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	payload := `{"jti":"c980f2a1-4a37-4e88-bb3c-9defd37c0007","iat":` + fmt.Sprint(chainNow) +
		`,"aat_id":"` + leaf.Claims.JTI + `","aat_hash":"` + ParentHash(leaf) +
		`","aat_tool":"read_file","hta":{"n":9007199254740993}}`
	pop, err := ParsePoP(signPoPPayload(t, payload, f.workerPriv))
	if err != nil {
		t.Fatalf("ParsePoP: %v", err)
	}
	err = sameCanonicalArgs(pop, map[string]any{"n": float64(9007199254740992)})
	if core.StepOf(err) != "7f" {
		t.Errorf("sameCanonicalArgs = %v, want DENY at 7f", err)
	}
}

// TestChainAudience is draft-02 step 6c: every token that carries aud must
// name this enforcement point, by exact comparison, with a string or an array
// of strings; and an enforcement point that requires a chain audience refuses
// a chain where no token carries one.
func TestChainAudience(t *testing.T) {
	const here = "https://tools.example.com"
	for _, tc := range []struct {
		name     string
		hop      int
		aud      string // raw JSON; "" leaves the claim out
		audience string // Verifier.Audience
		require  bool   // RequireChainAudience
		want     string // the step of the denial, "" for PERMIT
	}{
		{"leaf names this enforcement point", 2, `"` + here + `"`, here, false, ""},
		{"root names it in an array", 0, `["https://elsewhere.example","` + here + `"]`, here, true, ""},
		{"no aud, not required", 0, "", here, false, ""},
		{"a middle token names another enforcement point", 1, `"https://elsewhere.example"`, here, false, "6c"},
		{"array with a non-string value", 2, `["` + here + `",1]`, here, false, "6c"},
		{"aud is null", 2, `null`, here, false, "6c"},
		{"aud is a number", 2, `7`, here, false, "6c"},
		{"no aud, required", 0, "", here, true, "6c"},
		{"aud present, no identifier configured", 2, `"` + here + `"`, "", false, "6c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t)
			if tc.aud != "" {
				f.hops[tc.hop].claims.Audience = json.RawMessage(tc.aud)
			}
			chain := f.mint(t)
			v := f.verifier()
			v.Audience, v.RequireChainAudience = tc.audience, tc.require
			err := v.Verify(chain, "read_file", goodArgs, f.pop(t, chain, "read_file", goodArgs))
			if got := core.StepOf(err); (err == nil) != (tc.want == "") || got != tc.want {
				t.Errorf("Verify error = %v, step %q; want step %q", err, got, tc.want)
			}
		})
	}
}

func TestPoPAudienceBindingWhenRequired(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	leaf, err := Parse(chain[2])
	if err != nil {
		t.Fatalf("Parse leaf: %v", err)
	}
	const aud = "https://tools.example.com"
	popJWT, err := SignPoP(PoPClaims{
		JTI:      "c980f2a1-4a37-4e88-bb3c-9defd37c0004",
		IssuedAt: chainNow,
		TokenID:  leaf.Claims.JTI,
		AATHash:  ParentHash(leaf),
		Tool:     "read_file",
		Audience: aud,
		Args:     goodArgs,
	}, f.workerPriv)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	v := f.verifier()
	v.Audience, v.RequirePoPAudience = aud, true
	if err := v.Verify(chain, "read_file", goodArgs, popJWT); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// §7 steps 1, 2a, 2b: the structural gates before anything is parsed.
func TestDenySizeAndEmptyChain(t *testing.T) {
	f := newChainFixture(t)
	chain := f.mint(t)
	popJWT := f.pop(t, chain, "read_file", goodArgs)
	v := f.verifier()

	if err := v.Verify(nil, "read_file", goodArgs, popJWT); err == nil ||
		!strings.Contains(err.Error(), "step 1") {
		t.Errorf("empty chain: err = %v, want a step 1 denial", err)
	}

	t.Run("stack size", func(t *testing.T) {
		saved := MaxStackSize
		t.Cleanup(func() { MaxStackSize = saved })
		MaxStackSize = 100
		if err := v.Verify(chain, "read_file", goodArgs, popJWT); err == nil ||
			!strings.Contains(err.Error(), "MaxStackSize") {
			t.Errorf("err = %v, want a MaxStackSize denial", err)
		}
	})

	t.Run("token size", func(t *testing.T) {
		saved := MaxTokenSize
		t.Cleanup(func() { MaxTokenSize = saved })
		MaxTokenSize = 100
		if err := v.Verify(chain, "read_file", goodArgs, popJWT); err == nil ||
			!strings.Contains(err.Error(), "MaxTokenSize") {
			t.Errorf("err = %v, want a MaxTokenSize denial", err)
		}
	})
}

// A single-token chain: root and leaf are the same token, step 4 never runs,
// and §7's note says steps 3, 5, 6 and 7 must still carry the validation.
func TestSingleTokenChain(t *testing.T) {
	f := newChainFixture(t)
	f.hops = f.hops[:1]
	chain := f.mint(t)
	args := map[string]any{"path": "/data/q3.pdf", "mode": "r"}
	if err := f.verifier().Verify(chain, "read_file", args, f.pop(t, chain, "read_file", args)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// list_dir is open-world in the root, so any args go.
	if err := f.verifier().Verify(chain, "list_dir", map[string]any{"anything": 1.0},
		f.pop(t, chain, "list_dir", map[string]any{"anything": 1.0})); err != nil {
		t.Fatalf("Verify list_dir: %v", err)
	}
}

// §7 step 2c is a decode, not a claim parse: it must reject a payload it cannot
// read a jti out of, without ever touching a key.
func TestExtractJTI(t *testing.T) {
	for _, tc := range []struct {
		name, compact, want string
	}{
		{"not compact", "a.b", "compact serialization"},
		{"payload not base64url", "aGRy.!!!.c2ln", "base64url"},
		{"payload not JSON", "aGRy." + b64.EncodeToString([]byte("nope")) + ".c2ln", "valid JSON"},
		{"jti absent", "aGRy." + b64.EncodeToString([]byte(`{"iss":"x"}`)) + ".c2ln", "no string-valued jti"},
		{"jti not a string", "aGRy." + b64.EncodeToString([]byte(`{"jti":7}`)) + ".c2ln", "valid JSON"},
		{"jti empty", "aGRy." + b64.EncodeToString([]byte(`{"jti":""}`)) + ".c2ln", "jti is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := extractJTI(tc.compact); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Errorf("extractJTI err = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}
