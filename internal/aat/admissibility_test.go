package aat

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/igorkg/warden/internal/core"
)

// This file covers numbers in a token: where draft-02 §3.4's admissibility
// rule applies (constraint values, steps 3n and 4o), and what decides the
// verdict everywhere else.

// inadmissible is 2^53 + 1. Binary64 cannot hold it, so its RFC 8785 canonical
// form is 9007199254740992, a different number.
const inadmissible = "9007199254740993"

// popHop addresses the PoP in an edit; the chain's links are 0 to 2.
const popHop = -1

// edit changes one JWS of the fixture's otherwise valid presentation: members
// added to its protected header, and a rewrite of its payload text. The result
// is signed as written by the key that signed the original. Mint, SignPoP and
// jws.Sign cannot produce these shapes: they re-serialize, refuse inadmissible
// numbers, and know no header parameter but alg and typ. The zero edit changes
// nothing.
type edit struct {
	hop     int
	header  string
	payload func(t testing.TB, text string) string
}

// addMembers appends members, as written, to a JSON object.
func addMembers(members string) func(testing.TB, string) string {
	return func(_ testing.TB, obj string) string { return obj[:len(obj)-1] + "," + members + "}" }
}

// replaceOnce rewrites the single occurrence of old. An edit that missed would
// test the unedited token, so anything but one occurrence fails the test.
func replaceOnce(old, with string) func(testing.TB, string) string {
	return func(t testing.TB, text string) string {
		t.Helper()
		if n := strings.Count(text, old); n != 1 {
			t.Fatalf("payload has %d occurrences of %s, want 1", n, old)
		}
		return strings.Replace(text, old, with, 1)
	}
}

// replaceString rewrites the value of the string member name, whatever it is.
func replaceString(name, with string) func(testing.TB, string) string {
	return func(t testing.TB, text string) string {
		t.Helper()
		key := `"` + name + `":"`
		start := strings.Index(text, key)
		if start < 0 || strings.Count(text, key) != 1 {
			t.Fatalf("payload has no single string member %q", name)
		}
		end := start + len(key) + strings.IndexByte(text[start+len(key):], '"') + 1
		return text[:start] + `"` + name + `":` + with + text[end:]
	}
}

func signJWS(header, payload string, key ed25519.PrivateKey) string {
	in := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload))
	return in + "." + b64.EncodeToString(ed25519.Sign(key, []byte(in)))
}

// hashOf is ParentHash over a compact serialization, for a link Parse refuses.
func hashOf(compact string) string {
	sum := sha256.Sum256([]byte(compact[:strings.LastIndexByte(compact, '.')]))
	return b64.EncodeToString(sum[:])
}

func signEdited(t testing.TB, e edit, at int, typ string, payload []byte, key ed25519.PrivateKey) string {
	t.Helper()
	header, text := `{"alg":"Ed25519","typ":"`+typ+`"}`, string(payload)
	if e.hop == at {
		if e.header != "" {
			header = addMembers(e.header)(t, header)
		}
		if e.payload != nil {
			text = e.payload(t, text)
		}
	}
	return signJWS(header, text, key)
}

// present signs the fixture's chain and a PoP for read_file with e applied,
// each par_hash and the aat_hash taken over the bytes actually signed, and
// returns what Verify decides.
func (f *chainFixture) present(t testing.TB, e edit) error {
	t.Helper()
	chain := make([]string, len(f.hops))
	for i, h := range f.hops {
		c := h.claims
		if i > 0 {
			c.ParentHash = hashOf(chain[i-1])
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal hop %d: %v", i, err)
		}
		chain[i] = signEdited(t, e, i, TokenType, raw, h.signer)
	}
	leaf := len(chain) - 1
	pop, err := json.Marshal(PoPClaims{
		JTI:      "c980f2a1-4a37-4e88-bb3c-9defd37c0001",
		IssuedAt: chainNow,
		TokenID:  f.hops[leaf].claims.JTI,
		AATHash:  hashOf(chain[leaf]),
		Tool:     "read_file",
		Args:     goodArgs,
	})
	if err != nil {
		t.Fatalf("marshal PoP: %v", err)
	}
	return f.verifier().Verify(chain, "read_file", goodArgs,
		signEdited(t, e, popHop, PoPType, pop, f.hops[leaf].holder))
}

// stepOf is "" for PERMIT.
func stepOf(err error) string {
	if err == nil {
		return ""
	}
	return core.StepOf(err)
}

// TestEditedPresentationVerifies: unedited, the hand-signed presentation
// verifies, so every refusal in this file comes from its edit.
func TestEditedPresentationVerifies(t *testing.T) {
	if err := newChainFixture(t).present(t, edit{}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// intClaim reads one of the integer claims of §3.2.
func intClaim(c Claims, name string) int64 {
	switch name {
	case "iat":
		return c.IssuedAt
	case "exp":
		return c.Expires
	case "del_depth":
		return int64(c.DelegationDepth)
	case "del_max_depth":
		return int64(c.MaxDelegationDepth)
	}
	panic("not an integer claim: " + name)
}

var intClaims = []string{"iat", "exp", "del_depth", "del_max_depth"}

// TestIntegerClaimsRejectFractionAndExponent: draft-02 §3.2 writes NumericDate
// values, del_depth and del_max_depth as JSON numbers with no fraction or
// exponent part. The typed decode enforces it: encoding/json fills an int64 or
// int field through strconv.ParseInt, which takes neither. The admissibility
// scan aat.Parse ran over the whole payload never did, since every literal
// here is admissible. Each one denotes the claim's own valid value, so its
// form is the only thing there is to refuse.
func TestIntegerClaimsRejectFractionAndExponent(t *testing.T) {
	steps := map[string][2]string{ // claim: root step, derived step
		"iat": {"3b", "4b5"}, "exp": {"3b", "4b5"},
		"del_depth": {"3c", "4b4"}, "del_max_depth": {"3i", "4b4"},
	}
	forms := map[string]func(int64) string{
		"fraction": func(v int64) string { return strconv.FormatInt(v, 10) + ".0" },
		"exponent": func(v int64) string { return strconv.FormatFloat(float64(v), 'e', -1, 64) },
	}
	for hop, position := range []string{"root", "derived"} {
		for _, claim := range intClaims {
			for _, form := range []string{"fraction", "exponent"} {
				t.Run(position+" "+claim+" with an "+form, func(t *testing.T) {
					f := newChainFixture(t)
					v := intClaim(f.hops[hop].claims, claim)
					literal := forms[form](v)
					if got, err := strconv.ParseFloat(literal, 64); err != nil || got != float64(v) {
						t.Fatalf("%s does not denote %d", literal, v)
					}
					was := `"` + claim + `":` + strconv.FormatInt(v, 10)
					err := f.present(t, edit{hop: hop, payload: replaceOnce(was, `"`+claim+`":`+literal)})
					if want := steps[claim][hop]; stepOf(err) != want {
						t.Errorf("%s %s: Verify = %v, step %q; want DENY at %s", claim, literal, err, stepOf(err), want)
					}
				})
			}
		}
	}
}

// TestIntegerClaimsBeyondBinary64 pins what 2^53 + 1 does in each integer
// claim, at the root and in a derived token, as measured. Draft-02 §3.4's
// admissibility rule covers arguments and constraint values, not these
// claims, and §3.2 asks only that they carry no fraction or exponent. The
// typed decode holds the value exactly, and the claim's own check decides:
// every case is a DENY, as it was when aat.Parse's whole-payload scan refused
// them all at 3n/4o.
//
// The iat cases fail exp > iat inside Parse, so they report 3g and 4l where
// draft-02 §8's order reaches 3f and 4k (iat in the future) first. That is a
// step-only divergence the scan used to hide; it is not this file's to fix.
func TestIntegerClaimsBeyondBinary64(t *testing.T) {
	for _, tc := range []struct {
		hop   int
		claim string
		want  string
	}{
		{0, "iat", "3g"}, {0, "exp", "3h"}, {0, "del_depth", "3c"}, {0, "del_max_depth", "3i"},
		{1, "iat", "4l"}, {1, "exp", "4h"}, {1, "del_depth", "4d"}, {1, "del_max_depth", "4g"},
	} {
		t.Run(strconv.Itoa(tc.hop)+" "+tc.claim, func(t *testing.T) {
			f := newChainFixture(t)
			was := `"` + tc.claim + `":` + strconv.FormatInt(intClaim(f.hops[tc.hop].claims, tc.claim), 10)
			err := f.present(t, edit{hop: tc.hop, payload: replaceOnce(was, `"`+tc.claim+`":`+inadmissible)})
			if stepOf(err) != tc.want {
				t.Errorf("hop %d %s %s: Verify = %v, step %q; want %q", tc.hop, tc.claim, inadmissible,
					err, stepOf(err), tc.want)
			}
		})
	}
}

// TestNumbersOutsideConstraintValues: numbers that are neither an argument nor
// a constraint value, so draft-02 §3.4's admissibility rule does not reach
// them. In unrecognized members (FINDINGS G3 (a)-(c)) and in an entry of
// another type (G4) they are PERMIT. In a recognized claim whose type is not a
// number, that claim's own check refuses them. want is the step, "" for
// PERMIT.
func TestNumbersOutsideConstraintValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    edit
		want string
	}{
		{"unrecognized root claim (G3a)", edit{hop: 0, payload: addMembers(`"urn:example:seq":` + inadmissible)}, ""},
		{"unrecognized derived claim", edit{hop: 1, payload: addMembers(`"urn:example:seq":` + inadmissible)}, ""},
		{"underflowing unrecognized claim", edit{hop: 0, payload: addMembers(`"urn:example:tiny":1e-400`)}, ""},
		{"unrecognized root header parameter (G3b)", edit{hop: 0, header: `"urn:example:trace":` + inadmissible}, ""},
		{"unrecognized derived header parameter", edit{hop: 1, header: `"urn:example:trace":` + inadmissible}, ""},
		{"unrecognized PoP claim (G3c)", edit{hop: popHop, payload: addMembers(`"urn:example:seq":` + inadmissible)}, ""},
		{"unrecognized PoP header parameter", edit{hop: popHop, header: `"urn:example:trace":` + inadmissible}, ""},
		{"entry of another type (G4)", edit{hop: 0, payload: replaceOnce(`"authorization_details":[`,
			`"authorization_details":[{"type":"https://example.com/other","n":`+inadmissible+`},`)}, ""},
		{"unknown member of the AAT entry", edit{hop: 0, payload: replaceOnce(`{"type":"attenuating_agent_token",`,
			`{"type":"attenuating_agent_token","urn:example:seq":`+inadmissible+`,`)}, ""},
		{"unknown member of cnf", edit{hop: 0, payload: replaceOnce(`"cnf":{`,
			`"cnf":{"urn:example:seq":`+inadmissible+`,`)}, ""},
		{"iss as a number", edit{hop: 0, payload: replaceString("iss", inadmissible)}, "3k"},
		{"aud as a number", edit{hop: 0, payload: addMembers(`"aud":` + inadmissible)}, "6c"},
		{"par_hash as a number", edit{hop: 1, payload: replaceString("par_hash", inadmissible)}, "4b5"},
		{"authorization_details element as a number", edit{hop: 0, payload: replaceOnce(`"authorization_details":[`,
			`"authorization_details":[`+inadmissible+`,`)}, "3m"},
		{"AAT entry type as a number", edit{hop: 0, payload: replaceOnce(`{"type":"attenuating_agent_token"`,
			`{"type":`+inadmissible)}, "3m"},
		{"jti as a number", edit{hop: 0, payload: replaceString("jti", inadmissible)}, "2c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := newChainFixture(t).present(t, tc.e)
			if stepOf(err) != tc.want {
				t.Errorf("Verify = %v, step %q; want %q", err, stepOf(err), tc.want)
			}
		})
	}
}

// TestAwaitingAuthorG3d_CanonicalizeDenies1e400OutsideConstraints is a
// characterization, not a decision. 1e400 is well-formed JSON with no binary64
// value, and draft-02 gives no verdict for it in an unrecognized claim or
// header parameter (FINDINGS G3d). Warden holds reading (i) until the author
// picks one: it parses claims and headers as I-JSON, so the token is refused
// where its claims or header are parsed. What refuses is jcs.Canonicalize, kept
// in aat.Parse, ParsePoP and jws.Parse for duplicate members, invalid UTF-8,
// lone surrogates and non-finite numbers, not the admissibility check, which
// covers constraint values only. A change that turns one of these into a
// PERMIT is a bug until the author picks reading (ii).
func TestAwaitingAuthorG3d_CanonicalizeDenies1e400OutsideConstraints(t *testing.T) {
	const big = `"urn:example:big":1e400`
	for _, tc := range []struct {
		name, step, wrap string
		e                edit
	}{
		{"unrecognized root claim", "3b", "aat: invalid payload", edit{hop: 0, payload: addMembers(big)}},
		{"unrecognized derived claim", "4b", "aat: invalid payload", edit{hop: 1, payload: addMembers(big)}},
		{"unrecognized root header parameter", "3a", "jws: invalid header", edit{hop: 0, header: big}},
		{"unrecognized derived header parameter", "4a", "jws: invalid header", edit{hop: 1, header: big}},
		{"unrecognized PoP claim", "7b", "aat: invalid PoP payload", edit{hop: popHop, payload: addMembers(big)}},
		{"unrecognized PoP header parameter", "7a", "jws: invalid header", edit{hop: popHop, header: big}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := newChainFixture(t).present(t, tc.e)
			if stepOf(err) != tc.step {
				t.Fatalf("Verify = %v, step %q; want DENY at %s", err, stepOf(err), tc.step)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wrap+": jcs: Infinity is not permitted") {
				t.Errorf("Verify = %v; want jcs.Canonicalize's refusal under %q", err, tc.wrap)
			}
			if strings.Contains(msg, "no RFC 8785 canonical form") {
				t.Errorf("Verify = %v; refused by the admissibility check, want jcs.Canonicalize", err)
			}
		})
	}
}

// TestConstraintLiteralsAreCheckedAsWritten: the admissibility check at 3n/4o
// (core.ParseCapabilities' literal check) reads the constraint's bytes as
// signed. 2^53 + 1 three levels down (all, any, exact) is refused, and the
// refusal names the literal as written: anything that decoded and re-encoded
// the entry first would hand the check 9007199254740992, which passes. The
// admissible neighbour nested the same way is well-formed and is refused only
// later, as a scope the parent never granted.
func TestConstraintLiteralsAreCheckedAsWritten(t *testing.T) {
	nested := func(n string) string {
		return `{"constraint_type":"all","constraints":[{"constraint_type":"any","constraints":[` +
			`{"constraint_type":"exact","value":` + n + `}]}]}`
	}
	const mode = `"mode":{"constraint_type":"exact","value":"r"}`
	for hop, step := range []string{"3n", "4o"} {
		t.Run(step, func(t *testing.T) {
			err := newChainFixture(t).present(t, edit{hop: hop, payload: replaceOnce(mode, `"mode":`+nested(inadmissible))})
			if stepOf(err) != step {
				t.Fatalf("Verify = %v, step %q; want DENY at %s", err, stepOf(err), step)
			}
			if ref := core.RefOf(err); !strings.Contains(ref, "RFC 8785 §3.2.2.3") {
				t.Errorf("ref = %q, want the admissibility citation", ref)
			}
			if !strings.Contains(err.Error(), inadmissible) {
				t.Errorf("Verify = %v; want the refusal to name %s as written", err, inadmissible)
			}

			err = newChainFixture(t).present(t, edit{hop: hop, payload: replaceOnce(mode, `"mode":`+nested("9007199254740992"))})
			if err == nil || stepOf(err) == "3n" || stepOf(err) == "4o" {
				t.Errorf("admissible neighbour: Verify = %v, step %q; want a DENY after 3n/4o", err, stepOf(err))
			}
		})
	}
}
