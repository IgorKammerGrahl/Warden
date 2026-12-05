// Package determinism pins how draft-02 settles the numeric model that -01
// left open (docs/ref/NOTES.md #7). It holds no production code and is
// imported by nothing.
//
// -01 §3.4 required of the core constraint types that "two independent
// implementations MUST produce identical results when evaluating either
// predicate against the same inputs", meaning the §3.4 check predicate and the
// §4.5 subsumes relation, and never said which numeric model those predicates
// are evaluated in. This file evaluates both of them twice over the same
// constraint bytes:
//
//   - through binary64, which is warden's model and the one RFC 8785
//     §3.2.2.3 makes interoperable (internal/core, whose numbers are float64);
//   - through exact rational arithmetic (math/big, below), which is the model
//     an implementation gets by parsing JSON numbers as written.
//
// Both were conforming readings of -01, and on the diverging inputs below they
// disagree, so -01's sentence could not be satisfied. Draft-02 §3.4 settles it
// by restricting the domain, not by choosing a model: "Arguments and constraint
// values MUST contain only admissible numbers", a number being admissible when
// its JCS serialization denotes the value written. A constraint holding any
// other number is not well-formed, and its token is refused at step 3n as a
// root or 4o as a derived token. Over admissible operands the two models agree
// (ADR 0002), so no predicate ever sees an input on which they could differ.
//
// So each diverging input is now an assertion about the verifier: a token
// carrying it is refused, at the step -02 names, before either predicate runs.
// The controls are admissible, and the two models must agree on them.
//
// The other two places -02 checks admissibility are tested where they live:
// invocation arguments as written at step 6b in internal/proxy (suite vectors
// J.8.7 and J.8.14), and the PoP's hta as written at step 7f in internal/aat
// (J.20.17).
package determinism

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/igorkg/warden/internal/aat"
	"github.com/igorkg/warden/internal/aat/jws"
	"github.com/igorkg/warden/internal/core"
)

// ---------------------------------------------------------------------------
// The exact model: §3.4 and §4.5 over math/big rationals.
//
// Every JSON number is a finite decimal with an optional exponent, so every one
// of them is a rational and big.Rat holds it without loss. This is the whole of
// the second implementation: it parses what was written.
// ---------------------------------------------------------------------------

type exactConstraint struct {
	typ            string
	value          any      // exact
	min, max       *big.Rat // range; nil is an absent bound
	minInc, maxInc bool
	values         []any // one_of
}

// exactDecode is the exact model's JSON reader. UseNumber keeps the literal as
// written; ratify then turns it into the rational it denotes.
func exactDecode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return ratify(v)
}

func ratify(v any) (any, error) {
	switch t := v.(type) {
	case json.Number:
		r, ok := new(big.Rat).SetString(t.String())
		if !ok {
			return nil, fmt.Errorf("not a rational: %s", t.String())
		}
		return r, nil
	case []any:
		for i := range t {
			c, err := ratify(t[i])
			if err != nil {
				return nil, err
			}
			t[i] = c
		}
		return t, nil
	case map[string]any:
		for k := range t {
			c, err := ratify(t[k])
			if err != nil {
				return nil, err
			}
			t[k] = c
		}
		return t, nil
	}
	return v, nil
}

func parseExactConstraint(raw json.RawMessage) (*exactConstraint, error) {
	v, err := exactDecode(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("constraint is not an object")
	}
	typ, _ := obj["constraint_type"].(string)
	c := &exactConstraint{typ: typ, minInc: true, maxInc: true} // §3.4: both default true

	switch typ {
	case core.TypeExact:
		c.value = obj["value"]
	case core.TypeRange:
		for _, b := range []struct {
			name string
			dst  **big.Rat
		}{{"min", &c.min}, {"max", &c.max}} {
			if raw, ok := obj[b.name]; ok {
				r, ok := raw.(*big.Rat)
				if !ok {
					return nil, fmt.Errorf("%s: not a number", b.name)
				}
				*b.dst = r
			}
		}
		for _, f := range []struct {
			name string
			dst  *bool
		}{{"min_inclusive", &c.minInc}, {"max_inclusive", &c.maxInc}} {
			if raw, ok := obj[f.name]; ok {
				b, ok := raw.(bool)
				if !ok {
					return nil, fmt.Errorf("%s: not a boolean", f.name)
				}
				*f.dst = b
			}
		}
	case core.TypeOneOf:
		vals, ok := obj["values"].([]any)
		if !ok {
			return nil, fmt.Errorf("values: not an array")
		}
		c.values = vals
	default:
		return nil, fmt.Errorf("exact model does not implement constraint_type %q", typ)
	}
	return c, nil
}

// exactEqual is JSON value equality under the exact model. It panics rather
// than guess on composites: an oracle that is silently wrong is worse than one
// that stops, and no case below needs them.
func exactEqual(a, b any) bool {
	ra, aok := a.(*big.Rat)
	rb, bok := b.(*big.Rat)
	if aok || bok {
		return aok && bok && ra.Cmp(rb) == 0
	}
	switch a.(type) {
	case string, bool, nil:
		return a == b
	}
	panic(fmt.Sprintf("exact model: equality over composite value %T not implemented", a))
}

// check is the §3.4 check predicate under the exact model.
func (c *exactConstraint) check(v any) bool {
	switch c.typ {
	case core.TypeExact:
		return exactEqual(v, c.value)

	case core.TypeRange:
		n, ok := v.(*big.Rat)
		if !ok {
			return false
		}
		if c.min != nil {
			cmp := n.Cmp(c.min)
			if c.minInc && cmp < 0 {
				return false
			}
			if !c.minInc && cmp <= 0 {
				return false
			}
		}
		if c.max != nil {
			cmp := n.Cmp(c.max)
			if c.maxInc && cmp > 0 {
				return false
			}
			if !c.maxInc && cmp >= 0 {
				return false
			}
		}
		return true

	case core.TypeOneOf:
		for _, e := range c.values {
			if exactEqual(v, e) {
				return true
			}
		}
		return false
	}
	return false
}

// exactSubsumes is the §4.5 subsumes relation under the exact model, in
// (derived, parent) order to match core.Subsumes. It covers the pairs the
// tables below use and fails loudly on any other, so a case added later cannot
// quietly collect a false from a rule nobody wrote.
func exactSubsumes(derived, parent *exactConstraint) bool {
	switch {
	case parent.typ == core.TypeRange && derived.typ == core.TypeRange:
		// §4.5 range: derived min >= parent min, derived max <= parent max, a
		// missing derived bound valid only where the parent's is missing too,
		// and derived exclusive valid against parent inclusive at an equal
		// bound but not the reverse.
		if derived.min == nil {
			if parent.min != nil {
				return false
			}
		} else if parent.min != nil {
			cmp := derived.min.Cmp(parent.min)
			if cmp < 0 {
				return false
			}
			if cmp == 0 && derived.minInc && !parent.minInc {
				return false
			}
		}
		if derived.max == nil {
			if parent.max != nil {
				return false
			}
		} else if parent.max != nil {
			cmp := derived.max.Cmp(parent.max)
			if cmp > 0 {
				return false
			}
			if cmp == 0 && derived.maxInc && !parent.maxInc {
				return false
			}
		}
		return true

	case parent.typ == core.TypeRange && derived.typ == core.TypeExact:
		// §4.5 exact: "it subsumes a parent range if the exact value is a
		// number that falls within the parent range".
		return parent.check(derived.value)

	case parent.typ == core.TypeOneOf && derived.typ == core.TypeOneOf:
		for _, d := range derived.values {
			found := false
			for _, p := range parent.values {
				if exactEqual(d, p) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	panic(fmt.Sprintf("exact model: subsumption for (parent %s, derived %s) not implemented",
		parent.typ, derived.typ))
}

// ---------------------------------------------------------------------------
// The two models side by side
// ---------------------------------------------------------------------------

// verdict is one model's answer, or its refusal to parse the input at all. A
// refusal is a third outcome, not a false: two implementations that disagree
// about whether a payload is well-formed have also disagreed.
type verdict struct {
	refused bool
	err     error
	accept  bool
}

func (v verdict) String() string {
	if v.refused {
		return "refused at parse (" + v.err.Error() + ")"
	}
	if v.accept {
		return "accept"
	}
	return "reject"
}

// subsumption renders the same verdict in §4.5's vocabulary, where "accept"
// would be ambiguous between the relation and the values it admits.
func (v verdict) subsumption() string {
	if v.refused {
		return "refused at parse (" + v.err.Error() + ")"
	}
	if v.accept {
		return "subsumes"
	}
	return "does not subsume"
}

func (v verdict) equal(o verdict) bool {
	if v.refused || o.refused {
		return v.refused && o.refused
	}
	return v.accept == o.accept
}

// payload wraps a constraint in the §3.3 authorization_details entry an AAT
// payload carries, so both models, and the verifier, are handed the same AAT
// bytes rather than a bare constraint fragment.
func payload(constraint string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"type":%q,"tools":{%q:{%q:%s}}}`, core.CapabilityType, gateTool, argKey, constraint))
}

const argKey = "amount"

// binaryConstraint runs core's parse of the entry bytes, past the admissibility
// gate: the binary64 model's reading of a constraint that -02 would refuse.
// The literal check is the gate, so it accepts everything here.
func binaryConstraint(entry json.RawMessage) (*core.Constraint, error) {
	caps, err := core.ParseCapabilities([]json.RawMessage{entry}, func([]byte) error { return nil })
	if err != nil {
		return nil, err
	}
	if caps == nil {
		return nil, fmt.Errorf("no %s entry", core.CapabilityType)
	}
	return caps.Tools[gateTool][argKey], nil
}

func parseExactConstraintFromEntry(entry json.RawMessage) (*exactConstraint, error) {
	var outer struct {
		Tools map[string]map[string]json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(entry, &outer); err != nil {
		return nil, err
	}
	return parseExactConstraint(outer.Tools[gateTool][argKey])
}

func binaryCheck(entry, hta json.RawMessage) verdict {
	c, err := binaryConstraint(entry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	var args map[string]any
	if err := json.Unmarshal(hta, &args); err != nil {
		return verdict{refused: true, err: err}
	}
	return verdict{accept: c.Check(args[argKey])}
}

func exactCheck(entry, hta json.RawMessage) verdict {
	c, err := parseExactConstraintFromEntry(entry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	v, err := exactDecode(hta)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	return verdict{accept: c.check(v.(map[string]any)[argKey])}
}

func binarySubsumes(derivedEntry, parentEntry json.RawMessage) verdict {
	d, err := binaryConstraint(derivedEntry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	p, err := binaryConstraint(parentEntry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	return verdict{accept: core.Subsumes(d, p)}
}

func exactSubsumesEntries(derivedEntry, parentEntry json.RawMessage) verdict {
	d, err := parseExactConstraintFromEntry(derivedEntry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	p, err := parseExactConstraintFromEntry(parentEntry)
	if err != nil {
		return verdict{refused: true, err: err}
	}
	return verdict{accept: exactSubsumes(d, p)}
}

// ---------------------------------------------------------------------------
// The verifier: a chain carrying the constraint, through aat.Verifier
// ---------------------------------------------------------------------------

const (
	gateNow    int64 = 1741600100
	gateIssuer       = "https://issuer.example.com"
	gateTool         = "transfer"

	// openParent is the constraint a root carries when the case under test is
	// the derived token's: admissible, so the root passes 3n and the chain
	// reaches the child.
	openParent = `{"constraint_type":"wildcard"}`
)

// Fixed seeds, so a failure reproduces byte for byte.
var (
	anchorKey      = seedKey(1) // the root issuer, the one trust anchor
	rootHolderKey  = seedKey(2) // the root's cnf.jwk, which signs the child (I1)
	childHolderKey = seedKey(3) // the child's cnf.jwk
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func publicOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func gateVerifier() *aat.Verifier {
	return &aat.Verifier{
		TrustAnchors: []aat.TrustAnchor{{Issuer: gateIssuer, Key: aat.NewJWK(publicOf(anchorKey))}},
		Limits:       core.DefaultLimits,
		PoPSkew:      aat.DefaultPoPSkew,
		Now:          func() int64 { return gateNow },
	}
}

// forge signs an AAT payload written by hand. aat.Mint would refuse these
// constraints, which is the issuing end of the same rule, and marshalling them
// from a Go value would collapse the very literal under test; the point is what
// the verifier does with a token someone else signed.
func forge(t *testing.T, claims string, key ed25519.PrivateKey) string {
	t.Helper()
	compact, err := jws.Sign(jws.Header{Alg: jws.Ed25519, Typ: aat.TokenType}, []byte(claims), key)
	if err != nil {
		t.Fatalf("forge: %v", err)
	}
	return compact
}

func jwkJSON(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	b, err := json.Marshal(aat.NewJWK(publicOf(k)))
	if err != nil {
		t.Fatalf("jwk: %v", err)
	}
	return string(b)
}

// parentHash is §4.6's par_hash over a compact token, computed here rather than
// through aat.ParentHash because that needs a parsed token, and a parent this
// file forges may be one aat.Parse refuses.
func parentHash(compact string) string {
	i := strings.LastIndexByte(compact, '.')
	sum := sha256.Sum256([]byte(compact[:i]))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// rootToken is a valid root whose one tool constrains its one argument with
// constraint, written into the signed bytes exactly as given.
func rootToken(t *testing.T, constraint string) string {
	t.Helper()
	claims := fmt.Sprintf(`{"jti":"01957a41-0081-7c20-bf3a-00a0c91e0001","iss":%q,`+
		`"iat":%d,"exp":%d,"cnf":{"jwk":%s},"del_depth":0,"del_max_depth":3,`+
		`"authorization_details":[%s]}`,
		gateIssuer, gateNow-100, gateNow+3600, jwkJSON(t, rootHolderKey), payload(constraint))
	return forge(t, claims, anchorKey)
}

// childToken is a valid derived token under root, signed by the root's holder.
func childToken(t *testing.T, root, constraint string) string {
	t.Helper()
	iss, err := aat.NewJWK(publicOf(rootHolderKey)).ThumbprintURI()
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	claims := fmt.Sprintf(`{"jti":"01957a41-0081-7c20-bf3a-00a0c91e0002","iss":%q,`+
		`"iat":%d,"exp":%d,"cnf":{"jwk":%s},"del_depth":1,"del_max_depth":3,"par_hash":%q,`+
		`"authorization_details":[%s]}`,
		iss, gateNow-90, gateNow+3500, jwkJSON(t, childHolderKey), parentHash(root), payload(constraint))
	return forge(t, claims, rootHolderKey)
}

// wantRefusedAt verifies chain and requires a denial at step. No PoP is
// presented: steps 3n and 4o precede step 7, so a chain refused there never
// reaches the point where one is read.
func wantRefusedAt(t *testing.T, position string, chain []string, step string) {
	t.Helper()
	_, err := gateVerifier().VerifyReport(chain, gateTool, nil, "")
	if err == nil {
		t.Errorf("%s: verified; want a denial at step %s", position, step)
		return
	}
	if got := core.StepOf(err); got != step {
		t.Errorf("%s: denied at step %q, want %q: %v", position, got, step, err)
	}
}

// ---------------------------------------------------------------------------
// (a) Inputs on which the two models disagree about the §3.4 check predicate
// ---------------------------------------------------------------------------

func TestDivergingCheckInputsAreRefused(t *testing.T) {
	cases := []struct {
		name       string
		constraint string // the §3.4 constraint object, as it appears in the AAT payload
		arg        string // an argument value the two models disagree about
		effect     string // what the disagreement would mean if the constraint were evaluated
		root, sub  string // the step that refuses it as a root and as a derived token
	}{
		{
			name:       "integer above 2^53, exact",
			constraint: `{"constraint_type":"exact","value":9007199254740993}`,
			arg:        `9007199254740992`,
			effect:     "binary64 accepts an argument value the issuer did not authorize",
			root:       "3n", sub: "4o",
		},
		{
			name:       "integer above 2^53, range lower bound",
			constraint: `{"constraint_type":"range","min":9007199254740993}`,
			arg:        `9007199254740992`,
			effect:     "binary64 accepts an argument below the constraint's minimum",
			root:       "3n", sub: "4o",
		},
		{
			name:       "integer above 2^64, one_of membership",
			constraint: `{"constraint_type":"one_of","values":[18446744073709551615]}`,
			arg:        `18446744073709551616`,
			effect:     "binary64 admits a non-member of the permitted set",
			root:       "3n", sub: "4o",
		},
		{
			name:       "fraction beyond 17 significant digits, exact",
			constraint: `{"constraint_type":"exact","value":0.1000000000000000055511151231257827021181583404541015625}`,
			arg:        `0.1`,
			effect:     "the collapse is not confined to large integers",
			root:       "3n", sub: "4o",
		},
		{
			name:       "underflow to zero, exact",
			constraint: `{"constraint_type":"exact","value":1e-400}`,
			arg:        `0`,
			effect:     "encoding/json decodes 1e-400 to 0 without error, so binary64 fails OPEN on underflow",
			root:       "3n", sub: "4o",
		},
		{
			name:       "overflow, exact",
			constraint: `{"constraint_type":"exact","value":1e400}`,
			arg:        `1e400`,
			effect:     "encoding/json refuses 1e400, so binary64 fails CLOSED on overflow, the opposite of underflow",
			// Refused before 3n and 4o, while the claims are parsed: 1e400 has no
			// finite double, so jcs.Canonicalize in aat.Parse refuses the whole
			// payload. That is reading (i) of FINDINGS-02 G3d, which Warden holds
			// until the author settles it; if the reading changes, so does this.
			root: "3b", sub: "4b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := payload(tc.constraint)
			hta := json.RawMessage(fmt.Sprintf(`{%q:%s}`, argKey, tc.arg))
			bin, exa := binaryCheck(entry, hta), exactCheck(entry, hta)
			if bin.equal(exa) {
				t.Fatalf("the two models agree on this input (binary64 %s, exact %s); "+
					"it no longer diverges and belongs with the controls", bin, exa)
			}

			wantRefusedAt(t, "as a root", []string{rootToken(t, tc.constraint)}, tc.root)
			root := rootToken(t, openParent)
			wantRefusedAt(t, "as a derived token", []string{root, childToken(t, root, tc.constraint)}, tc.sub)
			if t.Failed() {
				t.Logf("constraint %s, argument %s: binary64 %s, exact %s. Evaluated, %s.",
					tc.constraint, tc.arg, bin, exa, tc.effect)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// (b) Inputs on which the two models disagree about §4.5 subsumption
// ---------------------------------------------------------------------------

func TestDivergingSubsumptionInputsAreRefused(t *testing.T) {
	cases := []struct {
		name    string
		parent  string
		derived string
		effect  string
		// refused is the step at which the chain root(parent) -> child(derived)
		// is refused: 3n when the parent's constraint is the inadmissible one,
		// 4o when the child's is. Either way I4 is never evaluated.
		refused string
	}{
		{
			name:    "collapsed upper bound widens the child",
			parent:  `{"constraint_type":"range","max":9007199254740992}`,
			derived: `{"constraint_type":"range","max":9007199254740993}`,
			effect:  "binary64 admits a child token whose range is strictly wider than its parent's",
			refused: "4o",
		},
		{
			name:    "collapsed lower bound widens the child",
			parent:  `{"constraint_type":"range","min":9007199254740993}`,
			derived: `{"constraint_type":"range","min":9007199254740992}`,
			effect:  "binary64 admits a child whose minimum is below its parent's",
			refused: "3n",
		},
		{
			name:    "derived exact outside the parent range",
			parent:  `{"constraint_type":"range","max":9007199254740992}`,
			derived: `{"constraint_type":"exact","value":9007199254740993}`,
			effect:  "binary64 admits a child naming a value the parent never authorized",
			refused: "4o",
		},
		{
			name:    "fractional collapse beyond 17 significant digits",
			parent:  `{"constraint_type":"range","max":0.1}`,
			derived: `{"constraint_type":"range","max":0.1000000000000000055511151231257827021181583404541015625}`,
			effect:  "the widening is not confined to large integers",
			refused: "4o",
		},
		{
			name:    "collapsed one_of member",
			parent:  `{"constraint_type":"one_of","values":[9007199254740992]}`,
			derived: `{"constraint_type":"one_of","values":[9007199254740993]}`,
			effect:  "binary64 admits a child permitting a value outside the parent's set",
			refused: "4o",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parentEntry, derivedEntry := payload(tc.parent), payload(tc.derived)
			bin := binarySubsumes(derivedEntry, parentEntry)
			exa := exactSubsumesEntries(derivedEntry, parentEntry)
			if bin.equal(exa) {
				t.Fatalf("the two models agree on this pair (binary64 %s, exact %s); "+
					"it no longer diverges and belongs with the controls", bin.subsumption(), exa.subsumption())
			}

			root := rootToken(t, tc.parent)
			wantRefusedAt(t, "the chain", []string{root, childToken(t, root, tc.derived)}, tc.refused)
			if t.Failed() {
				t.Logf("parent %s, derived %s: binary64 %s, exact %s. Evaluated, %s.",
					tc.parent, tc.derived, bin.subsumption(), exa.subsumption(), tc.effect)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// (c) Controls: admissible inputs, on which the two models must agree. If one
// ever disagrees, the exact model is wrong and every case above is suspect.
// ---------------------------------------------------------------------------

func TestNumericModelsAgreeOnControls(t *testing.T) {
	checks := []struct {
		name       string
		constraint string
		arg        string
	}{
		{"1 and 1.0 are the same number", `{"constraint_type":"exact","value":1}`, `1.0`},
		{"1e0 is the same number", `{"constraint_type":"exact","value":1}`, `1e0`},
		{"negative zero", `{"constraint_type":"exact","value":0}`, `-0`},
		{"ordinary range accepts", `{"constraint_type":"range","min":0,"max":100}`, `50`},
		{"ordinary range rejects", `{"constraint_type":"range","min":0,"max":100}`, `101`},
		{"exclusive bound rejects its endpoint", `{"constraint_type":"range","max":100,"max_inclusive":false}`, `100`},
	}
	for _, tc := range checks {
		t.Run("check/"+tc.name, func(t *testing.T) {
			entry := payload(tc.constraint)
			hta := json.RawMessage(fmt.Sprintf(`{%q:%s}`, argKey, tc.arg))
			if bin, exa := binaryCheck(entry, hta), exactCheck(entry, hta); !bin.equal(exa) {
				t.Errorf("constraint %s, argument %s: binary64 %s, exact %s",
					tc.constraint, tc.arg, bin, exa)
			}
		})
	}

	pairs := []struct {
		name            string
		parent, derived string
	}{
		{"ordinary narrowing",
			`{"constraint_type":"range","min":0,"max":100}`, `{"constraint_type":"range","min":10,"max":50}`},
		{"ordinary widening",
			`{"constraint_type":"range","min":10,"max":50}`, `{"constraint_type":"range","min":0,"max":100}`},
		{"derived exclusive against parent inclusive at an equal bound",
			`{"constraint_type":"range","max":100}`, `{"constraint_type":"range","max":100,"max_inclusive":false}`},
		{"derived inclusive against parent exclusive at an equal bound",
			`{"constraint_type":"range","max":100,"max_inclusive":false}`, `{"constraint_type":"range","max":100}`},
		{"missing derived bound against a bounded parent",
			`{"constraint_type":"range","max":100}`, `{"constraint_type":"range","min":0}`},
	}
	for _, tc := range pairs {
		t.Run("subsumption/"+tc.name, func(t *testing.T) {
			parentEntry, derivedEntry := payload(tc.parent), payload(tc.derived)
			bin := binarySubsumes(derivedEntry, parentEntry)
			exa := exactSubsumesEntries(derivedEntry, parentEntry)
			if !bin.equal(exa) {
				t.Errorf("parent %s, derived %s: binary64 %s, exact %s",
					tc.parent, tc.derived, bin.subsumption(), exa.subsumption())
			}
		})
	}
}
