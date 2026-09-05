// Package determinism is a differential test of the numeric model the draft
// leaves unspecified. It holds no production code and is imported by nothing.
//
// draft-niyikiza-oauth-attenuating-agent-tokens-01 §3.4 requires of the core
// constraint types that "two independent implementations MUST produce identical
// results when evaluating either predicate against the same inputs", where the
// two predicates are the §3.4 check predicate and the §4.5 subsumes relation.
// The draft never says which numeric model those predicates are evaluated in.
//
// This file evaluates both predicates twice over the same AAT payload bytes:
//
//   - through binary64, which is warden's model and the one RFC 8785
//     §3.2.2.3 makes interoperable (internal/core, whose numbers are float64);
//   - through exact rational arithmetic (math/big, below), which is the model
//     an implementation gets by parsing JSON numbers as written.
//
// Both are conforming readings of -01. Where they disagree, §3.4's sentence is
// unsatisfiable: no implementation can be written that agrees with both.
//
// THESE TESTS ARE EXPECTED TO FAIL. The failures are the deliverable — the
// executable form of docs/ref/NOTES.md finding 7, submitted to the draft
// author. Do not fix them by changing internal/core: warden's binary64
// behaviour is a legitimate reading, and so is the other one. They are fixed by
// -02 saying which model the predicates are evaluated in, or by restricting the
// admissible numeric domain to what binary64 represents exactly.
package determinism

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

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
// Harness
// ---------------------------------------------------------------------------

// verdict is one model's answer, or its refusal to parse the input at all. A
// refusal is a third outcome, not a false: two implementations that disagree
// about whether a payload is well-formed have also failed §3.4.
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

// payload wraps a tools map in the §3.3 authorization_details entry an AAT
// payload carries, so both models are handed the same AAT bytes rather than a
// bare constraint fragment.
func payload(constraint string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"type":%q,"tools":{"transfer":{"amount":%s}}}`, core.CapabilityType, constraint))
}

const argKey = "amount"

// binaryConstraint runs the production parse path: the same entry bytes an
// enforcement point would see, through core.ParseCapabilities.
func binaryConstraint(entry json.RawMessage) (*core.Constraint, error) {
	caps, err := core.ParseCapabilities([]json.RawMessage{entry})
	if err != nil {
		return nil, err
	}
	if caps == nil {
		return nil, fmt.Errorf("no %s entry", core.CapabilityType)
	}
	return caps.Tools["transfer"][argKey], nil
}

func parseExactConstraintFromEntry(entry json.RawMessage) (*exactConstraint, error) {
	var outer struct {
		Tools map[string]map[string]json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(entry, &outer); err != nil {
		return nil, err
	}
	return parseExactConstraint(outer.Tools["transfer"][argKey])
}

// ---------------------------------------------------------------------------
// (a) The §3.4 check predicate
// ---------------------------------------------------------------------------

func TestNumericModelsAgreeOnCheckPredicate(t *testing.T) {
	cases := []struct {
		name       string
		constraint string // the §3.4 constraint object, as it appears in the AAT payload
		arg        string // the value under this argument key in the PoP hta object (§5.2)
		effect     string // what the disagreement means if the two models differ
	}{
		{
			name:       "integer above 2^53, exact",
			constraint: `{"constraint_type":"exact","value":9007199254740993}`,
			arg:        `9007199254740992`,
			effect:     "binary64 accepts an argument value the issuer did not authorize",
		},
		{
			name:       "integer above 2^53, range lower bound",
			constraint: `{"constraint_type":"range","min":9007199254740993}`,
			arg:        `9007199254740992`,
			effect:     "binary64 accepts an argument below the constraint's minimum",
		},
		{
			name:       "integer above 2^64, one_of membership",
			constraint: `{"constraint_type":"one_of","values":[18446744073709551615]}`,
			arg:        `18446744073709551616`,
			effect:     "binary64 admits a non-member of the permitted set",
		},
		{
			name:       "fraction beyond 17 significant digits, exact",
			constraint: `{"constraint_type":"exact","value":0.1000000000000000055511151231257827021181583404541015625}`,
			arg:        `0.1`,
			effect:     "the collapse is not confined to large integers",
		},
		{
			name:       "underflow to zero, exact",
			constraint: `{"constraint_type":"exact","value":1e-400}`,
			arg:        `0`,
			effect:     "encoding/json decodes 1e-400 to 0 without error, so binary64 fails OPEN on underflow",
		},
		{
			name:       "overflow, exact",
			constraint: `{"constraint_type":"exact","value":1e400}`,
			arg:        `1e400`,
			effect:     "encoding/json refuses 1e400, so binary64 fails CLOSED on overflow — the opposite of underflow",
		},

		// Controls. These must agree; if they ever do not, the exact model is
		// wrong and every failure above is suspect.
		{
			name:       "control: 1 and 1.0 are the same number",
			constraint: `{"constraint_type":"exact","value":1}`,
			arg:        `1.0`,
		},
		{
			name:       "control: 1e0 is the same number",
			constraint: `{"constraint_type":"exact","value":1}`,
			arg:        `1e0`,
		},
		{
			name:       "control: negative zero",
			constraint: `{"constraint_type":"exact","value":0}`,
			arg:        `-0`,
		},
		{
			name:       "control: ordinary range accepts",
			constraint: `{"constraint_type":"range","min":0,"max":100}`,
			arg:        `50`,
		},
		{
			name:       "control: ordinary range rejects",
			constraint: `{"constraint_type":"range","min":0,"max":100}`,
			arg:        `101`,
		},
		{
			name:       "control: exclusive bound rejects its endpoint",
			constraint: `{"constraint_type":"range","max":100,"max_inclusive":false}`,
			arg:        `100`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := payload(tc.constraint)
			hta := json.RawMessage(fmt.Sprintf(`{%q:%s}`, argKey, tc.arg))

			bin := binaryCheck(entry, hta)
			exa := exactCheck(entry, hta)
			if bin.equal(exa) {
				return
			}
			t.Errorf(`§3.4 determinism: the two numeric models disagree on the check predicate.

  constraint: %s
  argument:   %s
  binary64:   %s
  exact:      %s
  effect:     %s

  §3.4 requires that "two independent implementations MUST produce identical
  results when evaluating either predicate against the same inputs". Both
  models are conforming readings of -01, which never names one.`,
				tc.constraint, tc.arg, bin, exa, tc.effect)
		})
	}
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

// ---------------------------------------------------------------------------
// (b) §4.5 range subsumption
// ---------------------------------------------------------------------------

func TestNumericModelsAgreeOnRangeSubsumption(t *testing.T) {
	cases := []struct {
		name    string
		parent  string
		derived string
		effect  string
	}{
		{
			name:    "collapsed upper bound widens the child",
			parent:  `{"constraint_type":"range","max":9007199254740992}`,
			derived: `{"constraint_type":"range","max":9007199254740993}`,
			effect:  "binary64 admits a child token whose range is strictly wider than its parent's",
		},
		{
			name:    "collapsed lower bound widens the child",
			parent:  `{"constraint_type":"range","min":9007199254740993}`,
			derived: `{"constraint_type":"range","min":9007199254740992}`,
			effect:  "binary64 admits a child whose minimum is below its parent's",
		},
		{
			name:    "derived exact outside the parent range",
			parent:  `{"constraint_type":"range","max":9007199254740992}`,
			derived: `{"constraint_type":"exact","value":9007199254740993}`,
			effect:  "binary64 admits a child naming a value the parent never authorized",
		},
		{
			name:    "fractional collapse beyond 17 significant digits",
			parent:  `{"constraint_type":"range","max":0.1}`,
			derived: `{"constraint_type":"range","max":0.1000000000000000055511151231257827021181583404541015625}`,
			effect:  "the widening is not confined to large integers",
		},
		{
			name:    "collapsed one_of member",
			parent:  `{"constraint_type":"one_of","values":[9007199254740992]}`,
			derived: `{"constraint_type":"one_of","values":[9007199254740993]}`,
			effect:  "binary64 admits a child permitting a value outside the parent's set",
		},

		// Controls.
		{
			name:    "control: ordinary narrowing",
			parent:  `{"constraint_type":"range","min":0,"max":100}`,
			derived: `{"constraint_type":"range","min":10,"max":50}`,
		},
		{
			name:    "control: ordinary widening",
			parent:  `{"constraint_type":"range","min":10,"max":50}`,
			derived: `{"constraint_type":"range","min":0,"max":100}`,
		},
		{
			name:    "control: derived exclusive against parent inclusive at an equal bound",
			parent:  `{"constraint_type":"range","max":100}`,
			derived: `{"constraint_type":"range","max":100,"max_inclusive":false}`,
		},
		{
			name:    "control: derived inclusive against parent exclusive at an equal bound",
			parent:  `{"constraint_type":"range","max":100,"max_inclusive":false}`,
			derived: `{"constraint_type":"range","max":100}`,
		},
		{
			name:    "control: missing derived bound against a bounded parent",
			parent:  `{"constraint_type":"range","max":100}`,
			derived: `{"constraint_type":"range","min":0}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parentEntry, derivedEntry := payload(tc.parent), payload(tc.derived)

			bin := binarySubsumes(derivedEntry, parentEntry)
			exa := exactSubsumesEntries(derivedEntry, parentEntry)
			if bin.equal(exa) {
				return
			}
			t.Errorf(`§4.5 subsumption: the two numeric models disagree on I4.

  parent:   %s
  derived:  %s
  binary64: %s
  exact:    %s
  effect:   %s

  §3.4 makes the subsumes relation normative for the core constraint types and
  requires two implementations to agree on it. -01 never says which numeric
  model it is evaluated in, so both answers above are conforming.`,
				tc.parent, tc.derived, bin.subsumption(), exa.subsumption(), tc.effect)
		})
	}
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
