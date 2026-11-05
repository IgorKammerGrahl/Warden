package core

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// The second property of the milestone, quantified over chains rather than
// single constraints:
//
//	for all chains C0, C1, ..., Cn where CheckI4(C_{i+1}, C_i) == nil for every i,
//	and for all (tool, args):
//	    Cn.CheckInvocation(tool, args) == nil  =>  C0.CheckInvocation(tool, args) == nil
//
// In words: no sequence of valid derivations yields a leaf authorizing an
// invocation the root would deny. This is C(leaf) ⊆ C(root), the §4.1 lattice
// property, which I4 enforces one link at a time and which therefore has to
// survive composition.
//
// It is not implied by the single-link soundness property. That one says
// Subsumes is sound for one constraint pair; this one says the whole of step 4p
// — the tool-subset rule, the draft-02 key rules over optional arguments and
// "*", and the per-argument subsumption — composes down a chain without
// leaking authority. A child that dropped an optional argument while keeping
// "*" would pass the first property and fail this one.

// toolPool and argPool are small for the same reason scalarPool is: the
// property says nothing unless the leaf actually authorizes the drawn
// invocation, and that requires collisions.
var (
	toolPool = []string{"read_file", "list_dir", "search"}
	argPool  = []string{"path", "mode", "limit"}
)

// genCapabilities draws a root capability set: a few tools, each with a
// constraint map that is sometimes empty ({"*": wildcard}) and sometimes not.
func genCapabilities() *rapid.Generator[*Capabilities] {
	return rapid.Custom(func(t *rapid.T) *Capabilities {
		if rapid.IntRange(0, 9).Draw(t, "empty_caps") == 0 {
			return &Capabilities{Tools: map[string]ConstraintMap{}}
		}
		tools := rapid.SliceOfNDistinct(rapid.SampledFrom(toolPool), 1, 3,
			func(s string) string { return s }).Draw(t, "tools")
		caps := &Capabilities{Tools: make(map[string]ConstraintMap, len(tools))}
		for _, tool := range tools {
			caps.Tools[tool] = genConstraintMap().Draw(t, "map_"+tool)
		}
		return caps
	})
}

func genConstraintMap() *rapid.Generator[ConstraintMap] {
	return rapid.Custom(func(t *rapid.T) ConstraintMap {
		args := rapid.SliceOfNDistinct(rapid.SampledFrom(argPool), 0, 3,
			func(s string) string { return s }).Draw(t, "args")
		cm := make(ConstraintMap, len(args))
		for _, arg := range args {
			c := genConstraint(2).Draw(t, "c_"+arg)
			if rapid.IntRange(0, 3).Draw(t, "wide_"+arg) != 0 {
				c = genWideAll().Draw(t, "wideall_"+arg)
			}
			c.Optional = rapid.IntRange(0, 2).Draw(t, "opt_"+arg) == 0
			cm[arg] = &c
		}
		if len(args) > 0 && rapid.IntRange(0, 3).Draw(t, "star") == 0 {
			cm[Unnamed] = &Constraint{Type: TypeWildcard}
		}
		return cm
	})
}

// genWideAll draws an all whose clauses all accept 0..3, so that one derived
// clause can stand in for several of them (draft-02 §4.5). genConstraintMap
// uses it for three arguments in four: at that rate a 100-case run sees about
// ten valid reusing links, and the vacuity check below is not a coin toss.
func genWideAll() *rapid.Generator[Constraint] {
	return rapid.Custom(func(t *rapid.T) Constraint {
		zero, three := 0.0, 3.0
		wide := []Constraint{
			{Type: TypeWildcard},
			{Type: TypeRange, Min: &zero, MinInclusive: true},
			{Type: TypeRange, Max: &three, MaxInclusive: true},
			{Type: TypeOneOf, Values: []any{0.0, 1.0, 2.0, 3.0}},
		}
		picked := rapid.SliceOfNDistinct(rapid.IntRange(0, len(wide)-1), 2, 3,
			func(i int) int { return i }).Draw(t, "wide")
		c := Constraint{Type: TypeAll}
		for _, i := range picked {
			c.Clauses = append(c.Clauses, wide[i])
		}
		return c
	})
}

// genDerivation draws a candidate child of parent. Like genAttenuation, it is a
// generator of candidates and never an oracle: whether the candidate is a valid
// derivation is CheckI4's answer to give, and the property only looks at chains
// where every link said yes.
func genDerivation(parent *Capabilities) *rapid.Generator[*Capabilities] {
	return rapid.Custom(func(t *rapid.T) *Capabilities {
		child := &Capabilities{Tools: map[string]ConstraintMap{}}

		names := make([]string, 0, len(parent.Tools))
		for name := range parent.Tools {
			names = append(names, name)
		}
		sort.Strings(names) // rapid needs the draw sequence to be deterministic

		for _, name := range names {
			if rapid.IntRange(0, 3).Draw(t, "drop_"+name) == 0 {
				continue // dropping a tool is always valid attenuation
			}
			parentMap := parent.Tools[name]
			if len(parentMap) == 0 {
				// Normalized, {"*": wildcard}: the child MAY name any keys,
				// keep "*" or not. Draw one, sometimes empty, sometimes not.
				child.Tools[name] = genConstraintMap().Draw(t, "open_"+name)
				continue
			}
			// Usually keep each key, attenuate its constraint and keep its
			// optional flag; often drop "*" or an optional key, which can be
			// valid; occasionally drop a required key, make a required key
			// optional, add a key or add "*", so the rules are exercised
			// rather than assumed.
			cm := ConstraintMap{}
			args := make([]string, 0, len(parentMap))
			for arg := range parentMap {
				args = append(args, arg)
			}
			sort.Strings(args)
			for _, arg := range args {
				drop := 19
				if arg == Unnamed || parentMap[arg].Optional {
					drop = 2
				}
				if rapid.IntRange(0, drop).Draw(t, "dropkey_"+name+"_"+arg) == 0 {
					continue
				}
				c := genAttenuation(*parentMap[arg]).Draw(t, "att_"+name+"_"+arg)
				c.Optional = parentMap[arg].Optional
				if rapid.IntRange(0, 9).Draw(t, "flipopt_"+name+"_"+arg) == 0 {
					c.Optional = !c.Optional
				}
				if arg == Unnamed {
					c = Constraint{Type: TypeWildcard}
				}
				cm[arg] = &c
			}
			if rapid.IntRange(0, 9).Draw(t, "addkey_"+name) == 0 {
				extra := genConstraint(2).Draw(t, "extra_"+name)
				extra.Optional = rapid.Bool().Draw(t, "extraopt_"+name)
				cm["extra"] = &extra
			}
			if rapid.IntRange(0, 19).Draw(t, "addstar_"+name) == 0 {
				cm[Unnamed] = &Constraint{Type: TypeWildcard}
			}
			child.Tools[name] = cm
		}

		// Occasionally try to smuggle in a tool the parent never had.
		if rapid.IntRange(0, 19).Draw(t, "addtool") == 0 {
			child.Tools[rapid.SampledFrom(toolPool).Draw(t, "newtool")] =
				genConstraintMap().Draw(t, "newmap")
		}
		return child
	})
}

// genInvocation draws a (tool, args) pair aimed at what the leaf authorizes, so
// that the implication is not vacuous. It still sometimes draws something wild.
func genInvocation(leaf *Capabilities) *rapid.Generator[invocation] {
	return rapid.Custom(func(t *rapid.T) invocation {
		names := make([]string, 0, len(leaf.Tools))
		for name := range leaf.Tools {
			names = append(names, name)
		}
		sort.Strings(names)

		tool := rapid.SampledFrom(toolPool).Draw(t, "wild_tool")
		if len(names) > 0 && rapid.IntRange(0, 9).Draw(t, "aim") != 0 {
			tool = rapid.SampledFrom(names).Draw(t, "aimed_tool")
		}

		args := map[string]any{}
		keys := append(append([]string{}, argPool...), "extra", Unnamed)
		aimed := false
		if cm, ok := leaf.Tools[tool]; ok && len(cm) > 0 &&
			rapid.IntRange(0, 9).Draw(t, "aim_args") != 0 {
			// Present the constraint map's named keys, an optional one only
			// sometimes, and an unnamed argument only sometimes: anything
			// else is rejected by closed-world mode before a value is ever
			// looked at.
			aimed = true
			keys = keys[:0:0]
			for arg := range cm {
				if arg != Unnamed {
					keys = append(keys, arg)
				}
			}
			sort.Strings(keys)
			if _, star := cm[Unnamed]; star && rapid.Bool().Draw(t, "unnamed") {
				keys = append(keys, "unnamed")
			}
		}
		cm := leaf.Tools[tool]
		for _, arg := range keys {
			if c := cm[arg]; (!aimed || c != nil && c.Optional) && rapid.Bool().Draw(t, "omit_"+arg) {
				continue
			}
			if c, ok := cm[arg]; ok {
				args[arg] = genSatisfying(c).Draw(t, "v_"+arg)
				continue
			}
			args[arg] = genValue().Draw(t, "v_"+arg)
		}
		return invocation{tool: tool, args: args}
	})
}

type invocation struct {
	tool string
	args map[string]any
}

// TestChainAttenuationIsSound is the milestone's second deliverable.
func TestChainAttenuationIsSound(t *testing.T) {
	var chains, validChains, permits, reuse int

	rapid.Check(t, func(t *rapid.T) {
		root := genCapabilities().Draw(t, "root")
		links := rapid.IntRange(1, 4).Draw(t, "links")
		chains++

		leaf := root
		for i := 0; i < links; i++ {
			child := genDerivation(leaf).Draw(t, fmt.Sprintf("child%d", i))
			if err := CheckI4(child, leaf); err != nil {
				return // not a valid derivation; the property says nothing about it
			}
			reuse += clauseReuse(child, leaf)
			leaf = child
		}
		validChains++

		for _, inv := range rapid.SliceOfN(genInvocation(leaf), 1, 3).Draw(t, "invocations") {
			if leaf.CheckInvocation(inv.tool, inv.args) != nil {
				continue
			}
			permits++
			if err := root.CheckInvocation(inv.tool, inv.args); err != nil {
				t.Fatalf("AUTHORITY LEAK: a chain of %d valid derivations produced a leaf "+
					"that authorizes an invocation the root denies\n"+
					"  root: %s\n  leaf: %s\n  tool: %q\n  args: %#v\n  root says: %v",
					links, renderCaps(root), renderCaps(leaf), inv.tool, inv.args, err)
			}
		}
	})

	if permits == 0 {
		t.Fatalf("vacuous: no leaf authorized any drawn invocation over %d chains (%d valid) — "+
			"the property asserted nothing", chains, validChains)
	}
	if reuse == 0 {
		t.Fatalf("vacuous for draft-02 §4.5 all: no valid link reused a derived clause for " +
			"several parent clauses")
	}
	t.Logf("%d chains drawn, %d valid, %d leaf-authorized invocations checked against the root, "+
		"%d valid all derivations reusing a clause", chains, validChains, permits, reuse)
}

// clauseReuse counts the all constraints in child that have fewer clauses
// than the parent all they attenuate. CheckI4 has passed, so every parent
// clause subsumes some derived clause, and with fewer of them at least one
// derived clause serves several parent clauses.
func clauseReuse(child, parent *Capabilities) int {
	n := 0
	for tool, cm := range child.tools() {
		pm := parent.tools()[tool]
		for arg, c := range cm {
			if p := pm[arg]; p != nil && p.Type == TypeAll && c.Type == TypeAll &&
				len(c.Clauses) < len(p.Clauses) {
				n++
			}
		}
	}
	return n
}

func renderCaps(c *Capabilities) string {
	if c == nil {
		return "<no capability entry>"
	}
	names := make([]string, 0, len(c.Tools))
	for name := range c.Tools {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s:", name)
		args := make([]string, 0, len(c.Tools[name]))
		for arg := range c.Tools[name] {
			args = append(args, arg)
		}
		sort.Strings(args)
		b.WriteByte('{')
		for j, arg := range args {
			if j > 0 {
				b.WriteString(", ")
			}
			opt := ""
			if c.Tools[name][arg].Optional {
				opt = "?"
			}
			fmt.Fprintf(&b, "%s%s=%s", arg, opt, render(*c.Tools[name][arg]))
		}
		b.WriteByte('}')
	}
	b.WriteByte('}')
	return b.String()
}

// genSatisfying draws a value the constraint is likely to accept. It exists
// only to keep the property from being vacuous: an argument value drawn blind
// almost never satisfies a drawn constraint, so the leaf almost never
// authorizes anything and the implication holds for want of an antecedent.
//
// It is a generator of candidates, never an oracle. CheckInvocation decides
// whether the leaf authorizes the invocation, and one draw in five ignores the
// constraint entirely so that the wilder shapes stay reachable.
func genSatisfying(c *Constraint) *rapid.Generator[any] {
	return rapid.Custom(func(t *rapid.T) any {
		if rapid.IntRange(0, 4).Draw(t, "wild") == 0 {
			return genValue().Draw(t, "wild_value")
		}
		switch c.Type {
		case TypeExact:
			return c.Value
		case TypeOneOf:
			if len(c.Values) > 0 {
				return rapid.SampledFrom(c.Values).Draw(t, "member")
			}
		case TypeRange:
			lo, hi := -1.0, 4.0
			if c.Min != nil {
				lo = *c.Min
			}
			if c.Max != nil {
				hi = *c.Max
			}
			if lo <= hi {
				return rapid.SampledFrom([]float64{lo, hi, (lo + hi) / 2}).Draw(t, "in_range")
			}
		case TypeSubset:
			if len(c.Allowed) > 0 {
				return anySlice(rapid.SliceOfN(rapid.SampledFrom(c.Allowed), 0, len(c.Allowed)).
					Draw(t, "subset"))
			}
			return []any{}
		case TypeContains:
			return anySlice(append(append([]any{}, c.Required...),
				rapid.SliceOfN(genScalar(), 0, 1).Draw(t, "extra")...))
		case TypeAll, TypeAny:
			if len(c.Clauses) > 0 {
				i := rapid.IntRange(0, len(c.Clauses)-1).Draw(t, "clause")
				return genSatisfying(&c.Clauses[i]).Draw(t, "clause_value")
			}
		}
		// not_one_of, wildcard, and every degenerate case above: most values
		// pass, so the general generator is already the right one.
		return genValue().Draw(t, "value")
	})
}

// anySlice normalises to []any so Check sees the same shape it would get from
// a JSON decode.
func anySlice(v []any) any { return v }
