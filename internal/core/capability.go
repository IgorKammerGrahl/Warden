package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/igorkg/warden/internal/exactjson"
)

// CapabilityType is the authorization_details entry type this specification
// profiles (§3.3). Entries of any other type are ignored.
const CapabilityType = "attenuating_agent_token"

// ConstraintMap is one tool's argument constraint set: argument name to
// constraint, closed-world (draft-02 §3.3). An argument the map does not name
// is refused unless the map carries the reserved key Unnamed, and a named
// argument is required unless its constraint is Optional.
//
// Empty and nil mean the same thing and both are legal: an empty map is
// {"*": wildcard}, and normalized says so where a rule needs it.
type ConstraintMap map[string]*Constraint

// Unnamed is the reserved constraint-map key "*": the constraint for every
// argument the map does not name. It names no argument; a tool argument
// literally called "*" is unnamed (draft-02 §3.3).
const Unnamed = "*"

// normalized returns cm with the empty map written out as {"*": wildcard},
// the form draft-02 steps 4p2 and 6b are stated over.
func (cm ConstraintMap) normalized() ConstraintMap {
	if len(cm) == 0 {
		return ConstraintMap{Unnamed: {Type: TypeWildcard}}
	}
	return cm
}

// Capabilities is the tools map of the single §3.3 attenuating_agent_token
// entry: what a token authorizes, with the wire encoding gone.
//
// A nil *Capabilities is the empty capability set, which §7 step 4n defines as
// the meaning of a token carrying no such entry. Every method here is nil-safe
// for exactly that reason — the step-4n definitions are load-bearing for the
// non-leaf empty-capability token, and a nil check scattered across callers is
// how one of them gets forgotten.
type Capabilities struct {
	Tools map[string]ConstraintMap
}

// ParseCapabilities projects an authorization_details array onto the domain,
// enforcing the structural rules of §3.3.
//
// It returns nil when the array carries no attenuating_agent_token entry: that
// is the empty capability set of §7 step 4n, valid for a non-leaf derived
// token. Callers that need §3.3's "exactly one" — the root (§7 step 3m) and the
// leaf (step 6a) — check for nil themselves, because leaf-ness is knowable only
// to whoever holds the chain.
//
// More than one such entry is invalid (§3.3) and is an error, not a choice of
// which one to believe.
//
// MAX_CONSTRAINT_DEPTH (§7 steps 3n and 4o) is enforced here by way of
// ParseConstraint, which rejects an over-deep tree.
//
// checkLiterals is draft-02 §3.4's admissibility rule, which is part of
// constraint well-formedness (steps 3n and 4o). It runs on the bytes of every
// top-level entry of the attenuating_agent_token entry's constraint maps, as
// signed and before the entry is decoded, because decoding is what loses a
// literal binary64 cannot hold. Nothing else in the claims is handed to it:
// §3.4 asks admissible numbers of arguments and constraint values, and
// entries of other types are not this specification's to validate. core takes
// the check as a parameter because its definition belongs to the JCS
// serializer; aat passes jcs.CheckNumbers. A nil checkLiterals panics, since
// leaving it out would accept every inadmissible constraint in silence.
//
// ponytail: no duplicate tool-identifier scan (§3.3.1). Tokens reach this
// through aat.Parse, which canonicalizes the whole payload and so already
// rejects a duplicate key at any nesting depth. Add a token-stream scan here
// only if a caller ever feeds this bytes that did not come through that path.
func ParseCapabilities(details []json.RawMessage, checkLiterals func([]byte) error) (*Capabilities, error) {
	if checkLiterals == nil {
		panic("core: ParseCapabilities needs a literal check (draft-02 §3.4); aat passes jcs.CheckNumbers")
	}
	var found *Capabilities
	for i, raw := range details {
		var entry struct {
			Type  string                     `json:"type"`
			Tools map[string]json.RawMessage `json:"tools"`
		}
		if err := exactjson.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("core: authorization_details[%d]: %w", i, err)
		}
		if entry.Type != CapabilityType {
			continue // §3.3: entries of other types MUST be ignored.
		}
		if found != nil {
			return nil, Deny("§3.3",
				"core: authorization_details carries more than one %q entry; invalid",
				CapabilityType)
		}
		if entry.Tools == nil {
			return nil, Deny("§3.3",
				"core: %q entry has no tools member; MUST include one", CapabilityType)
		}
		caps := &Capabilities{Tools: make(map[string]ConstraintMap, len(entry.Tools))}
		// Every map here is walked in key order, so which of several defects
		// is reported, and the audit text with it, is the same on every run.
		for _, tool := range slices.Sorted(maps.Keys(entry.Tools)) {
			cm, err := parseConstraintMap(entry.Tools[tool], checkLiterals)
			if err != nil {
				return nil, fmt.Errorf("core: tool %q: %w", tool, err)
			}
			caps.Tools[tool] = cm
		}
		found = caps
	}
	return found, nil
}

func parseConstraintMap(raw json.RawMessage, checkLiterals func([]byte) error) (ConstraintMap, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("constraint map is not an object: %w", err)
	}
	// null is not {}: an absent map would read as open-world, which is the more
	// permissive reading of a malformed token.
	if obj == nil {
		return nil, Deny("§3.3", "constraint map is null")
	}
	cm := make(ConstraintMap, len(obj))
	for _, arg := range slices.Sorted(maps.Keys(obj)) {
		// Admissibility first, on the entry's bytes as signed: json.RawMessage
		// holds them verbatim, and the decode below is what would collapse
		// 9007199254740993 into 9007199254740992.
		if err := checkLiterals(obj[arg]); err != nil {
			return nil, constraintError{fmt.Errorf("argument %q: %w", arg,
				Deny("§3.4, RFC 8785 §3.2.2.3", "%w", err))}
		}
		var c *Constraint
		var err error
		if arg == Unnamed {
			// A wildcard with no optional member (draft-02 §3.4): parsed as a
			// nested constraint, so optional is an unrecognized member here.
			if c, err = ParseConstraint(obj[arg]); err == nil && c.Type != TypeWildcard {
				err = Deny("§3.3", "the \"*\" entry is %s, and must be a wildcard", c.Type)
			}
		} else {
			c, err = parseEntry(obj[arg])
		}
		if err != nil {
			return nil, constraintError{fmt.Errorf("argument %q: %w", arg, err)}
		}
		cm[arg] = c
	}
	return cm, nil
}

// constraintError is a failure inside one constraint tree: draft-02 step 3n
// for the root and 4o for a derived token, where a failure in the entry around
// it is 3m or 4n. Which of each pair applies is the token's position, which
// only the chain verifier knows; it asks IsConstraintError.
type constraintError struct{ err error }

func (e constraintError) Error() string { return e.err.Error() }
func (e constraintError) Unwrap() error { return e.err }

// IsConstraintError reports whether err arose inside a constraint tree.
func IsConstraintError(err error) bool { return errors.As(err, new(constraintError)) }

// tools is the nil-safe accessor §7 step 4n's definitions require: "the entry
// if present, or an empty capability entry with an empty tools map if absent".
func (c *Capabilities) tools() map[string]ConstraintMap {
	if c == nil {
		return nil
	}
	return c.Tools
}

// CheckI4 is capability monotonicity, §4.5 / draft-02 step 4p: tools(child)
// is a subset of tools(parent), the key rules hold over both normalized maps,
// and every child constraint is at least as restrictive as the parent's.
//
// Either side may be nil (§7 step 4n): a nil child authorizes nothing and
// trivially passes, a nil parent authorizes nothing so any non-empty child
// fails at p1.
func CheckI4(child, parent *Capabilities) error {
	parentTools, childTools := parent.tools(), child.tools()
	for _, tool := range slices.Sorted(maps.Keys(childTools)) {
		childMap := childTools[tool].normalized()
		parentMap, ok := parentTools[tool]
		if !ok {
			return DenyAt("4p1", "§7 step 4p1, I4",
				"core: child authorizes tool %q that the parent does not", tool)
		}
		parentMap = parentMap.normalized()
		_, parentStar := parentMap[Unnamed]
		_, childStar := childMap[Unnamed]

		// p2, the key rules. A key the child adds is one the parent forbade
		// unless the parent's "*" already admitted it; a key the child drops
		// becomes forbidden, which narrows only if the parent let it be
		// omitted, and only if no child "*" readmits it with any value.
		if childStar && !parentStar {
			return DenyAt("4p2", "§7 step 4p2, I4",
				"core: tool %q: child constraint map admits unnamed arguments (\"*\") and the parent's does not", tool)
		}
		for _, arg := range slices.Sorted(maps.Keys(childMap)) {
			if _, named := parentMap[arg]; !named && !parentStar {
				return DenyAt("4p2", "§7 step 4p2, I4",
					"core: tool %q: child names argument %q, which the parent neither names nor admits under \"*\"",
					tool, arg)
			}
		}
		for _, arg := range slices.Sorted(maps.Keys(parentMap)) {
			if _, kept := childMap[arg]; kept || arg == Unnamed {
				continue
			}
			if !parentMap[arg].Optional {
				return DenyAt("4p2", "§7 step 4p2, I4",
					"core: tool %q: child constraint map drops the parent's required argument %q", tool, arg)
			}
			if childStar {
				return DenyAt("4p2", "§7 step 4p2, I4",
					"core: tool %q: child drops the parent's optional argument %q and keeps \"*\", "+
						"which readmits it with any value", tool, arg)
			}
		}

		// p3. An argument the parent requires stays required.
		for _, arg := range slices.Sorted(maps.Keys(childMap)) {
			if p, named := parentMap[arg]; named && arg != Unnamed && !p.Optional && childMap[arg].Optional {
				return DenyAt("4p3", "§7 step 4p3, I4",
					"core: tool %q: child marks argument %q optional, and the parent requires it", tool, arg)
			}
		}

		// p4, against the parent's constraint for the key or, for a key the
		// parent does not name, its "*", which p2 has made sure exists.
		for _, arg := range slices.Sorted(maps.Keys(childMap)) {
			p, named := parentMap[arg]
			if !named {
				p = parentMap[Unnamed]
			}
			if !Subsumes(childMap[arg], p) {
				return DenyAt("4p4", "§4.5, §7 step 4p4, I4",
					"core: tool %q argument %q: child constraint does not subsume the parent's",
					tool, arg)
			}
		}
	}
	return nil
}

// CheckInvocation is §7 step 6b: does this capability set authorize calling
// tool with args?
//
// The closed-world rules of §3.3 are a security property, not a configuration
// option: an argument the normalized map does not name is checked against its
// "*" constraint, or refused when there is none, and a named argument the
// invocation omits is refused unless its constraint is optional.
func (c *Capabilities) CheckInvocation(tool string, args map[string]any) error {
	cm, ok := c.tools()[tool]
	if !ok {
		return DenyAt("6b", "§7 step 6b", "core: tool %q is not authorized", tool)
	}
	cm = cm.normalized()
	for _, name := range slices.Sorted(maps.Keys(args)) {
		// An argument literally named "*" is unnamed, and cm["*"] is the
		// constraint for unnamed arguments, so the lookup is right for it too.
		constraint := cm[name]
		if constraint == nil {
			constraint = cm[Unnamed]
		}
		if constraint == nil {
			return DenyAt("6b", "§7 step 6b, §3.3 closed-world",
				"core: tool %q: argument %q is not named in the constraint map, which has no \"*\"",
				tool, name)
		}
		if !constraint.Check(args[name]) {
			// The ref names the constraint type because §6 wants the audit
			// trace to say which clause of §3.4 fired. Interpolating it is
			// safe in a way interpolating a tool name would not be:
			// ParseConstraint rejects any type outside Table 2, so this is a
			// validated enum, not attacker-chosen text.
			return DenyAt("6b", "§3.4 "+constraint.Type,
				"core: tool %q: argument %q does not satisfy its constraint", tool, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cm)) {
		if _, present := args[name]; present || name == Unnamed || cm[name].Optional {
			continue
		}
		return DenyAt("6b", "§7 step 6b, §3.3 closed-world",
			"core: tool %q: required argument %q is absent from the invocation", tool, name)
	}
	return nil
}
