package core

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDenialTextIsReproducible: with the same defect at two keys, the denial
// names the first key in sorted order on every run, so two runs over one
// token write the same audit text (PLAN-02 O1). Before, map iteration order
// picked the key.
func TestDenialTextIsReproducible(t *testing.T) {
	details := []json.RawMessage{json.RawMessage(`{"type":"attenuating_agent_token","tools":{` +
		`"t":{"tail":{"constraint_type":"bogus"},"head":{"constraint_type":"bogus"}}}}`)}
	open := &Capabilities{Tools: map[string]ConstraintMap{"t": {
		"head": {Type: "wildcard"}, "tail": {Type: "wildcard"}}}}
	for range 50 {
		if _, err := ParseCapabilities(details); err == nil || !strings.Contains(err.Error(), `"head"`) {
			t.Fatalf("ParseCapabilities error = %v, want the one for \"head\"", err)
		}
		err := open.CheckInvocation("t", map[string]any{"zeta": 1, "alpha": 1})
		if err == nil || !strings.Contains(err.Error(), `"alpha"`) {
			t.Fatalf("CheckInvocation error = %v, want the one for \"alpha\"", err)
		}
	}
}

// TestOptionalAndUnnamedEdges covers what the draft-02 vectors do not:
// optional must be a boolean, and null is not one; an argument literally
// named "*" is unnamed, so only a map with "*" admits it.
func TestOptionalAndUnnamedEdges(t *testing.T) {
	for _, opt := range []string{`null`, `"true"`, `1`} {
		details := []json.RawMessage{json.RawMessage(`{"type":"attenuating_agent_token","tools":` +
			`{"t":{"a":{"constraint_type":"wildcard","optional":` + opt + `}}}}`)}
		if _, err := ParseCapabilities(details); err == nil || !IsConstraintError(err) {
			t.Errorf("optional %s: ParseCapabilities = %v, want a constraint error (3n/4o)", opt, err)
		}
	}
	closed := &Capabilities{Tools: map[string]ConstraintMap{"t": {"a": {Type: TypeWildcard}}}}
	starred := &Capabilities{Tools: map[string]ConstraintMap{"t": {"a": {Type: TypeWildcard}, Unnamed: {Type: TypeWildcard}}}}
	args := map[string]any{"a": 1, Unnamed: 2}
	if err := closed.CheckInvocation("t", args); StepOf(err) != "6b" {
		t.Errorf("an argument named \"*\" against a map without \"*\": %v, want DENY at 6b", err)
	}
	if err := starred.CheckInvocation("t", args); err != nil {
		t.Errorf("an argument named \"*\" against a map with \"*\": %v, want PERMIT", err)
	}
}

// TestSameScopeNormalizesEmptyMaps: {} and {"*": wildcard} are the same
// constraint map (draft-02 §3.3), so a child that respells one as the other
// narrowed nothing and is flagged; naming an argument is a narrowing.
func TestSameScopeNormalizesEmptyMaps(t *testing.T) {
	tok := func(cm ConstraintMap) *Token {
		return &Token{MaxDepth: 2, Expires: 100, Caps: &Capabilities{Tools: map[string]ConstraintMap{"t": cm}}}
	}
	empty, star := tok(ConstraintMap{}), tok(ConstraintMap{Unnamed: {Type: TypeWildcard}})
	if !SameScope(star, empty) || !SameScope(empty, star) {
		t.Error("{} and {\"*\": wildcard} read as different scopes")
	}
	if SameScope(tok(ConstraintMap{"a": {Type: TypeWildcard}, Unnamed: {Type: TypeWildcard}}), empty) {
		t.Error("naming an argument under {} read as the same scope")
	}
}

// TestParseCapabilitiesMatchesNamesExactly: "TYPE" and "TOOLS" are unknown
// members of an authorization_details entry. Read case-insensitively, the
// first entry passed for an AAT entry and the second granted delete_file.
func TestParseCapabilitiesMatchesNamesExactly(t *testing.T) {
	disguised := json.RawMessage(`{"type":"https://example.com/other",` +
		`"TYPE":"attenuating_agent_token","tools":{"read_file":{}}}`)
	if caps, err := ParseCapabilities([]json.RawMessage{disguised}); err != nil || caps != nil {
		t.Errorf("ParseCapabilities(%s) = %+v, %v; want an entry of another type, ignored", disguised, caps, err)
	}

	shadowed := json.RawMessage(`{"type":"attenuating_agent_token",` +
		`"tools":{"read_file":{}},"TOOLS":{"delete_file":{}}}`)
	caps, err := ParseCapabilities([]json.RawMessage{shadowed})
	if err != nil || caps == nil {
		t.Fatalf("ParseCapabilities(%s) = %+v, %v", shadowed, caps, err)
	}
	if _, ok := caps.Tools["read_file"]; !ok || len(caps.Tools) != 1 {
		t.Errorf("tools = %v, want read_file alone", caps.Tools)
	}
}
