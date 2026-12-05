package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// acceptLiterals is a literal check that accepts everything, for tests about
// something other than admissibility.
func acceptLiterals([]byte) error { return nil }

// TestParseCapabilitiesNeedsALiteralCheck: without one, every inadmissible
// constraint would be accepted in silence, so a nil check panics, whatever
// the details hold.
func TestParseCapabilitiesNeedsALiteralCheck(t *testing.T) {
	for _, details := range [][]json.RawMessage{
		nil,
		{json.RawMessage(`{"type":"attenuating_agent_token","tools":{"t":{}}}`)},
	} {
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "literal check") {
					t.Errorf("ParseCapabilities(%s, nil) recovered %v; want a panic naming the literal check", details, r)
				}
			}()
			_, _ = ParseCapabilities(details, nil)
		}()
	}
}

// TestLiteralCheckSeesEachEntryAsWritten: the check is handed each top-level
// constraint-map entry of the AAT entry, "*" included, byte for byte as signed
// and in key order. Nothing outside the constraint maps reaches it, and nothing
// from an entry of another type. It runs before the entry is decoded, and its
// refusal is a constraint error (3n/4o) citing §3.4.
func TestLiteralCheckSeesEachEntryAsWritten(t *testing.T) {
	const (
		a    = `{"constraint_type":"exact", "value":9007199254740993}`
		b    = `{ "constraint_type" : "range", "max" : 1.50 }`
		star = `{"constraint_type":"wildcard"}`
	)
	details := []json.RawMessage{
		json.RawMessage(`{"type":"https://example.com/other","n":1e-400,` +
			`"tools":{"t":{"x":{"constraint_type":"exact","value":2}}}}`),
		json.RawMessage(`{"type":"attenuating_agent_token","n":9007199254740993,` +
			`"tools":{"t":{"b":` + b + `,"*":` + star + `,"a":` + a + `}}}`),
	}
	var seen []string
	record := func(raw []byte) error { seen = append(seen, string(raw)); return nil }
	if _, err := ParseCapabilities(details, record); err != nil {
		t.Fatalf("ParseCapabilities: %v", err)
	}
	if want := []string{star, a, b}; !slices.Equal(seen, want) {
		t.Errorf("checked %q, want %q", seen, want)
	}

	// The entry is malformed as well, and the check's refusal is the one
	// reported, so the check ran first.
	refuse := errors.New("inadmissible")
	bogus := []json.RawMessage{json.RawMessage(
		`{"type":"attenuating_agent_token","tools":{"t":{"a":{"constraint_type":"bogus"}}}}`)}
	_, err := ParseCapabilities(bogus, func([]byte) error { return refuse })
	if !errors.Is(err, refuse) || !IsConstraintError(err) || RefOf(err) != "§3.4, RFC 8785 §3.2.2.3" {
		t.Errorf("ParseCapabilities with a refusing check = %v (ref %q); "+
			"want that refusal, as a constraint error citing §3.4", err, RefOf(err))
	}
}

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
		if _, err := ParseCapabilities(details, acceptLiterals); err == nil || !strings.Contains(err.Error(), `"head"`) {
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
		if _, err := ParseCapabilities(details, acceptLiterals); err == nil || !IsConstraintError(err) {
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
	if caps, err := ParseCapabilities([]json.RawMessage{disguised}, acceptLiterals); err != nil || caps != nil {
		t.Errorf("ParseCapabilities(%s) = %+v, %v; want an entry of another type, ignored", disguised, caps, err)
	}

	shadowed := json.RawMessage(`{"type":"attenuating_agent_token",` +
		`"tools":{"read_file":{}},"TOOLS":{"delete_file":{}}}`)
	caps, err := ParseCapabilities([]json.RawMessage{shadowed}, acceptLiterals)
	if err != nil || caps == nil {
		t.Fatalf("ParseCapabilities(%s) = %+v, %v", shadowed, caps, err)
	}
	if _, ok := caps.Tools["read_file"]; !ok || len(caps.Tools) != 1 {
		t.Errorf("tools = %v, want read_file alone", caps.Tools)
	}
}
