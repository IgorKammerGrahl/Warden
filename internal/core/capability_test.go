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
