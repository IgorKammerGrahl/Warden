package core

import (
	"encoding/json"
	"testing"
)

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
