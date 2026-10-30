package core

import (
	"fmt"
	"testing"
)

// TestStepOf: the innermost Denial that names a step wins, an AtStep wrapper
// supplies one only where nothing deeper did, and a step-only wrapper neither
// hides the ref underneath nor adds an empty "()" to the message.
func TestStepOf(t *testing.T) {
	inner := DenyAt("4c", "§7 step 4c, I1", "core: child iss mismatch")
	if got := StepOf(AtStep("4b", fmt.Errorf("aat: chain[1]: %w", inner))); got != "4c" {
		t.Errorf("StepOf = %q, want the inner check's 4c", got)
	}
	positional := AtStep("4o", fmt.Errorf("aat: chain[1]: %w", Deny("§3.5.2", "constraint: unrecognized")))
	if got, ref := StepOf(positional), RefOf(positional); got != "4o" || ref != "§3.5.2" {
		t.Errorf("StepOf, RefOf = %q, %q; want 4o and the inner §3.5.2", got, ref)
	}
	if got := positional.Error(); got != "aat: chain[1]: constraint: unrecognized (§3.5.2)" {
		t.Errorf("Error() = %q", got)
	}
	if got := StepOf(Deny("§4.4", "configuration")); got != "" {
		t.Errorf("StepOf = %q, want \"\" where no step applies", got)
	}
	if AtStep("1", nil) != nil {
		t.Error("AtStep(step, nil) is not nil")
	}
}
