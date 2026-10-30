package core

import (
	"errors"
	"fmt"
)

// Denial is a check failure that carries its own normative citation.
//
// Ref is set by the code that performed the check and is never recovered by
// reading an error message back. That distinction is the whole point of the
// type. Every denial message embeds attacker-supplied values — a tool name, an
// argument name, a constraint_type — so a citation parsed out of the rendered
// text is a citation the token's author can choose. The audit trace exists to
// name which clause of a public specification refused a call (ARCHITECTURE §6),
// and a forgeable ref does not produce a badly formatted explanation, it
// produces a false one.
//
// Every check that can deny states a Ref. A denial the trace cannot attribute
// is a bug in the check, not a gap in the log format.
type Denial struct {
	// Ref is the citation for the clause that fired, written the way the
	// audit trace records it: "§7 step 4p2, I4", "§3.4 exact", "§3.5.2".
	Ref string

	// Step is the draft-02 §8 step whose condition failed, such as "4b4",
	// set the same way: by the code that knows it, never parsed from text.
	// Empty where no step applies (configuration, the transport binding), and
	// where the token's position decides it, which the chain verifier then
	// supplies with AtStep.
	Step string

	err error
}

func (d *Denial) Error() string {
	if d.Ref == "" {
		return d.err.Error()
	}
	return d.err.Error() + " (" + d.Ref + ")"
}

func (d *Denial) Unwrap() error { return d.err }

// Deny builds a Denial. format MUST NOT repeat the citation: Error appends Ref,
// and writing it in both places is how the two drift apart.
func Deny(ref, format string, a ...any) error {
	return &Denial{Ref: ref, err: fmt.Errorf(format, a...)}
}

// DenyAt is Deny for a check that knows its draft-02 step.
func DenyAt(step, ref, format string, a ...any) error {
	return &Denial{Ref: ref, Step: step, err: fmt.Errorf(format, a...)}
}

// AtStep attributes err to step, for a caller that knows the position a
// failure arose at when the check that raised it could not. A step named
// deeper in err's chain still wins, by StepOf's innermost rule.
func AtStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return &Denial{Step: step, err: err}
}

// RefOf returns the citation of the innermost Denial in err's chain, or "" if
// the chain holds none.
//
// Innermost, because wrapping runs coarse to fine: the §7 orchestrator labels
// the step it was executing and the check inside it names the exact clause, so
// the deepest Denial is the most specific true statement available. A plain
// fmt.Errorf wrapper in between is transparent to this walk, which is why a
// wrapper that only adds a chain index does not need to be a Denial itself.
func RefOf(err error) string {
	ref := ""
	// Type assertion at each level rather than errors.As over the whole
	// chain: As would keep finding the outermost Denial and the walk would
	// never reach the finer one underneath it.
	for e := err; e != nil; e = errors.Unwrap(e) {
		if d, ok := e.(*Denial); ok && d.Ref != "" {
			ref = d.Ref
		}
	}
	return ref
}

// StepOf returns the draft-02 step of the innermost Denial in err's chain that
// names one, or "". Innermost for the reason RefOf gives.
func StepOf(err error) string {
	step := ""
	for e := err; e != nil; e = errors.Unwrap(e) {
		if d, ok := e.(*Denial); ok && d.Step != "" {
			step = d.Step
		}
	}
	return step
}
