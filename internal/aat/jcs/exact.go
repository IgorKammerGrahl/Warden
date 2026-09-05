package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// CheckNumbers reports whether every JSON number in data survives RFC 8785
// canonicalization without changing value.
//
// This is deliberately NOT part of Canonicalize. RFC 8785 §3.2.2.3 defines
// number serialization over IEEE 754 doubles, so collapsing 9007199254740993 to
// 9007199254740992 is conformant behaviour, and a Canonicalize that refused it
// would diverge from the RFC's own test vectors — which is the one property
// M0a exists to protect, because it is what makes a future interop failure
// attributable. The collapse is correct for canonicalization and unacceptable
// for authorization, so the check is a separate, opt-in obligation of the
// caller that is about to make a decision.
//
// Why a decision cannot tolerate it: two distinct argument values that
// canonicalize identically are indistinguishable to §7 step 7f, so a PoP
// committing to 9007199254740992 matches an invocation carrying
// 9007199254740993 — and warden relays the client's original bytes upstream, so
// the server would act on a value neither the PoP nor the constraint check ever
// saw. The lost precision is not a rounding inconvenience; it is a gap between
// the value authorized and the value executed.
//
// The criterion has two halves, because a literal can fail to name its own
// value in two ways. Either RFC 8785 gives it a canonical form denoting a
// different number, or it gives it no canonical form at all -- 1e400 is
// well-formed JSON and is +Inf under §3.2.2.3's binary64, which §3.2.2.3
// cannot serialize. Both are the same defect for a caller about to decide
// something: the literal does not determine a value every conforming
// implementation agrees on.
//
// Compared as exact rationals. That accepts every canonical document
// (canonicalizing is idempotent, so its own output always passes), accepts
// harmless rewrites like 1.0 to 1, -0 to 0 and 1e21 to 1e+21, and rejects
// exactly the literals whose value the canonical form no longer names.
func CheckNumbers(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// Malformed input is not this function's to report: the caller
			// canonicalizes too, and that path produces the better message.
			return nil
		}
		num, ok := tok.(json.Number)
		if !ok {
			continue
		}
		if err := checkNumber(num.String()); err != nil {
			return err
		}
	}
}

func checkNumber(lit string) error {
	f, err := parseDouble(lit)
	if err != nil {
		return nil // Canonicalize will reject it with a better message.
	}
	canonical, err := formatNumber(f)
	if err != nil {
		// RFC 8785 prescribes no serialization for this literal: 1e400 parses
		// to +Inf and §3.2.2.3 cannot write it. That is inadmissibility, not a
		// malformed document, and it is this function's to report.
		//
		// Deferring it to Canonicalize used to be enough because the two
		// callers that existed both canonicalized afterwards. The invocation-
		// argument gate does not: proxy.bind checks the raw arguments and then
		// decodes them, so with this branch silent the only thing between
		// 1e400 and a permitted call is encoding/json declining to fit it in a
		// float64 -- an accident of the decoder, surfacing as a
		// malformed-arguments denial rather than as the numeric-domain refusal
		// it is.
		return fmt.Errorf("jcs: the number %s has no RFC 8785 canonical form, "+
			"so no value it could be checked against is well defined: %w", lit, err)
	}
	want, ok := new(big.Rat).SetString(lit)
	if !ok {
		return nil
	}
	got, ok := new(big.Rat).SetString(canonical)
	if !ok {
		return nil
	}
	if want.Cmp(got) != 0 {
		return fmt.Errorf("jcs: the number %s does not survive RFC 8785 canonicalization: "+
			"it canonicalizes to %s, so the canonical form no longer names the value given", lit, canonical)
	}
	return nil
}
