package aat

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/igorkg/warden/internal/aat/jcs"
	"github.com/igorkg/warden/internal/aat/jws"
	"github.com/igorkg/warden/internal/exactjson"
)

// PoPClaims is the proof-of-possession JWT claim set of draft §5.2 Table 4.
// The holder of the leaf token produces one per tool invocation, signed with
// the private key matching the leaf token's cnf.jwk.
type PoPClaims struct {
	JTI      string `json:"jti"`
	IssuedAt int64  `json:"iat"`
	TokenID  string `json:"aat_id"`
	// AATHash binds the proof to one leaf token instance: base64url-nopad of
	// SHA-256 over the leaf's JWS signing input, the par_hash formula, so a
	// producer fills it with ParentHash(leaf). aat_id alone names a jti, and
	// two tokens can carry the same one (draft-02 step 7c).
	AATHash string `json:"aat_hash"`
	Tool    string `json:"aat_tool"`
	// Audience is OPTIONAL. When present it must identify the enforcement
	// point (step 7d); whether it may be absent is the enforcement point's
	// policy (Verifier.RequirePoPAudience), not this package's.
	Audience string `json:"aat_aud,omitempty"`
	// Args is the hta member: argument names to argument values.
	Args map[string]any `json:"hta"`
	// Nonce is OPTIONAL: a value the enforcement point supplied (draft-02
	// §7.2). Only step 7h reads it, and only where a nonce is required, so its
	// shape is not a parse error: ParsePoP fills it when the claim is a string
	// and leaves it empty otherwise. The "-" keeps it out of the strict decode;
	// SignPoP emits it.
	Nonce string `json:"-"`
}

var requiredPoPClaims = []string{"jti", "iat", "aat_id", "aat_hash", "aat_tool", "hta"}

// PoP is a parsed PoP JWT. Unverified until Verify returns nil.
type PoP struct {
	Claims PoPClaims

	msg     *jws.Message
	compact string
}

// SignPoP produces a PoP JWT. key is the leaf token holder's private key.
func SignPoP(c PoPClaims, key ed25519.PrivateKey) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}

	raw, err := json.Marshal(struct {
		PoPClaims
		Nonce string `json:"nonce,omitempty"`
	}{c, c.Nonce})
	if err != nil {
		return "", fmt.Errorf("aat: marshal PoP claims: %w", err)
	}
	// Draft-02 no longer requires a JCS-canonical PoP payload, and the
	// verifier accepts any serialization. Producing one keeps the output
	// reproducible byte for byte.
	payload, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", fmt.Errorf("aat: canonicalize PoP claims: %w", err)
	}

	return jws.Sign(jws.Header{Alg: jws.Ed25519, Typ: PoPType}, payload, key)
}

// ParsePoP decodes and structurally validates a PoP JWT without verifying it.
func ParsePoP(compact string) (*PoP, error) {
	if err := checkSize("PoP", len(compact)); err != nil {
		return nil, claimErr("", err)
	}

	msg, err := jws.Parse(compact)
	if err != nil {
		return nil, claimErr("", err)
	}

	// Duplicate claim names (step 7b) and invalid UTF-8, as in Parse; the
	// canonical form is discarded. Draft-02 dropped the requirement that the
	// payload be JCS-canonical, so any serialization of the claims is accepted.
	if _, err := jcs.Canonicalize(msg.Payload); err != nil {
		return nil, claimErr("", fmt.Errorf("aat: invalid PoP payload: %w", err))
	}

	var present map[string]json.RawMessage
	if err := json.Unmarshal(msg.Payload, &present); err != nil {
		return nil, claimErr("", fmt.Errorf("aat: PoP payload is not a JSON object: %w", err))
	}
	for _, name := range requiredPoPClaims {
		if _, ok := present[name]; !ok {
			return nil, claimErr(name, fmt.Errorf("aat: required PoP claim %q is absent (§5.2 Table 4)", name))
		}
	}

	var c PoPClaims
	if err := exactjson.Unmarshal(msg.Payload, &c); err != nil {
		return nil, claimErr(fieldOf(err), fmt.Errorf("aat: decode PoP claims: %w", err))
	}
	// A present aat_aud must identify the enforcement point, and "" identifies
	// none; the decoded string cannot tell it from an absent one, so the
	// distinction is drawn here.
	if _, ok := present["aat_aud"]; ok && c.Audience == "" {
		return nil, claimErr("aat_aud", errors.New("aat: PoP aat_aud is present but empty"))
	}
	if raw, ok := present["nonce"]; ok {
		_ = json.Unmarshal(raw, &c.Nonce) // not a string: left empty, which 7h reads as no nonce
	}
	if err := c.validate(); err != nil {
		return nil, err
	}

	return &PoP{Claims: c, msg: msg, compact: compact}, nil
}

// verify checks the PoP signature against key, which the caller takes from the
// leaf token's cnf.jwk. It does not check freshness (§5.3), audience, or that
// aat_tool names a tool the leaf token authorizes — those are M0b.
func (p *PoP) verify(key *JWK) error {
	if err := key.checkAlgorithm(p.msg.Header.Alg); err != nil {
		return err
	}
	pub, err := key.PublicKey()
	if err != nil {
		return err
	}
	return p.msg.Verify(pub)
}

// Compact returns the wire form.
func (p *PoP) Compact() string { return p.compact }

// Payload returns the claim bytes exactly as signed.
func (p *PoP) Payload() []byte { return p.msg.Payload }

// SigningInput returns the RFC 7515 §5.1 signing input.
func (p *PoP) SigningInput() []byte { return p.msg.SigningInput }

func (c PoPClaims) validate() error {
	if c.JTI == "" {
		return claimErr("jti", errors.New("aat: PoP jti is empty (§5.2 Table 4)"))
	}
	if err := checkUUIDCase("PoP jti", c.JTI); err != nil {
		return claimErr("jti", err)
	}
	if c.IssuedAt <= 0 {
		return claimErr("iat", fmt.Errorf("aat: PoP iat is %d, want a positive NumericDate", c.IssuedAt))
	}
	if c.TokenID == "" {
		return claimErr("aat_id", errors.New("aat: PoP aat_id is empty (§5.2 Table 4)"))
	}
	if c.AATHash == "" {
		return claimErr("aat_hash", errors.New("aat: PoP aat_hash is empty (draft-02 step 7c)"))
	}
	if c.Tool == "" {
		return claimErr("aat_tool", errors.New("aat: PoP aat_tool is empty (§5.2 Table 4)"))
	}
	if c.Args == nil {
		return claimErr("hta", errors.New("aat: PoP hta is absent or null (§5.2 Table 4)"))
	}
	return nil
}
