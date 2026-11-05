package proxy

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/igorkg/warden/internal/aat"
	"github.com/igorkg/warden/internal/aat/aattest"
	"github.com/igorkg/warden/internal/core"
)

// TestJTICacheWindow: a jti is refused while the PoP it was accepted from has
// its iat within the window, whichever side of now that iat is, and accepted
// again once it has left.
func TestJTICacheWindow(t *testing.T) {
	const w = 30
	var c JTICache
	if !c.CheckAndRecord("a", 1000, 1000, w) {
		t.Fatal("a first jti was refused")
	}
	if c.CheckAndRecord("a", 1000, 1030, w) {
		t.Fatal("a replay at the edge of the window was accepted")
	}
	if !c.CheckAndRecord("b", 1000, 1030, w) {
		t.Fatal("another jti was refused")
	}
	if !c.CheckAndRecord("a", 1031, 1031, w) {
		t.Fatal("a jti whose earlier iat left the window was refused")
	}
	// iat ahead of now, as 7g allows: kept until now passes iat + window.
	if !c.CheckAndRecord("f", 1061, 1031, w) || c.CheckAndRecord("f", 1061, 1091, w) {
		t.Fatal("a jti with an iat ahead of now left the cache before iat + window")
	}
	// The sweep at 1091 drops what left the window: "b" (iat 1000) and "a"
	// (iat 1031); "f" (iat 1061) stays.
	if got := c.JTIs(); len(got) != 1 || got[0] != "f" {
		t.Fatalf("JTIs = %q, want [f]", got)
	}
}

// TestDecideRefusesReplay is step 7i through the pipeline: the same
// presentation twice, and the second is refused at 7i, at the replay stage.
func TestDecideRefusesReplay(t *testing.T) {
	f := aattest.New(t, 3)
	e := enforcer(f)
	e.Replay = &JTICache{}
	m := f.Meta(t, aattest.Read, aattest.Allowed)

	if d := e.Decide(aattest.Read, rawArgs(t, aattest.Allowed), m); !d.allow {
		t.Fatalf("first use denied at %s/%s", d.stage, d.ref)
	}
	d := denied(t, e, aattest.Read, rawArgs(t, aattest.Allowed), m, "step 7i")
	if d.stage != "replay" || d.failedStep != "7i" {
		t.Errorf("stage %q, step %q; want replay and 7i", d.stage, d.failedStep)
	}
	// A new PoP for the same call is a new proof.
	if d := e.Decide(aattest.Read, rawArgs(t, aattest.Allowed), f.Meta(t, aattest.Read, aattest.Allowed)); !d.allow {
		t.Errorf("a new PoP was denied at %s/%s", d.stage, d.ref)
	}
}

// TestReplayRecordsOnlyOnPermit: draft-02 step 7i records a jti only after
// every other authorization check has passed, and warden's stage-5 extension
// gate, which runs after Verify, is one of them. A chain that verifies and is
// then refused by the gate must leave the cache empty.
func TestReplayRecordsOnlyOnPermit(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	root, err := aat.Mint(aat.Claims{
		JTI: "01957a41-0081-7c20-bf3a-00a0c91e0101", Issuer: aattest.RootIssuer,
		IssuedAt: aattest.Now - 100, Expires: aattest.Now + 3600,
		Confirmation: aat.Confirmation{JWK: aat.NewJWK(pub)},
		AuthorizationDetails: []json.RawMessage{json.RawMessage(`{"type":"attenuating_agent_token",` +
			`"tools":{"read_file":{}},"invocation_constraints":{"max_invocations":1}}`)},
	}, priv)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	pop, err := aat.SignPoP(aat.PoPClaims{
		JTI: "c980f2a1-4a37-4e88-bb3c-9defd37c0101", IssuedAt: aattest.Now, TokenID: root.Claims.JTI,
		AATHash: aat.ParentHash(root), Tool: aattest.Read, Args: map[string]any{},
	}, priv)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	e := &Enforcer{
		Verifier: &aat.Verifier{
			TrustAnchors: []aat.TrustAnchor{{Issuer: aattest.RootIssuer, Key: aat.NewJWK(pub)}},
			Limits:       core.DefaultLimits,
			PoPSkew:      aat.DefaultPoPSkew,
			Now:          func() int64 { return aattest.Now },
		},
		Replay: &JTICache{},
	}
	m := map[string]json.RawMessage{
		MetaChain: mustMarshal(t, []string{root.Compact()}),
		MetaPoP:   mustMarshal(t, pop),
		MetaSpec:  mustMarshal(t, SpecVersion),
	}
	d := denied(t, e, aattest.Read, json.RawMessage(`{}`), m, "§2.4")
	if d.stage != "extensions" {
		t.Fatalf("stage = %q, want the extension gate", d.stage)
	}
	if got := e.Replay.JTIs(); len(got) != 0 {
		t.Errorf("the cache recorded %q from a call the gate refused", got)
	}
}
