package jws

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

// RFC 8037 Appendix A: the published Ed25519 JWS example. Its header names the
// polymorphic "EdDSA", which RFC 9864 deprecates and draft-02 forbids
// accepting, so Parse must refuse it. Its signature is still the only
// cross-implementation evidence in this package that our Ed25519 signing and
// base64url encoding agree with everyone else's.
const (
	rfc8037PrivateD = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
	rfc8037PublicX  = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	rfc8037Payload  = "Example of Ed25519 signing"
	rfc8037Compact  = "eyJhbGciOiJFZERTQSJ9." +
		"RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc." +
		"hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5B" +
		"hVsPt9g7sVvpAr_MuM0KAg"
)

func rfc8037Keys(t testing.TB) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(rfc8037PrivateD)
	if err != nil {
		t.Fatalf("decode d: %v", err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(rfc8037PublicX)
	if err != nil {
		t.Fatalf("decode x: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatalf("RFC 8037 d and x disagree: derived %x, want %x",
			priv.Public().(ed25519.PublicKey), pub)
	}
	return priv, ed25519.PublicKey(pub)
}

// ed25519Compact is the RFC 8037 payload signed under the RFC 8037 key with the
// draft-02 header {"alg":"Ed25519"}: a deterministic token that Parse accepts.
func ed25519Compact(t testing.TB) string {
	t.Helper()
	priv, _ := rfc8037Keys(t)
	compact, err := Sign(Header{Alg: Ed25519}, []byte(rfc8037Payload), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return compact
}

func testKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv, pub
}

func TestRFC8037Vector(t *testing.T) {
	priv, pub := rfc8037Keys(t)
	want := strings.Split(rfc8037Compact, ".")

	// Ed25519 is deterministic, so signing the RFC's signing input must
	// reproduce the RFC's signature byte for byte.
	if got := b64.EncodeToString(ed25519.Sign(priv, []byte(want[0]+"."+want[1]))); got != want[2] {
		t.Errorf("signature = %q, want %q", got, want[2])
	}

	// The same payload under the draft-02 header: our payload encoding is the
	// RFC's, and the token parses and verifies.
	compact := ed25519Compact(t)
	if got := strings.Split(compact, ".")[1]; got != want[1] {
		t.Errorf("payload part = %q, want %q", got, want[1])
	}
	msg, err := Parse(compact)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if msg.Header.Alg != Ed25519 {
		t.Errorf("Header.Alg = %q, want %q", msg.Header.Alg, Ed25519)
	}
	if string(msg.Payload) != rfc8037Payload {
		t.Errorf("Payload = %q, want %q", msg.Payload, rfc8037Payload)
	}
	if err := msg.Verify(pub); err != nil {
		t.Errorf("Verify: %v", err)
	}

	if _, err := Parse(rfc8037Compact); err == nil {
		t.Error(`Parse accepted the RFC 8037 token, whose alg is the deprecated "EdDSA"`)
	}
}

func TestSigningInput(t *testing.T) {
	// RFC 7515 §5.1: BASE64URL(protected header) || '.' || BASE64URL(payload).
	compact := ed25519Compact(t)
	msg, err := Parse(compact)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := compact[:strings.LastIndex(compact, ".")]
	if string(msg.SigningInput) != want {
		t.Errorf("SigningInput = %q, want %q", msg.SigningInput, want)
	}
}

func TestRoundTrip(t *testing.T) {
	priv, pub := testKeys(t)
	payloads := [][]byte{
		[]byte(`{}`),
		[]byte(`{"jti":"01900000-0000-7000-8000-000000000000"}`),
		bytes.Repeat([]byte("a"), 4096),
		{0x00, 0xff, 0x80}, // the payload is opaque octets to this layer
	}
	for _, p := range payloads {
		compact, err := Sign(Header{Alg: Ed25519, Typ: "aat+jwt"}, p, priv)
		if err != nil {
			t.Fatalf("Sign(%q): %v", p, err)
		}
		if strings.Contains(compact, "=") {
			t.Errorf("Sign(%q) = %q, contains base64 padding", p, compact)
		}
		msg, err := Parse(compact)
		if err != nil {
			t.Fatalf("Parse(%q): %v", compact, err)
		}
		if !bytes.Equal(msg.Payload, p) {
			t.Errorf("round-trip payload = %q, want %q", msg.Payload, p)
		}
		if msg.Header.Typ != "aat+jwt" {
			t.Errorf("Header.Typ = %q, want %q", msg.Header.Typ, "aat+jwt")
		}
		if err := msg.Verify(pub); err != nil {
			t.Errorf("Verify(%q): %v", p, err)
		}
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	priv, _ := testKeys(t)
	_, otherPub := testKeys(t)

	compact, err := Sign(Header{Alg: Ed25519}, []byte(`{"a":1}`), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	msg, err := Parse(compact)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := msg.Verify(otherPub); err == nil {
		t.Error("Verify with the wrong key succeeded")
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	priv, pub := testKeys(t)
	compact, err := Sign(Header{Alg: Ed25519, Kid: "k1"}, []byte(`{"amount":1}`), priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parts := strings.Split(compact, ".")

	tests := []struct {
		name    string
		mutate  func(p []string) string
		wantErr bool
	}{
		{
			name: "payload swapped",
			mutate: func(p []string) string {
				return p[0] + "." +
					base64.RawURLEncoding.EncodeToString([]byte(`{"amount":9}`)) + "." + p[2]
			},
		},
		{
			name: "header kid changed",
			mutate: func(p []string) string {
				h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"Ed25519","kid":"k2"}`))
				return h + "." + p[1] + "." + p[2]
			},
		},
		{
			name: "signature bit flipped",
			mutate: func(p []string) string {
				sig, _ := base64.RawURLEncoding.DecodeString(p[2])
				sig[0] ^= 0x01
				return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
			},
		},
		{
			name: "signature truncated",
			mutate: func(p []string) string {
				sig, _ := base64.RawURLEncoding.DecodeString(p[2])
				return p[0] + "." + p[1] + "." +
					base64.RawURLEncoding.EncodeToString(sig[:len(sig)-1])
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := Parse(tt.mutate(parts))
			if err != nil {
				return // rejecting at parse time is also a rejection
			}
			if err := msg.Verify(pub); err == nil {
				t.Error("Verify accepted a tampered token")
			}
		})
	}
}

// TestParseRejectsAlg covers draft §8.13: an explicit allowlist, alg:"none"
// rejected unconditionally, and a missing alg never treated as permitted.
func TestParseRejectsAlg(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"none lowercase", `{"alg":"none"}`},
		{"none uppercase", `{"alg":"NONE"}`},
		{"none mixed case", `{"alg":"None"}`},
		{"alg absent", `{}`},
		{"alg absent but typ present", `{"typ":"JWT"}`},
		{"alg empty", `{"alg":""}`},
		{"alg null", `{"alg":null}`},
		{"HS256", `{"alg":"HS256"}`},
		{"RS256", `{"alg":"RS256"}`},
		{"ES256", `{"alg":"ES256"}`},
		{"PS256", `{"alg":"PS256"}`},
		{"EdDSA, deprecated by RFC 9864", `{"alg":"EdDSA"}`},
		{"Ed25519 wrong case", `{"alg":"ED25519"}`},
		{"Ed25519 lower case", `{"alg":"ed25519"}`},
		{"alg not a string", `{"alg":1}`},
		{"crit unrecognized", `{"alg":"Ed25519","crit":["exp"]}`},
		{"crit empty (draft-02 J.7.15)", `{"alg":"Ed25519","crit":[]}`},
		{"crit null", `{"alg":"Ed25519","crit":null}`},
		{"duplicate alg, none first", `{"alg":"none","alg":"Ed25519"}`},
		{"duplicate alg, Ed25519 first", `{"alg":"Ed25519","alg":"none"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compact := base64.RawURLEncoding.EncodeToString([]byte(tt.header)) +
				"." + base64.RawURLEncoding.EncodeToString([]byte(`{"a":1}`)) +
				"." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0}, 64))
			if _, err := Parse(compact); err == nil {
				t.Errorf("Parse accepted header %s", tt.header)
			}
		})
	}
}

// TestParseMatchesHeaderNamesExactly: RFC 7515 header parameter names are
// case-sensitive, so "ALG" and "CRIT" are unrecognized parameters, ignored,
// and neither can stand in for alg or crit.
func TestParseMatchesHeaderNamesExactly(t *testing.T) {
	for _, tt := range []struct {
		name, header string
		wantErr      bool
	}{
		{"ALG after alg does not replace it", `{"alg":"none","ALG":"Ed25519"}`, true},
		{"CRIT is not crit", `{"alg":"Ed25519","CRIT":["exp"]}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			compact := base64.RawURLEncoding.EncodeToString([]byte(tt.header)) +
				"." + base64.RawURLEncoding.EncodeToString([]byte(`{"a":1}`)) +
				"." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0}, 64))
			if _, err := Parse(compact); (err != nil) != tt.wantErr {
				t.Errorf("Parse(header %s) error = %v, want error: %v", tt.header, err, tt.wantErr)
			}
		})
	}
}

// TestParseRejectsNoneWithEmptySignature is the classic unsecured-JWS attack:
// header alg:"none" with the signature part empty.
func TestParseRejectsNoneWithEmptySignature(t *testing.T) {
	compact := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) +
		"." + base64.RawURLEncoding.EncodeToString([]byte(`{"del_depth":0}`)) + "."
	if _, err := Parse(compact); err == nil {
		t.Error("Parse accepted an unsecured JWS")
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	good := ed25519Compact(t)
	parts := strings.Split(good, ".")

	tests := []struct{ name, compact string }{
		{"empty", ""},
		{"no separators", "abc"},
		{"one separator", parts[0] + "." + parts[1]},
		{"four parts", good + "." + parts[2]},
		{"empty header", "." + parts[1] + "." + parts[2]},
		{"empty payload part", parts[0] + ".." + parts[2]},
		{"empty signature part", parts[0] + "." + parts[1] + "."},
		{"padded base64", parts[0] + "=." + parts[1] + "." + parts[2]},
		{"standard base64 alphabet", parts[0] + "+" + "." + parts[1] + "." + parts[2]},
		{"header not base64", "!!!." + parts[1] + "." + parts[2]},
		{"signature not base64", parts[0] + "." + parts[1] + ".!!!"},
		{"header not JSON", base64.RawURLEncoding.EncodeToString([]byte("notjson")) +
			"." + parts[1] + "." + parts[2]},
		{"header is an array", base64.RawURLEncoding.EncodeToString([]byte(`["Ed25519"]`)) +
			"." + parts[1] + "." + parts[2]},
		{"leading whitespace", " " + good},
		{"trailing newline", good + "\n"},
		{"JWE five parts", parts[0] + "." + parts[1] + "." + parts[2] + ".." + parts[2]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.compact); err == nil {
				t.Errorf("Parse(%q) succeeded, want error", tt.compact)
			}
		})
	}
}

func TestSignRejectsBadAlgorithm(t *testing.T) {
	priv, _ := testKeys(t)
	for _, alg := range []Algorithm{"none", "HS256", "", "EDDSA", "EdDSA"} {
		if _, err := Sign(Header{Alg: alg}, []byte(`{}`), priv); err == nil {
			t.Errorf("Sign accepted alg %q", alg)
		}
	}
}

func TestSignRejectsBadKey(t *testing.T) {
	if _, err := Sign(Header{Alg: Ed25519}, []byte(`{}`), nil); err == nil {
		t.Error("Sign accepted a nil key")
	}
	if _, err := Sign(Header{Alg: Ed25519}, []byte(`{}`), make(ed25519.PrivateKey, 5)); err == nil {
		t.Error("Sign accepted a short key")
	}
}

func TestSignRejectsEmptyPayload(t *testing.T) {
	priv, _ := testKeys(t)
	if _, err := Sign(Header{Alg: Ed25519}, nil, priv); err == nil {
		t.Error("Sign accepted an empty payload")
	}
}

func TestVerifyRejectsBadKey(t *testing.T) {
	msg, err := Parse(ed25519Compact(t))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := msg.Verify(nil); err == nil {
		t.Error("Verify accepted a nil key")
	}
	if err := msg.Verify(make(ed25519.PublicKey, 5)); err == nil {
		t.Error("Verify accepted a short key")
	}
}

// FuzzParse exercises the decode path on attacker-controlled bytes. Draft §7
// requires extracting jti before signature verification, so Parse necessarily
// runs before the token is trusted: it must never panic.
func FuzzParse(f *testing.F) {
	f.Add(ed25519Compact(f))
	f.Add(rfc8037Compact)
	f.Add("")
	f.Add("..")
	f.Add("eyJhbGciOiJub25lIn0..")
	f.Add(strings.Repeat(".", 64))

	_, pub := rfc8037Keys(f)
	f.Fuzz(func(t *testing.T, s string) {
		msg, err := Parse(s)
		if err != nil {
			return
		}
		if msg.Header.Alg != Ed25519 {
			t.Fatalf("Parse accepted alg %q", msg.Header.Alg)
		}
		// Verifying must be safe on anything Parse accepted.
		_ = msg.Verify(pub)
	})
}
