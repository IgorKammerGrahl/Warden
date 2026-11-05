package proxy

import (
	"testing"
	"time"
)

// TestNonceLifetime walks the two slots through a rotation: a nonce is
// accepted for NonceLifetime after it was issued and no longer, the one handed
// out is replaced only once it is past half of that, and the previous one
// stays accepted after a rotation until its own lifetime ends.
func TestNonceLifetime(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0
	n := &Nonces{Now: func() time.Time { return now }}

	if n.Accepts("") {
		t.Fatal("an empty string is accepted before anything was issued")
	}
	a := n.Issue()
	if len(a) < 22 { // at least 128 bits in base64 or base32
		t.Fatalf("nonce %q is too short to carry 128 bits", a)
	}
	if !n.Accepts(a) || n.Accepts(a+"x") || n.Accepts("") {
		t.Fatal("Accepts does not match exactly the nonce just issued")
	}

	now = t0.Add(NonceLifetime/2 - time.Second)
	if got := n.Issue(); got != a {
		t.Fatalf("Issue rotated before half the lifetime: %q, want %q", got, a)
	}

	now = t0.Add(NonceLifetime / 2)
	b := n.Issue()
	if b == a {
		t.Fatal("Issue did not rotate at half the lifetime")
	}
	if !n.Accepts(a) || !n.Accepts(b) {
		t.Fatal("after a rotation both the previous and the current nonce must be accepted")
	}

	now = t0.Add(NonceLifetime)
	if !n.Accepts(a) {
		t.Fatal("a nonce is refused at exactly its lifetime")
	}
	now = t0.Add(NonceLifetime + time.Second)
	if n.Accepts(a) {
		t.Fatal("a nonce is accepted past its lifetime")
	}
	if !n.Accepts(b) {
		t.Fatal("the current nonce is refused before its lifetime")
	}

	// A second rotation pushes the first nonce out of both slots.
	c := n.Issue()
	if c == b || n.Accepts(a) || !n.Accepts(b) || !n.Accepts(c) {
		t.Fatalf("second rotation: a=%t b=%t c=%t, want only b and c accepted", n.Accepts(a), n.Accepts(b), n.Accepts(c))
	}

	// Another process's nonces are not this one's.
	if (&Nonces{}).Accepts(c) {
		t.Fatal("a fresh Nonces accepts a value it never issued")
	}
}
