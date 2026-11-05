package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	"sync"
	"time"
)

// NonceLifetime is how long this enforcement point accepts a nonce it issued
// (draft-02 step 7h).
const NonceLifetime = 10 * time.Minute

// Nonces issues and accepts this enforcement point's nonces (draft-02 §9.5,
// step 7h). The state is this process's alone: a nonce another instance issued
// is refused, which costs the holder one retry and can never permit anything.
//
// Two slots, current and previous, each accepted until NonceLifetime after it
// was issued. A new nonce replaces current, lazily, once current is past half
// its lifetime, so every nonce handed out has at least half of it left and a
// holder still using the previous one is not refused the moment it rotates.
type Nonces struct {
	// Now overrides the clock, for tests. nil means time.Now.
	Now func() time.Time

	mu        sync.Mutex
	cur, prev issuedNonce
}

type issuedNonce struct {
	value  string
	issued time.Time
}

func (n *Nonces) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

// Issue returns the nonce to hand a holder.
func (n *Nonces) Issue() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if n.cur.value == "" || now.Sub(n.cur.issued) >= NonceLifetime/2 {
		n.prev = n.cur
		n.cur = issuedNonce{value: rand.Text(), issued: now}
	}
	return n.cur.value
}

// Accepts reports whether v is a nonce this process issued and still accepts.
// It is Verifier.AcceptNonce.
func (n *Nonces) Accepts(v string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	ok := false
	for _, s := range []issuedNonce{n.cur, n.prev} {
		if s.value != "" && now.Sub(s.issued) <= NonceLifetime &&
			subtle.ConstantTimeCompare([]byte(s.value), []byte(v)) == 1 {
			ok = true
		}
	}
	return ok
}
