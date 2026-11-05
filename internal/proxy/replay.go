package proxy

import (
	"maps"
	"slices"
	"sync"
)

// JTICache is draft-02 step 7i (§7.3): the jti of every PoP this process
// accepted, kept until that PoP's iat leaves the tolerance window. It covers
// every tool, so a retry needs a new PoP.
//
// It is conformant only on a single instance; in a replicated deployment with
// side-effecting tools, it violates the MUST of §7.3. With -require-nonce, a
// proof is accepted only by the instance that issued its nonce, which prevents
// cross-instance replay in practice. The conformance statement above for
// replicated deployments still applies.
//
// It grows only on PERMIT, so nothing without a valid chain and the leaf key
// can add to it, and its size is bounded by the authorized call rate over the
// window.
type JTICache struct {
	mu    sync.Mutex
	seen  map[string]int64 // jti -> the iat of the PoP it was accepted from
	swept int64
}

// CheckAndRecord is step 7i's check-and-record, in one critical section. It
// reports false when jti was accepted from a PoP whose iat is still within
// window seconds of now; otherwise it records jti with iat and reports true.
func (c *JTICache) CheckAndRecord(jti string, iat, now, window int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]int64{}
	}
	if now != c.swept { // at most one sweep per second of clock
		for k, t := range c.seen {
			if now-t > window {
				delete(c.seen, k)
			}
		}
		c.swept = now
	}
	if t, ok := c.seen[jti]; ok && now-t <= window {
		return false
	}
	c.seen[jti] = iat
	return true
}

// JTIs lists the recorded jti values, sorted, for the vector runner to compare
// with a vector's replay_state.
func (c *JTICache) JTIs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.seen))
}
