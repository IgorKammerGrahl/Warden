// Command wardend fronts one upstream MCP server over stdio.
//
// wardend spawns the upstream server as a subprocess, relays JSON-RPC between
// the client on its own stdin/stdout and the server's, and writes one audit
// record per tools/call.
//
// By default it enforces: every tools/call runs the ARCHITECTURE §3.2 pipeline
// against the AAT chain in its _meta binding, and a call that does not verify is
// answered with a JSON-RPC error and never reaches the upstream. -passthrough-only
// relays without deciding; it exists to re-measure the unenforced control on a
// binary that has enforcement compiled in, and it is not a mode to serve traffic
// in.
//
// stdout carries protocol bytes only. Every diagnostic, the upstream's own
// stderr, and the closing latency report all go to stderr; the audit log goes
// to its own file. A single stray Println on stdout corrupts the JSON-RPC
// stream and the failure looks like a client bug, so there is exactly one
// writer to stdout in this program and it is the proxy.
//
// Usage:
//
//	wardend [flags] -- <server-command> [server-args...]
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"time"

	"github.com/igorkg/warden/internal/aat"
	"github.com/igorkg/warden/internal/audit"
	"github.com/igorkg/warden/internal/core"
	"github.com/igorkg/warden/internal/exactjson"
	"github.com/igorkg/warden/internal/proxy"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "wardend:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("wardend", flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditPath := fs.String("audit", "wardend-audit.jsonl", "audit log path (JSONL); \"-\" writes to stderr")
	// The unenforced control measurement, and the only reason the enforcement
	// overhead figure means anything: it is the same binary, measured twice.
	// It defaults off because a guardrail whose default is "guard nothing" is
	// one flag away from being nothing in production too.
	passthroughOnly := fs.Bool("passthrough-only", false,
		"relay every message and deny nothing; the unenforced control measurement, not a mode to serve traffic in")
	anchorsPath := fs.String("trust-anchors", "",
		"path to a JSON array of trust anchors, each {\"iss\": <issuer URI>, \"jwk\": <public JWK>}; required unless -passthrough-only")
	audience := fs.String("audience", "",
		"this enforcement point's audience identifier (draft-02 §3.2): a PoP's aat_aud identifies it only when identical, "+
			"and any other aat_aud is refused; empty means no identifier, so every PoP that carries aat_aud is refused. "+
			"Set it when more than one enforcement point accepts the same chains, or a PoP captured here replays at the others")
	requirePoPAud := fs.Bool("require-pop-audience", true,
		"refuse a PoP that carries no aat_aud (step 7d); on by default when -audience is set, and an error without it")
	requireChainAud := fs.Bool("require-chain-audience", false,
		"refuse a chain in which no token carries aud (step 6c); needs -audience. A token that carries aud is checked against -audience either way")
	requireNonce := fs.Bool("require-nonce", false,
		"refuse a PoP that carries no nonce this process issued in the last 10 minutes (step 7h). The refusal is JSON-RPC "+
			"error -32003 with a fresh nonce in data.nonce, and the client retries once with a new PoP carrying it. "+
			"Nonces are this process's own, so every other wardend refuses a PoP that carries one")
	maxDepth := fs.Int("max-delegation-depth", 8,
		"the deployment's MAX_DELEGATION_DEPTH (§4.3); the draft recommends no value, topology decides")
	maxLifetime := fs.Duration("max-token-lifetime", 90*24*time.Hour,
		"the deployment's MAX_TOKEN_LIFETIME (§4.4), the largest exp-iat any token in a chain may carry; "+
			"§8.9 puts per-token revocation outside the specification and makes this the instrument that "+
			"bounds exposure to a stolen or misissued token, so shorter is the mitigation")
	stats := fs.Bool("stats", true, "print the latency distributions to stderr on exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdline := fs.Args()
	if len(cmdline) == 0 {
		fs.Usage()
		return fmt.Errorf("no upstream server command given")
	}

	logger := log.New(stderr, "wardend: ", log.LstdFlags|log.Lmicroseconds)

	// Built before the audit file is opened and before the upstream is
	// spawned, so a misconfigured enforcing wardend fails without leaving a
	// subprocess behind or a log file that records nothing.
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	aud := audienceFlags{
		identifier:      *audience,
		requirePoP:      *requirePoPAud,
		requirePoPGiven: given["require-pop-audience"],
		requireChain:    *requireChainAud,
	}
	enforcer, err := buildEnforcer(*passthroughOnly, *anchorsPath, aud, *requireNonce, *maxDepth, *maxLifetime, logger.Printf)
	if err != nil {
		return err
	}
	if enforcer != nil {
		v := enforcer.Verifier
		logger.Printf("audience policy: identifier=%q require_pop_aud=%t require_chain_aud=%t",
			v.Audience, v.RequirePoPAudience, v.RequireChainAudience)
		logger.Printf("nonce policy: require_nonce=%t", enforcer.Nonces != nil)
	}

	var auditOut io.Writer = stderr
	if *auditPath != "-" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		auditOut = f
	}
	aw := audit.NewWriter(auditOut)
	defer aw.Close()

	cmd := exec.Command(cmdline[0], cmdline[1:]...)
	cmd.Stderr = stderr // the upstream's diagnostics are diagnostics, not protocol
	sin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	sout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream %q: %w", cmdline[0], err)
	}

	p := &proxy.Proxy{
		ClientIn:        stdin,
		ClientOut:       stdout,
		ServerIn:        sin,
		ServerOut:       sout,
		Audit:           aw,
		Log:             logger,
		PassthroughOnly: *passthroughOnly,
		Enforce:         enforcer,
	}
	relayErr := p.Run()

	// Wait after the relay: Run has already closed the upstream's stdin, which
	// is how a well-behaved stdio server is told to exit.
	waitErr := cmd.Wait()

	if *stats {
		reportStats(stderr, aw.Stats())
	}
	if relayErr != nil {
		return relayErr
	}
	if waitErr != nil {
		logger.Printf("upstream exited: %v", waitErr)
	}
	return nil
}

// buildEnforcer returns the §3.2 pipeline, or nil in passthrough.
//
// -trust-anchors is mandatory to enforce, and the failure is a refusal to start
// rather than a warning. An enforcing wardend with an empty anchor set denies
// every call, which looks from the outside exactly like a correctly configured
// wardend facing a client with bad tokens — the operator would go debugging the
// client. There is also no defensible default: a trust anchor is the deployment
// naming who may issue authority, and guessing that is guessing the answer to
// the only question the operator has to answer.
func buildEnforcer(passthroughOnly bool, anchorsPath string, aud audienceFlags, requireNonce bool, maxDepth int,
	maxLifetime time.Duration, warn func(format string, v ...any)) (*proxy.Enforcer, error) {
	if passthroughOnly {
		if anchorsPath != "" {
			return nil, errors.New("-trust-anchors was given with -passthrough-only, " +
				"which verifies nothing; drop one of the two rather than leaving it ambiguous " +
				"which was meant")
		}
		return nil, nil
	}
	if anchorsPath == "" {
		return nil, errors.New("-trust-anchors is required when enforcing: without it every " +
			"chain fails at §7 step 3b and wardend would deny every call for a reason that " +
			"looks like the client's fault (pass -passthrough-only to relay without deciding)")
	}
	if maxLifetime <= 0 {
		return nil, fmt.Errorf("-max-token-lifetime is %s; §4.4 requires a finite positive bound, "+
			"and \"unlimited\" is not one of the values it offers", maxLifetime)
	}
	requirePoP, requireChain, err := aud.resolve()
	if err != nil {
		return nil, err
	}
	anchors, err := loadAnchors(anchorsPath, warn)
	if err != nil {
		return nil, err
	}
	e := &proxy.Enforcer{
		Verifier: &aat.Verifier{
			TrustAnchors: anchors,
			Limits: core.Limits{
				MaxDelegationDepth: maxDepth,
				MaxIATSkew:         30, // §4.4 RECOMMENDED
				MaxTokenLifetime:   int64(maxLifetime.Seconds()),
			},
			PoPSkew:              aat.DefaultPoPSkew,
			Audience:             aud.identifier,
			RequirePoPAudience:   requirePoP,
			RequireChainAudience: requireChain,
		},
		Replay: &proxy.JTICache{},
	}
	if requireNonce {
		e.Nonces = &proxy.Nonces{}
		e.Verifier.AcceptNonce = e.Nonces.Accepts
	}
	return e, nil
}

// audienceFlags is how -audience and the two -require-*-audience flags
// arrived. Whether -require-pop-audience was given at all matters: left alone,
// it is on exactly when there is an identifier to compare an aat_aud with.
// -require-chain-audience is off unless given.
type audienceFlags struct {
	identifier      string
	requirePoP      bool
	requirePoPGiven bool
	requireChain    bool
}

// resolve returns whether a PoP must carry aat_aud and whether a chain must
// carry aud. Asking for either with no identifier is refused rather than
// ignored: nothing could pass, so every call would be denied, and the operator
// meant something else.
func (a audienceFlags) resolve() (requirePoP, requireChain bool, err error) {
	if a.identifier != "" {
		return a.requirePoP, a.requireChain, nil
	}
	if a.requirePoPGiven && a.requirePoP {
		return false, false, errors.New("-require-pop-audience=true needs -audience: an aat_aud identifies " +
			"this enforcement point only by exact comparison with its audience identifier (draft-02 §3.2), " +
			"and none is configured; set -audience <identifier>, or drop -require-pop-audience")
	}
	if a.requireChain {
		return false, false, errors.New("-require-chain-audience needs -audience: an aud identifies " +
			"this enforcement point only by exact comparison with its audience identifier (draft-02 §3.2), " +
			"and none is configured; set -audience <identifier>, or drop -require-chain-audience")
	}
	return false, false, nil
}

// loadAnchors reads the trust anchors: a JSON array of {"iss": <issuer URI>,
// "jwk": <public JWK>} objects. Draft-02 binds each key to the issuer that
// holds it (§2; step 3k), so a bare JWK, the draft-01 format, is refused with a
// message saying what to write instead, rather than guessed at.
//
// One key under several issuers is allowed, since each pair is trusted on its
// own, but it is reported through warn: in an anchors file it is more often a
// copied entry than a deliberate choice, and it widens what that key vouches
// for.
func loadAnchors(path string, warn func(format string, v ...any)) ([]aat.TrustAnchor, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust anchors: %w", err)
	}
	var anchors []aat.TrustAnchor
	if err := exactjson.Unmarshal(data, &anchors); err != nil {
		return nil, fmt.Errorf("parse trust anchors %s: %w (expected a JSON array of "+
			`{"iss": <issuer URI>, "jwk": <public JWK>} objects)`, path, err)
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("trust anchors %s holds no anchors; an enforcing wardend with no "+
			"anchor denies every call", path)
	}
	issuersOf := map[string][]string{}
	var keys []string // thumbprints, in file order, for a deterministic warning
	for i, a := range anchors {
		if a.Issuer == "" && a.Key == nil {
			return nil, fmt.Errorf("trust anchors %s: entry %d has no \"iss\" and no \"jwk\"; a bare JWK "+
				`is the draft-01 format, and draft-02 binds each key to its issuer: write `+
				`[{"iss": "<issuer URI>", "jwk": {...}}]`, path, i)
		}
		if u, err := url.Parse(a.Issuer); err != nil || !u.IsAbs() {
			return nil, fmt.Errorf("trust anchors %s: entry %d: iss %q is not an absolute URI", path, i, a.Issuer)
		}
		if a.Key == nil {
			return nil, fmt.Errorf("trust anchors %s: entry %d (%s) has no jwk", path, i, a.Issuer)
		}
		if _, err := a.Key.PublicKey(); err != nil {
			return nil, fmt.Errorf("trust anchors %s: entry %d (%s): %w", path, i, a.Issuer, err)
		}
		thumb, err := a.Key.Thumbprint()
		if err != nil {
			return nil, fmt.Errorf("trust anchors %s: entry %d (%s): %w", path, i, a.Issuer, err)
		}
		if !slices.Contains(issuersOf[thumb], a.Issuer) {
			if len(issuersOf[thumb]) == 0 {
				keys = append(keys, thumb)
			}
			issuersOf[thumb] = append(issuersOf[thumb], a.Issuer)
		}
	}
	for _, thumb := range keys {
		if iss := issuersOf[thumb]; len(iss) > 1 {
			warn("trust anchor key %s is listed under %d issuers %q; a root it signs may name any of them",
				thumb, len(iss), iss)
		}
	}
	return anchors, nil
}

// reportStats prints the three distributions and the convention behind them.
// The convention is printed with the numbers because M4 compares its own
// figures against these and a percentile is meaningless without knowing where
// the span started.
func reportStats(w io.Writer, s audit.Stats) {
	if s.N == 0 {
		fmt.Fprintln(w, "wardend: no tool calls recorded; no latency to report")
		return
	}
	fmt.Fprintf(w, `wardend: latency over %d tools/call (nearest-rank percentiles)
  total     p50 %8.3fms  p99 %8.3fms   first byte in from client -> last byte out to client
  upstream  p50 %8.3fms  p99 %8.3fms   first byte out to upstream -> last byte in from upstream
  overhead  p50 %8.3fms  p99 %8.3fms   total - upstream
  note: upstream includes pipe transit in both directions; that residue is
        booked to the server's column by convention, not by measurement.
`,
		s.N,
		ms(s.TotalP50), ms(s.TotalP99),
		ms(s.UpstreamP50), ms(s.UpstreamP99),
		ms(s.OverheadP50), ms(s.OverheadP99))
}

func ms(d interface{ Microseconds() int64 }) float64 {
	return float64(d.Microseconds()) / 1000
}
