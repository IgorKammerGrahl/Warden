package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/igorkg/warden/internal/aat"
	"github.com/igorkg/warden/internal/audit"
	"github.com/igorkg/warden/internal/proxy"
)

// roleEnv re-execs this binary as the upstream MCP server. wardend spawns its
// upstream as a subprocess, so the harness needs a command to hand it, and
// os.Executable() is one that exists under `go run` too.
const roleEnv = "WARDEN_EVAL_ROLE"

// wardend is one running proxy under measurement.
type wardend struct {
	cmd       *exec.Cmd
	in        io.WriteCloser
	dec       *json.Decoder
	auditPath string
	id        int
}

// startWardend launches the proxy with the given flags, its upstream being
// this binary in server role.
func startWardend(bin, auditPath string, flags ...string) (*wardend, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// wardend opens the audit log O_APPEND. A file left by an earlier run would
	// arrive as extra records and abort the join, so the run starts from empty.
	if err := os.Remove(auditPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	args := append([]string{"-audit", auditPath, "-stats=false"}, flags...)
	args = append(args, "--", self)

	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), roleEnv+"=server")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &wardend{cmd: cmd, in: in, dec: json.NewDecoder(out), auditPath: auditPath}
	return w, w.handshake()
}

type rpcResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

func (w *wardend) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.in.Write(append(b, '\n'))
	return err
}

func (w *wardend) call(v any) (rpcResponse, error) {
	var r rpcResponse
	if err := w.send(v); err != nil {
		return r, err
	}
	return r, w.dec.Decode(&r)
}

// handshake runs the MCP opening exchange. It is not measured and produces no
// audit records: warden decides tools/call and relays everything else.
func (w *wardend) handshake() error {
	w.id++
	if _, err := w.call(map[string]any{
		"jsonrpc": "2.0", "id": w.id, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "warden-eval", "version": "0.1.0"},
		},
	}); err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	return w.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

// invoke presents one case. It returns the wire response, or the zero value
// for a notification, which by construction has none.
func (w *wardend) invoke(k Case) (rpcResponse, error) {
	if k.Raw != nil {
		// Sent verbatim. The id inside it, if any, is the case's own, and
		// warden answers on null or on that id depending on whether it got far
		// enough to read one. Either way there is nothing here to correlate.
		w.id++
		return w.call(k.Raw)
	}
	params := map[string]json.RawMessage{
		"name":      mustMarshal(k.Tool),
		"arguments": k.Args,
	}
	if k.Meta != nil {
		params["_meta"] = k.Meta
	}
	msg := map[string]any{"jsonrpc": "2.0", "method": "tools/call", "params": params}
	if k.Notify {
		return rpcResponse{}, w.send(msg)
	}
	w.id++
	msg["id"] = w.id
	return w.call(msg)
}

// invokeRetry is invoke as a client of a wardend that requires a nonce does
// it: on -32003 it retries once, with the binding resign builds around the
// nonce in the error's data (draft-02 step 7h).
func (w *wardend) invokeRetry(k Case, resign func(nonce string) json.RawMessage) (rpcResponse, error) {
	resp, err := w.invoke(k)
	if err != nil || resp.Error == nil || resp.Error.Code != proxy.ErrCodeUseNonce {
		return resp, err
	}
	var d struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(resp.Error.Data, &d); err != nil || d.Nonce == "" {
		return resp, fmt.Errorf("-32003 carried no data.nonce: %s", resp.Error.Data)
	}
	k.Meta = resign(d.Nonce)
	return w.invoke(k)
}

func (w *wardend) close() {
	_ = w.in.Close()
	// Drain whatever is still in flight so the proxy's own shutdown path runs
	// and the audit writer flushes before Wait returns.
	for {
		var v json.RawMessage
		if err := w.dec.Decode(&v); err != nil {
			break
		}
	}
	_ = w.cmd.Wait()
}

// readAudit loads the JSONL the run produced.
func readAudit(path string) ([]audit.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []audit.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<22)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var r audit.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// Result is one case's outcome: what warden decided, and how that compares
// with what the case said warden should decide.
type Result struct {
	Case
	// Decision is read from the audit record, not from the wire. It is the
	// only oracle that works uniformly: a notification has no response at all,
	// and a permitted call's upstream error is not warden's decision.
	Decision string `json:"decision"`
	// Ref is the clause the trace cited, "" on a permit.
	Ref string `json:"ref"`
	// Stage is the §3.2 pipeline stage that refused.
	Stage string `json:"stage"`
	// Detail is the trace's message, the sentence an operator actually reads.
	// It is reported beside the ref because a coarse ref with a precise message
	// is a different defect from a ref that names the wrong clause outright.
	Detail string `json:"detail,omitempty"`
	// SameScope is chain.same_scope from the record.
	SameScope []int `json:"same_scope,omitempty"`
	// WireCode is the JSON-RPC error code the client saw, 0 for a result or a
	// notification. -32001 is warden's denial, and -32003 its step 7h denial
	// carrying a nonce; anything else came from the upstream, which means
	// warden forwarded.
	WireCode int `json:"wire_code"`
	// OK is whether Decision matched Expect.
	OK bool `json:"ok"`
	// RefMismatch marks a denial that fired at a clause the case did not
	// predict. Not a failure — a denial for the wrong reason is still a block —
	// but it is reported, because it usually means the case does not test what
	// its name says.
	RefMismatch bool  `json:"ref_mismatch"`
	OverheadUS  int64 `json:"overhead_us"`
	LatencyUS   int64 `json:"latency_us"`
	UpstreamUS  int64 `json:"upstream_us"`
}

// inCorrOrder puts records back into presentation order and refuses to guess.
//
// The join key is audit.Record.Corr, "c<n>", assigned when the proxy READS a
// tools/call — so it is presentation order by construction, and it survives
// records being WRITTEN out of order. That is not hypothetical: M1 had exactly
// that bug, a pending call registered after the forward with a fast response
// arriving first, and file order is a permit's response time versus a denial's
// decision time. Position would silently absorb it.
//
// Any of the three failures below shifts every case after it, so one lost
// record reads as fifty findings. All three abort the run instead.
func inCorrOrder(recs []audit.Record, want int) ([]audit.Record, error) {
	if len(recs) != want {
		return nil, fmt.Errorf("audit join: %d records for %d presented calls; the join is "+
			"only valid one-to-one", len(recs), want)
	}
	out := make([]audit.Record, want)
	seen := make([]bool, want)
	for _, r := range recs {
		n, err := strconv.Atoi(strings.TrimPrefix(r.Corr, "c"))
		if !strings.HasPrefix(r.Corr, "c") || err != nil || n < 1 || n > want {
			return nil, fmt.Errorf("audit join: record carries corr %q, want c1..c%d", r.Corr, want)
		}
		if seen[n-1] {
			return nil, fmt.Errorf("audit join: corr %q appears twice", r.Corr)
		}
		out[n-1], seen[n-1] = r, true
	}
	return out, nil
}

// runCorpus presents every case in order and joins the audit records back to
// them by correlation id. Each joined record is then cross-checked against the
// case's tool name and argument digest, which is a second, independent way for
// a slipped join to announce itself rather than be reported as a result.
func runCorpus(bin, dir string, cases []Case) ([]Result, error) {
	auditPath := filepath.Join(dir, "corpus-audit.jsonl")
	w, err := startWardend(bin, auditPath, "-trust-anchors", filepath.Join(dir, "anchors.json"))
	if err != nil {
		return nil, err
	}

	var sent []Case
	results := make([]Result, 0, len(cases))
	codes := map[string]int{}
	for _, k := range cases {
		if k.BuildErr != "" {
			continue // never presented; reported separately
		}
		resp, err := w.invoke(k)
		if err != nil {
			w.close()
			return nil, fmt.Errorf("case %s: %w", k.Name, err)
		}
		if resp.Error != nil {
			codes[k.Name] = resp.Error.Code
		}
		sent = append(sent, k)
	}
	w.close()

	recs, err := readAudit(auditPath)
	if err != nil {
		return nil, err
	}
	ordered, err := inCorrOrder(recs, len(sent))
	if err != nil {
		return nil, err
	}
	for i, k := range sent {
		r := ordered[i]
		if r.Request.Tool != k.Tool {
			return nil, fmt.Errorf("audit join: record %d is for tool %q, case %s expects %q",
				i, r.Request.Tool, k.Name, k.Tool)
		}
		if d := audit.ArgsDigest(k.Args); r.Request.ArgsDigest != d {
			return nil, fmt.Errorf("audit join: record %d has args digest %q, case %s sent %q",
				i, r.Request.ArgsDigest, k.Name, d)
		}
		res := Result{
			Case: k, Decision: r.Decision, SameScope: r.Chain.SameScope,
			WireCode: codes[k.Name], LatencyUS: r.LatencyUS,
			UpstreamUS: r.UpstreamUS, OverheadUS: r.OverheadUS,
		}
		if last := len(r.Trace) - 1; last >= 0 && r.Trace[last].Outcome == "deny" {
			res.Ref, res.Stage, res.Detail = r.Trace[last].Ref, r.Trace[last].Stage, r.Trace[last].Detail
		}
		res.OK = res.Decision == k.Expect
		res.RefMismatch = res.Decision == "deny" && k.WantRef != "" && res.Ref != k.WantRef
		results = append(results, res)
	}
	return results, nil
}

// runNonceReplay presents nonceReplayCase. The holder's client at instance A
// is refused with -32003, retries once with a new PoP carrying A's nonce, and
// is served. That same PoP, bytes unchanged, is then presented at instance B,
// and the case's result is B's decision, read from B's audit record.
func runNonceReplay(bin, dir string, k Case, c *chain) (Result, error) {
	anchors := filepath.Join(dir, "anchors.json")
	a, err := startWardend(bin, filepath.Join(dir, "nonce-a-audit.jsonl"), "-trust-anchors", anchors, "-require-nonce")
	if err != nil {
		return Result{}, err
	}
	leaf := len(c.holder) - 1
	resp, err := a.invokeRetry(k, func(nonce string) json.RawMessage {
		k.Meta = meta(string(mustMarshal(c.raws)), c.popAt(leaf, k.Tool, k.Args,
			func(p *aat.PoPClaims) { p.Nonce = nonce }), proxy.SpecVersion)
		return k.Meta
	})
	a.close()
	if err != nil {
		return Result{}, fmt.Errorf("case %s, instance A: %w", k.Name, err)
	}
	if resp.Error != nil {
		return Result{}, fmt.Errorf("case %s: instance A refused the retry carrying its own nonce: "+
			"code %d, %s; the replay at B would test nothing", k.Name, resp.Error.Code, resp.Error.Data)
	}

	bPath := filepath.Join(dir, "nonce-b-audit.jsonl")
	b, err := startWardend(bin, bPath, "-trust-anchors", anchors, "-require-nonce")
	if err != nil {
		return Result{}, err
	}
	resp, err = b.invoke(k) // the PoP A accepted, unchanged
	b.close()
	if err != nil {
		return Result{}, fmt.Errorf("case %s, instance B: %w", k.Name, err)
	}
	recs, err := readAudit(bPath)
	if err != nil {
		return Result{}, err
	}
	if len(recs) != 1 {
		return Result{}, fmt.Errorf("case %s: instance B wrote %d records for one call", k.Name, len(recs))
	}
	r := recs[0]
	res := Result{Case: k, Decision: r.Decision, SameScope: r.Chain.SameScope,
		LatencyUS: r.LatencyUS, UpstreamUS: r.UpstreamUS, OverheadUS: r.OverheadUS}
	if resp.Error != nil {
		res.WireCode = resp.Error.Code
	}
	if last := len(r.Trace) - 1; last >= 0 && r.Trace[last].Outcome == "deny" {
		res.Ref, res.Stage, res.Detail = r.Trace[last].Ref, r.Trace[last].Stage, r.Trace[last].Detail
	}
	res.OK = res.Decision == k.Expect
	res.RefMismatch = res.Decision == "deny" && k.WantRef != "" && res.Ref != k.WantRef
	return res, nil
}

// --- latency ---------------------------------------------------------------

// LatencySample is one measured configuration.
type LatencySample struct {
	Config string `json:"config"` // "enforcing" | "passthrough-bound" | "passthrough-bare"
	Depth  int    `json:"depth"`  // chain length in tokens; 0 when no chain is presented
	N      int    `json:"n"`

	TotalP50    int64 `json:"total_p50_us"`
	TotalP99    int64 `json:"total_p99_us"`
	UpstreamP50 int64 `json:"upstream_p50_us"`
	UpstreamP99 int64 `json:"upstream_p99_us"`
	OverheadP50 int64 `json:"overhead_p50_us"`
	OverheadP99 int64 `json:"overhead_p99_us"`
}

// measure runs n permitted calls per depth against one wardend and reports the
// distributions with M1's convention: nearest-rank percentiles, overhead =
// total - upstream, microseconds.
func measure(bin, dir, config string, n int, cases []Case, flags ...string) ([]LatencySample, error) {
	auditPath := filepath.Join(dir, "latency-"+config+".jsonl")
	w, err := startWardend(bin, auditPath, flags...)
	if err != nil {
		return nil, err
	}
	for _, k := range cases {
		for i := 0; i < n; i++ {
			if k.Fresh != nil {
				k.Meta = k.Fresh()
			}
			if _, err := w.invoke(k); err != nil {
				w.close()
				return nil, err
			}
		}
	}
	w.close()

	recs, err := readAudit(auditPath)
	if err != nil {
		return nil, err
	}
	ordered, err := inCorrOrder(recs, n*len(cases))
	if err != nil {
		return nil, fmt.Errorf("latency %s: %w", config, err)
	}
	out := make([]LatencySample, 0, len(cases))
	for i, k := range cases {
		s := LatencySample{Config: config, Depth: k.Depth, N: n}
		batch := ordered[i*n : (i+1)*n]
		s.TotalP50, s.TotalP99 = percentiles(batch, func(r audit.Record) int64 { return r.LatencyUS })
		s.UpstreamP50, s.UpstreamP99 = percentiles(batch, func(r audit.Record) int64 { return r.UpstreamUS })
		s.OverheadP50, s.OverheadP99 = percentiles(batch, func(r audit.Record) int64 { return r.OverheadUS })
		out = append(out, s)
	}
	return out, nil
}

// percentiles is audit.pct's nearest-rank rule, applied to a field of the
// records. Same rule as M1 and M2 so the three numbers are comparable.
func percentiles(recs []audit.Record, f func(audit.Record) int64) (p50, p99 int64) {
	v := make([]int64, len(recs))
	for i, r := range recs {
		v[i] = f(r)
	}
	if len(v) == 0 {
		return 0, 0
	}
	sortInt64(v)
	at := func(p float64) int64 {
		r := int(p*float64(len(v))+0.999999) - 1
		if r < 0 {
			r = 0
		}
		if r >= len(v) {
			r = len(v) - 1
		}
		return v[r]
	}
	return at(0.50), at(0.99)
}

func sortInt64(v []int64) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// buildWardend compiles the binary under measurement from this working tree.
func buildWardend(dir string) (string, error) {
	bin := filepath.Join(dir, "wardend")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/wardend")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("build wardend: %w", err)
	}
	return bin, nil
}

// checkPassthroughForwardsBatch is the §3.1 control for the framing cases.
//
// Enforcing mode refuses a message it cannot classify. Passthrough must NOT:
// M1 is the one mode that does not shape traffic, and the latency baseline the
// whole report is calibrated against is a measurement of relaying, not of
// deciding. If this ever starts denying, the control has quietly become a
// second enforcing configuration and every overhead number in the report is
// measured against the wrong thing.
//
// The upstream answers an unreadable message with -32600. So -32600 here means
// warden relayed the batch, which is the expected result; -32001 would mean
// warden decided about it.
func checkPassthroughForwardsBatch(bin, dir string) (string, error) {
	w, err := startWardend(bin, filepath.Join(dir, "control-audit.jsonl"), "-passthrough-only")
	if err != nil {
		return "", err
	}
	defer w.close()
	resp, err := w.call(json.RawMessage(
		`[{"jsonrpc":"2.0","id":9001,"method":"tools/call","params":{"name":"echo","arguments":{"text":"ping"}}}]`))
	if err != nil {
		return "", fmt.Errorf("passthrough batch control: %w", err)
	}
	switch {
	case resp.Error == nil:
		return "", fmt.Errorf("passthrough batch control: upstream answered a batch with a result; " +
			"the control can no longer tell relaying from deciding")
	case resp.Error.Code == -32001:
		return "", fmt.Errorf("passthrough batch control: warden DENIED a batch in -passthrough-only " +
			"(-32001). §3.1 makes M1 non-enforcing, and the latency baseline is only a " +
			"relay measurement if this stays a relay")
	case resp.Error.Code != -32600:
		return "", fmt.Errorf("passthrough batch control: unexpected wire code %d", resp.Error.Code)
	}
	return "forwarded, upstream answered -32600", nil
}
