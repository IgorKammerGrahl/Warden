// Command vectors runs the draft-02 JWS test vectors through warden's
// enforcement pipeline and reports how far warden agrees with them.
//
//	go run ./interop/vectors [-v]
//
// Each vector goes through proxy.Enforcer.Decide, the path wardend takes, with
// the vector's arguments as the raw bytes a client would send. The results are
// written in the input format of tenuo's ietf/vectors/compare_results.py, and
// two summaries are printed: by verdict, and by verdict and draft-02 §8 step.
// The step is the one warden's denial carries as data (core.Denial.Step).
//
// The suite is tenuo's, vendored unmodified in testdata/ (see its README for
// origin and license). It is pinned by SHA-256 and any other file is refused,
// -suite included: a count that moved with its input is not a count of
// anything. docs/PLAN-02.md records the pin and the numbers each commit is
// expected to reproduce.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/igorkg/warden/internal/aat"
	"github.com/igorkg/warden/internal/core"
	"github.com/igorkg/warden/internal/proxy"
)

// pinnedSuite is tests/vectors/aat-jws-vectors.json at tenuo 729ebc2.
const pinnedSuite = "b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b"

type suite struct {
	Params struct {
		MaxIATSkew         int64  `json:"max_iat_skew"`
		MaxTokenLifetime   int64  `json:"max_token_lifetime"`
		MaxDelegationDepth int    `json:"max_delegation_depth"`
		MaxTokenSize       int    `json:"max_token_size"`
		MaxChainSize       int    `json:"max_chain_size"`
		PoPWindow          int64  `json:"pop_window"`
		Audience           string `json:"audience"`
	} `json:"params"`
	TrustAnchors []aat.TrustAnchor `json:"trust_anchors"`
	Vectors      []vector          `json:"vectors"`
}

type vector struct {
	ID           string                     `json:"id"`
	Now          int64                      `json:"now"`
	Tool         string                     `json:"tool"`
	ArgsJSON     string                     `json:"args_json"`
	Policy       map[string]json.RawMessage `json:"policy"`
	Params       map[string]int             `json:"params"`
	ReplayState  json.RawMessage            `json:"replay_state"`
	Presentation struct {
		Chain []string `json:"aat_chain"`
		PoP   string   `json:"aat_pop"`
	} `json:"presentation"`
	Expected struct {
		Verdict string  `json:"verdict"`
		Step    *string `json:"step"`
	} `json:"expected"`
}

// result is one entry of compare_results.py's input; it ignores ref and detail.
type result struct {
	Verdict string `json:"verdict"`
	Step    string `json:"step,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func main() {
	path := flag.String("suite", "interop/vectors/testdata/aat-jws-vectors.json", "the pinned draft-02 JWS vector suite")
	out := flag.String("out", "interop/vectors/results/729ebc2.json", "results file, compare_results.py input")
	verbose := flag.Bool("v", false, "print each vector's policy mapping, replay_state and outcome")
	flag.Parse()
	if err := run(*path, *out, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "vectors:", err)
		os.Exit(1)
	}
}

func run(path, out string, verbose bool) error {
	s, err := load(path)
	if err != nil {
		return err
	}
	outcomes := evaluate(s)

	results := make(map[string]result, len(outcomes))
	var failVerdict, failStep []string
	for i, o := range outcomes {
		results[o.id] = o.result
		switch {
		case !o.verdictOK:
			failVerdict = append(failVerdict, o.line)
		case !o.stepOK:
			failStep = append(failStep, o.line)
		}
		if verbose {
			v := s.Vectors[i]
			fmt.Println(o.line)
			fmt.Printf("         policy: %s\n", o.mapping)
			if len(v.ReplayState) > 0 && string(v.ReplayState) != "null" {
				var compact bytes.Buffer
				_ = json.Compact(&compact, v.ReplayState)
				fmt.Printf("         replay_state: %s\n", compact.String())
			}
			if o.Verdict == "DENY" {
				fmt.Printf("         ref %q: %s\n", o.Ref, o.Detail)
			}
		}
	}

	b, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		return err
	}

	n := len(outcomes)
	fmt.Printf("suite %s: %d vectors; results in %s\n", pinnedSuite[:12], n, out)
	fmt.Printf("by verdict:          %d PASS / %d FAIL\n", n-len(failVerdict), len(failVerdict))
	fmt.Printf("by verdict and step: %d PASS, %d FAIL verdict, %d FAIL step only\n",
		n-len(failVerdict)-len(failStep), len(failVerdict), len(failStep))
	for _, group := range []struct {
		name  string
		lines []string
	}{{"FAIL verdict", failVerdict}, {"FAIL step only", failStep}} {
		fmt.Printf("--- %s:\n%s\n", group.name, strings.Join(group.lines, "\n"))
	}
	return nil
}

// load reads the suite at path and refuses it unless it is the pinned one.
func load(path string) (suite, error) {
	var s suite
	raw, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != pinnedSuite {
		return s, fmt.Errorf("%s has SHA-256 %x, want the pinned %s", path, sum, pinnedSuite)
	}
	return s, json.Unmarshal(raw, &s)
}

// outcome is one vector's result and whether warden agrees with the vector:
// on the verdict, and on the verdict and, for a DENY, the draft-02 step.
type outcome struct {
	result
	id                string
	verdictOK, stepOK bool
	line, mapping     string
}

// evaluate decides every vector in suite order.
func evaluate(s suite) []outcome {
	outcomes := make([]outcome, 0, len(s.Vectors))
	for _, v := range s.Vectors {
		r, mapping, replayDiff := decide(s, v)
		want := expectedStep(v)
		// A vector with a replay_state expects that transition too, so a
		// cache that ends elsewhere disagrees with it as a wrong verdict does.
		verdictOK := r.Verdict == v.Expected.Verdict && replayDiff == ""
		line := fmt.Sprintf("%-8s expected %-6s %-4s got %-6s %-4s", v.ID,
			v.Expected.Verdict, want, r.Verdict, r.Step)
		if replayDiff != "" {
			line += " " + replayDiff
		}
		outcomes = append(outcomes, outcome{
			result:    r,
			id:        v.ID,
			verdictOK: verdictOK,
			stepOK:    verdictOK && (r.Verdict == "PERMIT" || r.Step == want),
			line:      line,
			mapping:   mapping,
		})
	}
	return outcomes
}

// decide runs one vector and describes how its policy was mapped onto warden.
// decide runs one vector. The third result is "" or how the jti cache after
// the decision differs from the vector's replay_state.after.
func decide(s suite, v vector) (result, string, string) {
	p := s.Params
	aat.MaxTokenSize, aat.MaxStackSize = p.MaxTokenSize, p.MaxChainSize
	if n, ok := v.Params["max_token_size"]; ok {
		aat.MaxTokenSize = n
	}
	if n, ok := v.Params["max_chain_size"]; ok {
		aat.MaxStackSize = n
	}
	now := v.Now
	ver := &aat.Verifier{
		TrustAnchors: s.TrustAnchors,
		Limits: core.Limits{
			MaxDelegationDepth: p.MaxDelegationDepth,
			MaxIATSkew:         p.MaxIATSkew,
			MaxTokenLifetime:   p.MaxTokenLifetime,
		},
		PoPSkew: p.PoPWindow,
		// The suite's audience is every vector's enforcement point identity
		// (draft-02 §3.2); the policies below decide what is required of it.
		Audience: p.Audience,
		Now:      func() int64 { return now },
	}
	e := &proxy.Enforcer{Verifier: ver}

	var mapping []string
	for _, key := range slices.Sorted(maps.Keys(v.Policy)) {
		switch key {
		case "require_pop_aud":
			if string(v.Policy[key]) == "true" {
				ver.RequirePoPAudience = true
				mapping = append(mapping, "require_pop_aud -> Verifier.RequirePoPAudience")
			}
		case "require_chain_aud":
			if string(v.Policy[key]) == "true" {
				ver.RequireChainAudience = true
				mapping = append(mapping, "require_chain_aud -> Verifier.RequireChainAudience")
			}
		case "nonce":
			// An enforcement point that issued exactly this value and still
			// accepts it, and nothing else.
			var issued string
			if err := json.Unmarshal(v.Policy[key], &issued); err != nil {
				mapping = append(mapping, fmt.Sprintf("nonce=%s -> not mapped (not a string)", v.Policy[key]))
				continue
			}
			ver.AcceptNonce = func(n string) bool { return n == issued }
			mapping = append(mapping, fmt.Sprintf("nonce=%q -> Verifier.AcceptNonce accepts only it", issued))
		case "track_pop_jti":
			if string(v.Policy[key]) == "true" {
				e.Replay = &proxy.JTICache{}
				mapping = append(mapping, "track_pop_jti -> Enforcer.Replay, seeded from replay_state.before")
			}
		default:
			mapping = append(mapping, fmt.Sprintf("%s=%s -> not mapped (no counterpart yet)", key, v.Policy[key]))
		}
	}
	if n, ok := v.Params["max_token_size"]; ok {
		mapping = append(mapping, fmt.Sprintf("params.max_token_size=%d -> aat.MaxTokenSize", n))
	}
	if n, ok := v.Params["max_chain_size"]; ok {
		mapping = append(mapping, fmt.Sprintf("params.max_chain_size=%d -> aat.MaxStackSize", n))
	}
	if len(mapping) == 0 {
		mapping = []string{"none"}
	}

	chain, _ := json.Marshal(v.Presentation.Chain)
	pop, _ := json.Marshal(v.Presentation.PoP)
	spec, _ := json.Marshal(proxy.SpecVersion)
	meta := map[string]json.RawMessage{proxy.MetaChain: chain, proxy.MetaPoP: pop, proxy.MetaSpec: spec}

	var replay struct{ Before, After []string }
	_ = json.Unmarshal(v.ReplayState, &replay) // null or absent leaves both nil
	if e.Replay != nil {
		for _, jti := range replay.Before {
			e.Replay.CheckAndRecord(jti, now, now, ver.PoPSkew)
		}
	}

	d := e.Decide(v.Tool, json.RawMessage(v.ArgsJSON), meta)
	aat.MaxTokenSize, aat.MaxStackSize = aat.DefaultMaxTokenSize, aat.DefaultMaxStackSize

	var replayDiff string
	if e.Replay != nil && v.ReplayState != nil && string(v.ReplayState) != "null" {
		if got, want := e.Replay.JTIs(), slices.Sorted(slices.Values(replay.After)); !slices.Equal(got, want) {
			replayDiff = fmt.Sprintf("replay_state.after %q, want %q", got, want)
		}
	}
	if d.Allowed() {
		return result{Verdict: "PERMIT"}, strings.Join(mapping, "; "), replayDiff
	}
	return result{Verdict: "DENY", Step: d.Step(), Ref: d.Ref(), Detail: d.Detail()}, strings.Join(mapping, "; "), replayDiff
}

func expectedStep(v vector) string {
	if v.Expected.Step == nil {
		return ""
	}
	return *v.Expected.Step
}
