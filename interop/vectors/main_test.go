package main

import (
	"encoding/json"
	"os"
	"testing"
)

// TestRatchet holds the ground the draft-02 migration has gained. Every vector
// ratchet.json lists must keep agreeing with the pinned suite: on the verdict,
// and on the verdict and draft-02 step. A vector that starts agreeing is only
// logged; the commit that earned it adds it to the list (docs/PLAN-02.md).
func TestRatchet(t *testing.T) {
	var ratchet struct {
		Suite          string   `json:"suite"`
		Verdict        []string `json:"verdict"`
		VerdictAndStep []string `json:"verdict_and_step"`
	}
	raw, err := os.ReadFile("ratchet.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &ratchet); err != nil {
		t.Fatal(err)
	}
	if ratchet.Suite != pinnedSuite {
		t.Fatalf("ratchet.json was recorded against suite %s, the runner pins %s; review it with the new suite",
			ratchet.Suite, pinnedSuite)
	}
	s, err := load("testdata/aat-jws-vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	verdictOK, stepOK := map[string]bool{}, map[string]bool{}
	for _, o := range evaluate(s) {
		verdictOK[o.id], stepOK[o.id] = o.verdictOK, o.stepOK
	}
	for _, list := range []struct {
		name   string
		ids    []string
		passed map[string]bool
	}{
		{"verdict", ratchet.Verdict, verdictOK},
		{"verdict_and_step", ratchet.VerdictAndStep, stepOK},
	} {
		listed := map[string]bool{}
		for _, id := range list.ids {
			listed[id] = true
			if !list.passed[id] {
				t.Errorf("%s no longer agrees with the suite on %s", id, list.name)
			}
		}
		for _, v := range s.Vectors {
			if list.passed[v.ID] && !listed[v.ID] {
				t.Logf("%s now agrees on %s: add it to ratchet.json in this commit", v.ID, list.name)
			}
		}
	}
}
