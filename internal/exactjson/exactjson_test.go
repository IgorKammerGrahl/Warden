package exactjson

import (
	"encoding/json"
	"testing"
)

type inner struct {
	X string `json:"x"`
}

type outer struct {
	Exp     int64           `json:"exp"`
	MaxDep  int             `json:"del_max_depth"`
	Hash    string          `json:"aat_hash,omitempty"`
	Key     *inner          `json:"jwk"`
	Nested  inner           `json:"cnf"`
	Entries []inner         `json:"details"`
	Raw     json.RawMessage `json:"raw"`
	Opt     *string         `json:"opt"`
}

// Every near-miss comes after its exact key, which is the order in which
// encoding/json's last-match-wins would have picked it.
func TestUnmarshalMatchesNamesExactly(t *testing.T) {
	in := `{"exp":1,"EXP":2,"del_max_depth":3,"DEL_MAX_DEPTH":9,"aat_haſh":"b",` +
		`"jwk":{"x":"a","X":"b"},"cnf":{"x":"a","X":"b"},"details":[{"x":"a","X":"b"}],` +
		`"raw":{"k":1},"RAW":{"k":2},"Opt":"b"}`
	var got outer
	if err := Unmarshal([]byte(in), &got); err != nil {
		t.Fatal(err)
	}
	if got.Exp != 1 || got.MaxDep != 3 || got.Hash != "" {
		t.Errorf("top level = %+v, want exp 1, del_max_depth 3, no aat_hash", got)
	}
	if got.Key == nil || got.Key.X != "a" || got.Nested.X != "a" ||
		len(got.Entries) != 1 || got.Entries[0].X != "a" {
		t.Errorf("nested = %+v %+v %+v, want x \"a\" throughout", got.Key, got.Nested, got.Entries)
	}
	if string(got.Raw) != `{"k":1}` || got.Opt != nil {
		t.Errorf("raw = %s, opt = %v; want the exact raw member and no opt", got.Raw, got.Opt)
	}
}

func TestUnmarshalLikeEncodingJSON(t *testing.T) {
	var got outer
	if err := Unmarshal([]byte(`{"jwk":null,"details":null,"exp":5}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.Key != nil || got.Entries != nil || got.Exp != 5 {
		t.Errorf("got %+v, want nil pointer and slice for null, exp 5", got)
	}
	for _, bad := range []string{`[1]`, `{"exp":"x"}`, `{"jwk":[]}`, `{"details":{}}`} {
		if err := Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("Unmarshal(%s) succeeded, want the type error encoding/json gives", bad)
		}
	}
}
