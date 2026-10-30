// Package exactjson decodes JSON objects into Go structs, matching member names
// to json tags exactly.
//
// encoding/json also accepts a member whose name differs from the tag only in
// case, under Unicode simple folding, and keeps the last match. It decodes
// {"exp":1,"EXP":2} as exp 2, and reads "aat_haſh" (U+017F) as aat_hash, where
// every case-sensitive reader of the same bytes sees exp 1 and no aat_hash. For
// a verifier that is a token or a message meaning one thing to warden and
// another to everyone else. Here each struct field takes only its exact key, so
// a near-miss is one more unknown member, ignored like any other.
package exactjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// Unmarshal is json.Unmarshal with exact member-name matching for the struct v
// points to and for every struct reachable from it through fields, pointers and
// slices. Other values (strings, numbers, maps, json.RawMessage) are decoded by
// encoding/json unchanged; map keys are exact there already.
//
// shortcut: no promotion of embedded struct fields, and struct values inside
// maps still decode with encoding/json's matching. None of the decoded types
// has either; add them if one appears.
func Unmarshal(data []byte, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("exactjson: Unmarshal needs a non-nil pointer")
	}
	return decode(data, rv.Elem())
}

// FieldError is a member that failed to decode. Field is its exact name; in a
// chain of them the outermost names the top-level member.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

func decode(data []byte, v reflect.Value) error {
	t := v.Type()
	switch {
	case t.Kind() == reflect.Struct:
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			raw, ok := obj[name]
			if !ok {
				continue
			}
			if err := decode(raw, v.Field(i)); err != nil {
				return &FieldError{Field: name, Err: err}
			}
		}
		return nil

	case t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.Struct:
		if string(bytes.TrimSpace(data)) == "null" {
			v.SetZero()
			return nil
		}
		p := reflect.New(t.Elem())
		if err := decode(data, p.Elem()); err != nil {
			return err
		}
		v.Set(p)
		return nil

	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Struct:
		var elems []json.RawMessage
		if err := json.Unmarshal(data, &elems); err != nil {
			return err
		}
		if elems == nil {
			v.SetZero()
			return nil
		}
		s := reflect.MakeSlice(t, len(elems), len(elems))
		for i, e := range elems {
			if err := decode(e, s.Index(i)); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
		v.Set(s)
		return nil
	}
	return json.Unmarshal(data, v.Addr().Interface())
}
