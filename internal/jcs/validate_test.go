// Copyright 2026 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package jcs

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// verdictSeeds are documents on both sides of every refusal of Canonicalize.
var verdictSeeds = []string{
	``, ` `, `{}`, `[]`, `1`, `-0`, `"x"`, `true`, `null`, ` {"b":1.50,"a":"\u0041"} `, "{}\n",
	`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"a":{"b":1,"b":2}}`, `[{"a":1},{"a":2}]`,
	`"\ud800"`, `"\udc00"`, `"\ud800\u0041"`, `"\ud83d\ude00"`, `{"\ud800":1}`, `"\u+123"`, `"\x"`, `"\b\f\n\r\t\/\\\""`,
	"\"a\xffb\"", "{\"a\xff\":1}", "\"\x01\"", `[1e400]`, `[NaN]`, `[-Infinity]`, `[01]`, `[1.]`, `[1e]`, `[-]`,
	"\ufeff{}", `{} {}`, `{"a":}`, `{"a" 1}`, `{a:1}`, `[1,]`, `{"a":1,}`, `[1 2]`, `"open`, `tru`,
	strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth),
	strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1),
}

func sameVerdict(t *testing.T, raw []byte) {
	t.Helper()
	_, want := Canonicalize(raw)
	if got := Validate(raw, 0); !errors.Is(got, want) {
		t.Errorf("Validate(%q) = %v, Canonicalize = %v", raw, got, want)
	}
}

// FuzzValidateMatchesCanonicalize pins that Validate refuses exactly what
// Canonicalize refuses, for the same reason.
func FuzzValidateMatchesCanonicalize(f *testing.F) {
	for _, s := range verdictSeeds {
		f.Add([]byte(s))
	}
	raw, err := os.ReadFile("testdata/must-reject.json")
	if err != nil {
		f.Fatal(err)
	}
	var v struct {
		Entries []struct{ Raw string } `json:"entries"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Entries) == 0 {
		f.Fatal("no vectors", err)
	}
	for _, e := range v.Entries {
		f.Add([]byte(e.Raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { sameVerdict(t, raw) })
}

func TestValidateValueLimit(t *testing.T) {
	// Four values: the object, the array, and its two items.
	doc := []byte(`{"a":[1,"x"]}`)
	for limit, want := range map[int]error{0: nil, 4: nil, 5: nil, 3: ErrTooManyValues, 1: ErrTooManyValues} {
		if got := Validate(doc, limit); !errors.Is(got, want) {
			t.Errorf("Validate(limit %d) = %v, want %v", limit, got, want)
		}
	}
}

// allocated is the number of bytes f allocated.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// A 2 MiB document must cost the check far less than its own size, whether it
// is a million values or one long string.
func TestValidateAllocationBound(t *testing.T) {
	const size = 2 << 20
	for name, doc := range map[string][]byte{
		"flat numbers":  []byte(`{"x":[` + strings.Repeat("0,", size/2-5) + `0]}`),
		"one string":    []byte(`{"x":"` + strings.Repeat("a", size-8) + `"}`),
		"escape string": []byte(`{"x":"` + strings.Repeat(`\n`, size/2-4) + `"}`),
	} {
		var err error
		n := allocated(func() { err = Validate(doc, 0) })
		if err != nil || n > size/2 {
			t.Errorf("%s (%d bytes): allocated %d bytes, %v", name, len(doc), n, err)
		}
	}
}
