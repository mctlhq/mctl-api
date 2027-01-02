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

package orchstatus

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

const projectionSchemaURL = "https://mctl.ai/schemas/orchstatus/v1alpha1/projection.schema.json"

// Refusal reasons. Error() returns only the reason, never a field value
// or the push body, so a canary in a rejected document cannot leak.
const (
	ReasonOversize     = "oversize"
	ReasonInvalid      = "invalid_document"
	ReasonUnknownField = "unknown_field"
	ReasonMissingField = "missing_field"
	ReasonBadEnum      = "bad_enum"
	ReasonOverlong     = "overlong"
	ReasonTooMany      = "too_many"
	ReasonDigest       = "digest_mismatch"
	ReasonDuplicate    = "duplicate_id"
	ReasonSchemaBroken = "schema_unavailable"
)

// Refusal is a rejected projection. The reason is a closed code.
type Refusal struct {
	Reason string
	err    error
}

func (e *Refusal) Error() string {
	if e == nil {
		return ""
	}
	return e.Reason
}

func (e *Refusal) Unwrap() error { return e.err }

func refuse(reason string, err error) error {
	return &Refusal{Reason: reason, err: err}
}

// ReasonOf reports the refusal code, or empty when err is nil or not a Refusal.
func ReasonOf(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

//go:embed schema/projection.v1alpha1.json
var schemaFS embed.FS

var (
	schemaOnce sync.Once
	projection *jsonschema.Schema
	schemaErr  error
)

func compileProjection() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		raw, err := schemaFS.ReadFile("schema/projection.v1alpha1.json")
		if err != nil {
			schemaErr = fmt.Errorf("orchstatus: read projection schema: %w", err)
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			schemaErr = fmt.Errorf("orchstatus: parse projection schema: %w", err)
			return
		}
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if err := c.AddResource(projectionSchemaURL, doc); err != nil {
			schemaErr = fmt.Errorf("orchstatus: add projection schema: %w", err)
			return
		}
		projection, err = c.Compile(projectionSchemaURL)
		if err != nil {
			schemaErr = fmt.Errorf("orchstatus: compile projection schema: %w", err)
		}
	})
	return projection, schemaErr
}

// SchemaError checks raw against the projection schema only.
// A digest mismatch is not a schema error.
func SchemaError(raw []byte) error {
	if len(raw) > MaxBodyBytes {
		return refuse(ReasonOversize, nil)
	}
	s, err := compileProjection()
	if err != nil {
		return refuse(ReasonSchemaBroken, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return refuse(ReasonInvalid, nil)
	}
	if err := s.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return refuse(classify(ve), nil)
		}
		return refuse(ReasonInvalid, nil)
	}
	return nil
}

func classify(ve *jsonschema.ValidationError) string {
	best := ""
	var walk func(*jsonschema.ValidationError)
	walk = func(v *jsonschema.ValidationError) {
		if v == nil {
			return
		}
		if reason := reasonForKind(v.ErrorKind); reason != "" {
			best = reason
		}
		for _, c := range v.Causes {
			walk(c)
		}
	}
	walk(ve)
	if best == "" {
		return ReasonInvalid
	}
	return best
}

func reasonForKind(k jsonschema.ErrorKind) string {
	switch k.(type) {
	case *kind.AdditionalProperties:
		return ReasonUnknownField
	case *kind.Required:
		return ReasonMissingField
	case *kind.Enum:
		return ReasonBadEnum
	case *kind.MaxLength:
		return ReasonOverlong
	case *kind.MaxItems:
		return ReasonTooMany
	case *kind.Type, *kind.Format, *kind.Pattern, *kind.Minimum, *kind.Maximum, *kind.Const:
		return ReasonInvalid
	default:
		return ""
	}
}

// Decode checks raw and returns the projection. Complete is true only when
// version_before equals version_after. Structural fixtures that the schema
// rejects are rejected here with the same success-or-failure. Digest equality,
// duplicate ids and the 16 KiB byte cap are checked after the schema.
func Decode(raw []byte) (Projection, error) {
	if err := SchemaError(raw); err != nil {
		return Projection{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Projection
	if err := dec.Decode(&p); err != nil {
		return Projection{}, refuse(ReasonInvalid, nil)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Projection{}, refuse(ReasonInvalid, nil)
	}
	if err := checkSemantics(&p); err != nil {
		return Projection{}, err
	}
	p.Complete = p.SourceRead.VersionBefore == p.SourceRead.VersionAfter
	return p, nil
}

func checkSemantics(p *Projection) error {
	if err := uniqueIDs(p.Tasks, func(t Task) string { return t.TaskID }); err != nil {
		return err
	}
	if err := uniqueIDs(p.Results, func(r Result) string { return r.TaskID }); err != nil {
		return err
	}
	for i := range p.Results {
		r := &p.Results[i]
		if !r.Released {
			if r.Text != "" || r.Digest != "" {
				return refuse(ReasonOverlong, nil)
			}
			continue
		}
		if r.ReleasedAt.IsZero() || r.Digest == "" {
			return refuse(ReasonMissingField, nil)
		}
		if len(r.Text) > MaxResultBytes {
			return refuse(ReasonOverlong, nil)
		}
		if !DigestMatches(r.Text, r.Digest) {
			return refuse(ReasonDigest, nil)
		}
	}
	return nil
}

func uniqueIDs[T any](rows []T, id func(T) string) error {
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		key := id(row)
		if _, ok := seen[key]; ok {
			return refuse(ReasonDuplicate, nil)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// DigestMatches reports whether digest is the lowercase hex sha256 of text.
func DigestMatches(text, digest string) bool {
	if digest == "" {
		return false
	}
	return digest == DigestText(text)
}

// DigestText is the lowercase hex sha256 of text.
func DigestText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
