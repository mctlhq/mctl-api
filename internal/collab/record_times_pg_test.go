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

package collab

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// wantUTC walks a record and reports every time in it that is not in UTC. A
// time read from the database arrives in the zone of the process, whose
// location differs from time.UTC even where that zone is UTC. It returns how
// many times it saw.
func wantUTC(t *testing.T, what string, record any) int {
	t.Helper()
	seen := 0
	var walk func(path string, v reflect.Value)
	walk = func(path string, v reflect.Value) {
		if at, ok := v.Interface().(time.Time); ok {
			seen++
			if at.Location() != time.UTC {
				t.Errorf("%s is in zone %s, want UTC", path, at.Location())
			}
			return
		}
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				walk(path, v.Elem())
			}
		case reflect.Slice:
			for i := range v.Len() {
				walk(path+"[]", v.Index(i))
			}
		case reflect.Struct:
			for i := range v.NumField() {
				if f := v.Type().Field(i); f.IsExported() {
					walk(path+"."+f.Name, v.Field(i))
				}
			}
		}
	}
	walk(what, reflect.ValueOf(record))
	return seen
}

// Every time of a project, invitation and grant record is in UTC, the optional
// ones included, however the record was read.
func TestPGRecordTimesAreUTC(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	member := e.member(p)
	granted := e.grant(p, member)

	// check holds a record to UTC and to the number of times it must carry, so
	// that an absent optional time does not pass as a normalised one.
	check := func(what string, times int, record any, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := wantUTC(t, what, record); got != times {
			t.Errorf("%s carries %d times, want %d: %+v", what, got, times, record)
		}
	}

	invitations, err := e.s.ListInvitationsFor(ctx, member)
	check("invitation list", 4, invitations, err)
	if len(invitations) != 1 {
		t.Fatalf("invitations = %+v", invitations)
	}
	invitation, err := e.s.GetInvitationFor(ctx, invitations[0].ID, member)
	check("invitation detail", 4, invitation, err)

	check("confirmed grant", 3, granted, nil)
	grants, err := e.s.ListGrantsFor(ctx, member)
	check("grant list", 3, grants, err)
	detail, err := e.s.GetGrantFor(ctx, granted.ID, e.owner)
	check("grant detail", 3, detail, err)
	revoked, _, err := e.s.RevokeGrant(ctx, granted.ID, e.owner, false)
	check("revoked grant", 4, revoked, err)
	detail, err = e.s.GetGrantFor(ctx, granted.ID, e.owner)
	check("revoked grant detail", 4, detail, err)

	archived, err := e.s.ArchiveProject(ctx, p.ID, e.owner)
	check("archived project", 2, archived, err)
	read, err := e.s.GetProjectFor(ctx, p.ID, e.owner)
	check("project read", 2, read, err)
	listed, err := e.s.ListProjectsFor(ctx, member)
	check("project list", 2, listed, err)
}
