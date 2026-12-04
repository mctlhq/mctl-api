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
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

const projectCols = `id, owner_principal, owner_tenant, title, authority_revision, created_at, archived_at`

func scanProject(row pgx.Row) (Project, error) {
	var p Project
	if err := row.Scan(&p.ID, &p.OwnerPrincipal, &p.OwnerTenant, &p.Title, &p.AuthorityRevision, &p.CreatedAt, &p.ArchivedAt); err != nil {
		return Project{}, err
	}
	p.CreatedAt, p.ArchivedAt = p.CreatedAt.UTC(), utcTime(p.ArchivedAt)
	return p, nil
}

// CreateProject creates a project owned by owner in tenant. The principal and
// tenant are trusted, already-verified values.
func (s *Store) CreateProject(ctx context.Context, owner, tenant, title string) (Project, error) {
	title = strings.TrimSpace(title)
	if !validPrincipal(owner) || strings.TrimSpace(tenant) == "" || !validTitle(title) {
		return Project{}, ErrInvalid
	}
	var out Project
	err := s.withOwnerTx(ctx, owner, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_projects WHERE owner_principal = $1 AND archived_at IS NULL`, owner).Scan(&n); err != nil {
			return fmt.Errorf("collab: count projects: %w", err)
		}
		if n >= MaxProjectsPerOwner {
			return ErrLimitProjects
		}
		now := s.now()
		id, err := newID(projectPrefix, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collab_projects (id, owner_principal, owner_tenant, title, authority_revision, created_at)
			VALUES ($1, $2, $3, $4, 1, $5)`, id, owner, tenant, title, now); err != nil {
			return fmt.Errorf("collab: insert project: %w", err)
		}
		out = Project{ID: id, OwnerPrincipal: owner, OwnerTenant: tenant, Title: title, AuthorityRevision: 1, CreatedAt: now}
		return s.appendEvent(ctx, tx, &out, "project_created", owner, "", nil)
	})
	if err != nil {
		return Project{}, err
	}
	return out, nil
}

// RenameProject changes the title; the revision is unchanged.
func (s *Store) RenameProject(ctx context.Context, id, actor, title string) (Project, error) {
	title = strings.TrimSpace(title)
	if !projectRe.MatchString(id) || !validPrincipal(actor) || !validTitle(title) {
		return Project{}, ErrInvalid
	}
	var out Project
	err := s.withProjectTx(ctx, id, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		if p.OwnerPrincipal != actor {
			return ErrNotOwner
		}
		if p.ArchivedAt != nil {
			return ErrArchived
		}
		if _, err := tx.Exec(ctx, `UPDATE collab_projects SET title = $2 WHERE id = $1`, id, title); err != nil {
			return fmt.Errorf("collab: rename project: %w", err)
		}
		p.Title = title
		out = *p
		return s.appendEvent(ctx, tx, p, "project_renamed", actor, "", nil)
	})
	if err != nil {
		return Project{}, err
	}
	return out, nil
}

// ArchiveProject archives the project and raises the revision by one.
func (s *Store) ArchiveProject(ctx context.Context, id, actor string) (Project, error) {
	if !projectRe.MatchString(id) || !validPrincipal(actor) {
		return Project{}, ErrInvalid
	}
	var out Project
	err := s.withProjectTx(ctx, id, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		if p.OwnerPrincipal != actor {
			return ErrNotOwner
		}
		if p.ArchivedAt != nil {
			return ErrArchived
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE collab_projects SET archived_at = $2 WHERE id = $1`, id, now); err != nil {
			return fmt.Errorf("collab: archive project: %w", err)
		}
		p.ArchivedAt = &now
		if err := bumpRevision(ctx, tx, p); err != nil {
			return err
		}
		out = *p
		return s.appendEvent(ctx, tx, p, "project_archived", actor, "", nil)
	})
	if err != nil {
		return Project{}, err
	}
	return out, nil
}

// ListProjectsFor lists the projects the principal owns or is an active
// member of, newest first.
func (s *Store) ListProjectsFor(ctx context.Context, principal string) ([]Project, error) {
	if !validPrincipal(principal) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT `+projectCols+` FROM collab_projects p
		WHERE p.owner_principal = $1 OR EXISTS (SELECT 1 FROM collab_memberships m
			WHERE m.project_id = p.id AND m.principal_id = $1 AND m.state = 'active')
		ORDER BY p.id DESC`, principal)
	if err != nil {
		return nil, fmt.Errorf("collab: list projects: %w", err)
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, fmt.Errorf("collab: scan project: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collab: list projects: %w", err)
	}
	return out, nil
}

// GetProjectFor returns the project to its owner or an active member and
// ErrNotFound to anyone else, exactly as for an absent id.
func (s *Store) GetProjectFor(ctx context.Context, id, principal string) (Project, error) {
	if !projectRe.MatchString(id) || !validPrincipal(principal) {
		return Project{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	p, err := scanProject(s.pool.QueryRow(ctx, `SELECT `+projectCols+` FROM collab_projects p
		WHERE p.id = $1 AND (p.owner_principal = $2 OR EXISTS (SELECT 1 FROM collab_memberships m
			WHERE m.project_id = p.id AND m.principal_id = $2 AND m.state = 'active'))`, id, principal))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, fmt.Errorf("collab: get project: %w", err)
	}
	return p, nil
}
