// Copyright 2025 MCTL Authors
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

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mctlhq/mctl-api/internal/gitops"
	"github.com/mctlhq/mctl-api/internal/principals"
	"github.com/mctlhq/mctl-api/internal/streamline"
)

func runAuthority(mode string) error {
	if os.Getenv("STREAMLINE_DECISION_ENABLED") != "1" || os.Getenv("STREAMLINE_DIRECTORY_DB_URL") == "" {
		return streamline.ErrDenied
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	initCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	directory, closePool, err := principals.OpenAuthority(initCtx, os.Getenv("STREAMLINE_DIRECTORY_DB_URL"))
	if err != nil {
		return streamline.ErrDenied
	}
	defer closePool()
	switch mode {
	case "--streamline-authority-migrate":
		return directory.Migrate(initCtx)
	case "--streamline-authority":
		history := gitops.NewReader("https://github.com/mctlhq/mctl-gitops.git", "main", "/streamline-history/checkout", nil, "", "")
		history.EnableOwnerHistory(func() (string, string) { return streamline.EnrollmentScope("/streamline-authority") })
		go history.RefreshLoop(ctx, 30*time.Second)
		gate := streamline.Gate{Directory: directory, Memberships: history}
		return gate.ServePrivate(ctx, "/streamline-authority")
	default:
		return streamline.ErrDenied
	}
}
