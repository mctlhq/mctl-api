// Run as the schema owner before starting alert writers.
package main

import (
	"context"
	"github.com/mctlhq/mctl-api/internal/alerts"
	"github.com/mctlhq/mctl-api/internal/dburl"
	"log"
	"os"
	"time"
)

func main() {
	dsn := os.Getenv("ALERTS_MIGRATION_URL")
	if dsn == "" {
		log.Fatal("ALERTS_MIGRATION_URL is required")
	}
	dsn, err := dburl.EnforceTLS(dsn)
	if err != nil {
		log.Fatal("invalid migration database configuration")
	}
	// Covers the wait for a reachable database (about 25s for one host) and then
	// the migration itself; the Job's activeDeadlineSeconds is longer.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	err = alerts.Migrate(ctx, dsn)
	cancel()
	if err != nil {
		log.Fatal(err)
	}
}
