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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := alerts.Migrate(ctx, dsn); err != nil {
		log.Fatal(err)
	}
}
