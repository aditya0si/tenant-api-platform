package db_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/aditya0si/tenant-api-platform/internal/platform/db"
	"github.com/aditya0si/tenant-api-platform/internal/testsupport"
)

// requireRLSTestDB follows the repository harness but skips instead of failing when no test
// database is configured: this is a deployment-time assertion, not the tenant-isolation suite.
func requireRLSTestDB(t *testing.T) *testsupport.DB {
	t.Helper()
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set: skipping the RLS verification test")
	}
	return testsupport.RequireDB(t)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestAssertRLSActive_MigratedSchema is the positive control: a schema produced by the
// embedded migrations is what the service is allowed to boot against.
func TestAssertRLSActive_MigratedSchema(t *testing.T) {
	d := requireRLSTestDB(t)

	if err := db.AssertRLSActive(context.Background(), d.App, testLogger()); err != nil {
		t.Fatalf("AssertRLSActive on the migrated schema: %v", err)
	}
}

// TestAssertRLSActive_ReportsTableWithoutForce is the failure the assertion exists for: the
// policy is still there and the table is still RLS-enabled, so application queries behave
// exactly as before, but a table owner would now bypass it. The function must name the table
// and the check that failed.
func TestAssertRLSActive_ReportsTableWithoutForce(t *testing.T) {
	d := requireRLSTestDB(t)
	if d.Owner == nil {
		t.Skip("TEST_MIGRATE_DATABASE_URL is not set: cannot alter RLS as the owner")
	}

	ctx := context.Background()
	const table = "projects"

	if _, err := d.Owner.Exec(ctx, `ALTER TABLE projects NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatalf("drop FORCE RLS on %s: %v", table, err)
	}
	restored := false
	t.Cleanup(func() {
		if restored {
			return
		}
		if _, err := d.Owner.Exec(context.Background(), `ALTER TABLE projects FORCE ROW LEVEL SECURITY`); err != nil {
			t.Errorf("restore FORCE RLS on %s: %v", table, err)
		}
	})

	err := db.AssertRLSActive(ctx, d.App, testLogger())
	if err == nil {
		t.Fatalf("AssertRLSActive returned nil while %s was missing FORCE ROW LEVEL SECURITY", table)
	}
	if !strings.Contains(err.Error(), table) {
		t.Fatalf("error does not name %q: %v", table, err)
	}
	if !strings.Contains(err.Error(), "FORCE ROW LEVEL SECURITY") {
		t.Fatalf("error does not name the failed check: %v", err)
	}

	if _, err := d.Owner.Exec(ctx, `ALTER TABLE projects FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatalf("restore FORCE RLS on %s: %v", table, err)
	}
	restored = true

	if err := db.AssertRLSActive(ctx, d.App, testLogger()); err != nil {
		t.Fatalf("AssertRLSActive after restoring FORCE RLS: %v", err)
	}
}
