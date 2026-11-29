package db

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// rlsRelevantTables are the tables that hold tenant-relevant data today.
//
// The catalog walk below already covers every table with RLS enabled, so this list is not
// how new tables are discovered. It exists because the reverse case is invisible to that
// walk: a table whose ENABLE ROW LEVEL SECURITY was lost is simply not visited, and the
// guard would report success while the table sits unprotected. The list is explicit so
// that regression fails the boot instead.
//
// users is present because it is checked, not because it is expected to be policy-protected;
// see rlsExemptTables.
var rlsRelevantTables = []string{
	"tenants",
	"memberships",
	"users",
	"projects",
	"invoices",
	"invoice_counters",
	"invoice_items",
	"invoice_events",
	"idempotency_keys",
	"audit_log",
	"webhook_endpoints",
	"webhook_outbox",
	"api_keys",
	"refresh_families",
	"refresh_tokens",
}

// rlsExemptTables are the documented cases where the absence of row-level security is the
// design rather than a regression.
//
// users is a global identity table: a person may belong to several tenants, and
// authentication happens before a tenant is selected, so there is no tenant to key a policy
// on (ADR-003). Every other table in rlsRelevantTables is expected to be RLS-scoped.
var rlsExemptTables = map[string]string{
	"users": "global identity, authenticated before a tenant is selected (ADR-003)",
}

// rlsRelevantSet is the membership test for the explicit list, built once so the catalog
// walk does not repeat a linear search per table.
var rlsRelevantSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(rlsRelevantTables))
	for _, name := range rlsRelevantTables {
		set[name] = struct{}{}
	}
	return set
}()

type rlsTableState struct {
	name     string
	enabled  bool
	forced   bool
	policies int64
}

// AssertRLSActive refuses to start when row-level security is not genuinely enforced on the
// tables that hold tenant data.
//
// # Why startup refusal is the correct behaviour
//
// A deployment that silently loses FORCE ROW LEVEL SECURITY — or a policy — still passes the
// isolation tests, because those tests measure application filtering: they issue the same
// scoped queries the service issues, and the privilege assertion only proves the connected
// role is not a superuser or BYPASSRLS. A table owner who bypasses its own policies is not
// visible to either check. Every request still succeeds and every tenant still sees its own
// rows, so nothing looks wrong until the first query that forgets its predicate — which is
// exactly the failure this layer exists to bound. By then the process has been serving
// traffic with the second gate open for as long as the misconfiguration has existed.
//
// Refusing to boot turns that silent, unbounded exposure into a failed deploy that an
// operator sees immediately. The cost is a restart; the alternative is a service that
// reports healthy while proving less than its tests claim.
//
// # What is checked
//
// Every ordinary table in the public schema is read from pg_class, not from the explicit
// list, so a table added by a later migration is covered without editing this function. A
// table with RLS disabled is ignored: users is deliberately outside RLS, and a future table
// may be too. For every table with RLS enabled, FORCE ROW LEVEL SECURITY must also be set
// (the owner otherwise bypasses the policies) and pg_policies must contain at least one
// policy. The explicit list is checked as well, so losing ENABLE entirely — which the
// catalog walk would skip — is still a failure.
//
// Finally, the application role must not hold INSERT, UPDATE, DELETE or TRUNCATE on
// schema_migrations. Migration history belongs to cmd/migrate; a process that can rewrite it
// can make a changed schema look like a clean one. The table is skipped when absent, because
// this guard runs against a migrated schema but must not itself become a second migration
// dependency.
func AssertRLSActive(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}

	var currentUser string
	if err := pool.QueryRow(ctx, `SELECT current_user`).Scan(&currentUser); err != nil {
		return fmt.Errorf("inspect row-level security: read current user: %w", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT c.relname,
		       c.relrowsecurity,
		       c.relforcerowsecurity,
		       count(p.policyname)
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  LEFT JOIN pg_policies p
		         ON p.schemaname = n.nspname
		        AND p.tablename = c.relname
		 WHERE n.nspname = 'public'
		   AND c.relkind IN ('r', 'p')
		 GROUP BY c.relname, c.relrowsecurity, c.relforcerowsecurity
		 ORDER BY c.relname`)
	if err != nil {
		return fmt.Errorf("inspect row-level security: query catalog: %w", err)
	}
	defer rows.Close()

	var tableList []rlsTableState
	tables := make(map[string]rlsTableState)
	for rows.Next() {
		var t rlsTableState
		if err := rows.Scan(&t.name, &t.enabled, &t.forced, &t.policies); err != nil {
			return fmt.Errorf("inspect row-level security: scan catalog: %w", err)
		}
		tableList = append(tableList, t)
		tables[t.name] = t
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("inspect row-level security: iterate catalog: %w", err)
	}

	var failures []string
	checked := 0

	// The explicit list first, so losing ENABLE on a known tenant table is caught even
	// though the catalog walk only visits tables where RLS is still on.
	for _, name := range rlsRelevantTables {
		t, ok := tables[name]
		if !ok {
			failures = append(failures, fmt.Sprintf("table %q: not found in the public schema", name))
			continue
		}
		if !t.enabled {
			if reason, exempt := rlsExemptTables[name]; exempt {
				log.Debug("table is deliberately outside row-level security", "table", name, "reason", reason)
				continue
			}
			failures = append(failures, fmt.Sprintf("table %q: ROW LEVEL SECURITY is not enabled", name))
			continue
		}
		checked++
		if problem := rlsTableProblem(t); problem != "" {
			failures = append(failures, problem)
		}
	}

	// Then every other table with RLS enabled, so a table added by a later migration is
	// checked without this list having to know about it.
	for _, t := range tableList {
		if !t.enabled {
			continue
		}
		if _, listed := rlsRelevantSet[t.name]; listed {
			continue
		}
		checked++
		if problem := rlsTableProblem(t); problem != "" {
			failures = append(failures, problem)
		}
	}

	// The migration history is not tenant data, but it is the record that makes a schema
	// change auditable. The application role must not be able to rewrite it: INSERT could
	// record a migration that never ran, UPDATE and DELETE could hide or alter one, and
	// TRUNCATE would empty the history so the next migrate run replays every migration
	// against a schema that has already changed.
	//
	// has_table_privilege is used rather than reading the grant catalogue directly because
	// it also accounts for privileges inherited through role membership: a role granted
	// INSERT only via a group still answers true here.
	var schemaMigrationsExists bool
	if err := pool.QueryRow(ctx,
		`SELECT to_regclass('public.schema_migrations') IS NOT NULL`).
		Scan(&schemaMigrationsExists); err != nil {
		return fmt.Errorf("inspect schema_migrations privileges: %w", err)
	}
	if schemaMigrationsExists {
		for _, privilege := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
			var allowed bool
			if err := pool.QueryRow(ctx,
				`SELECT has_table_privilege(current_user, 'public.schema_migrations'::text, $1::text)`,
				privilege).
				Scan(&allowed); err != nil {
				return fmt.Errorf("inspect schema_migrations privileges: %w", err)
			}
			if allowed {
				failures = append(failures, fmt.Sprintf(
					"table %q: role %q has %s privilege; migration history must be owner-only",
					"schema_migrations", currentUser, privilege))
			}
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("row-level security verification failed:\n  - %s",
			strings.Join(failures, "\n  - "))
	}

	log.Info("row-level security verified", "role", currentUser, "tables", checked)
	return nil
}

// rlsTableProblem reports the first reason an RLS-enabled table is not actually enforced,
// or an empty string when both checks pass.
func rlsTableProblem(t rlsTableState) string {
	var problems []string
	if !t.forced {
		problems = append(problems, "FORCE ROW LEVEL SECURITY is not set")
	}
	if t.policies == 0 {
		problems = append(problems, "pg_policies contains no policy")
	}
	if len(problems) == 0 {
		return ""
	}
	return fmt.Sprintf("table %q: %s", t.name, strings.Join(problems, "; "))
}
