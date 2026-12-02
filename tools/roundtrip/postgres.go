package main

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

func openDisposablePostgres(ctx context.Context, dsn string) (driver.Store, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, fmt.Errorf("invalid disposable DSN")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || !strings.HasPrefix(u.Path, "/plug_roundtrip_") || len(u.Path) <= len("/plug_roundtrip_") {
		return nil, fmt.Errorf("disposable loopback database required")
	}
	// URI query parameters must not override the checked destination.
	for key := range u.Query() {
		if key != "sslmode" && key != "connect_timeout" {
			return nil, fmt.Errorf("DSN override refused")
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	var tables int
	err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')").Scan(&tables)
	_ = db.Close()
	if err != nil || tables != 0 {
		return nil, fmt.Errorf("empty disposable database required")
	}
	return (postgres.Driver{}).Open(ctx, driver.Config{DSN: dsn})
}
