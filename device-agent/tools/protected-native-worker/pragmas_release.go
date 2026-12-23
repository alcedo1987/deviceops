//go:build rs4dev && !ad5platform

package main

import "database/sql"

func recordPlatformPragmas(d *sql.DB, path string) error { return nil }
