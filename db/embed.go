// Package db exposes embedded Atlas SQL migrations and checksums for runtime deployment.
package db

import "embed"

// Migrations contains db/migrations/*.sql and db/migrations/atlas.sum.
//
//go:embed migrations/*.sql migrations/atlas.sum
var Migrations embed.FS
