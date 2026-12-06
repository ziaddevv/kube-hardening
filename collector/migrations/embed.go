package migrations

import "embed"

// FS embeds all versioned SQL schema migrations into the Go binary so both
// local executions, automated tests, and distroless container images apply
// identical schemas without external migration CLI dependencies.
//
//go:embed *.sql
var FS embed.FS
