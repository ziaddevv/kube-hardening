package migrations_gov

import "embed"

// Files embeds versioned Phase 7 governance SQL migrations (argus_gov schema).
//
//go:embed *.sql
var Files embed.FS
