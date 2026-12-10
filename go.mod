module github.com/nats-io/nkeys

go 1.27.0

require golang.org/x/crypto v0.52.0

require golang.org/x/sys v0.45.0 // indirect

// Contains unused ContextJWTV2 constant; use v0.5.1 or later.
retract v0.5.0
