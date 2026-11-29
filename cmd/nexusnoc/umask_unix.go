//go:build unix

package main

import "syscall"

// Files NexusNOC creates (the database, its WAL and the generated key) hold
// monitoring data and secrets, so they are readable by the service user only.
func init() { syscall.Umask(0o077) }
