//go:build !windows && !linux && !darwin

package config

import "os"

func publishNewKey(staging, path string) error { return os.Link(staging, path) }
