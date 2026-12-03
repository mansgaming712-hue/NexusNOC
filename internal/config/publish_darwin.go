package config

import "golang.org/x/sys/unix"

func publishNewKey(staging, path string) error {
	return unix.RenamexNp(staging, path, unix.RENAME_EXCL)
}
