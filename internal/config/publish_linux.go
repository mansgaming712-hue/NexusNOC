package config

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func publishNewKey(staging, path string) error {
	err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return os.Link(staging, path)
	}
	return err
}
