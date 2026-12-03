// Command setcap grants a file the CAP_NET_RAW file capability, like
// `setcap cap_net_raw=+ep FILE`. The container build uses it so the final
// image needs no package downloads; it is deleted from the image afterwards.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
)

const (
	capNetRaw            = 13
	vfsCapRevision2      = 0x02000000
	vfsCapFlagsEffective = 0x000001
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: setcap FILE")
		os.Exit(2)
	}
	// struct vfs_cap_data (revision 2): magic_etc, then {permitted, inheritable} x2.
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:], vfsCapRevision2|vfsCapFlagsEffective)
	binary.LittleEndian.PutUint32(b[4:], 1<<capNetRaw)
	if err := syscall.Setxattr(os.Args[1], "security.capability", b, 0); err != nil {
		fmt.Fprintln(os.Stderr, "setcap:", err)
		os.Exit(1)
	}
}
