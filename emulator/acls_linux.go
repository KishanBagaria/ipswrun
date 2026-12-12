package emulator

import "golang.org/x/sys/unix"

const aclSearch = unix.O_PATH | unix.O_DIRECTORY

// O_PATH descriptors can anchor an *at operation but reject fchmod.
func chmodACLDirectory(h int, mode uint32) error { return unix.Fchmodat(h, ".", mode, 0) }
