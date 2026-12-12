package emulator

import "golang.org/x/sys/unix"

// A mode-0100 directory allows a search handle but not a read handle.
// On Darwin fchmod works on an O_SEARCH descriptor.
const aclSearch = unix.O_SEARCH

func chmodACLDirectory(h int, mode uint32) error { return unix.Fchmod(h, mode) }
