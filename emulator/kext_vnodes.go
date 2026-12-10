package emulator

// kpiVnodeOpen is vnode_open(path, fmode, cmode, flags, &vnode, context): a kext's opening of a
// file by its path, as the APFS container opens its own device node (/dev/disk1) when a program
// asks its user client for what it reads the container again for. The kernel's own walks the
// path from the root of the files as the process the thread is of has it, and the vnode it
// would give is of a device opened through the kernel's own processes and their read-only
// parts (spec_open asks the thread's process): the files and the processes here are the
// emulator's, and the kernel has none of its own (no kernproc, no root). It stops the run by
// name, where the kernel's code would fault on what is not there.
func kpiVnodeOpen(k *kextHost) {
	stopKind(StopUnimplemented, "kext vnode_open(%q, mode %#x): the kernel has no files or processes of its own here to open a path with\n%s", k.cstr(k.x(0)), k.x(1), k.backtrace())
}
