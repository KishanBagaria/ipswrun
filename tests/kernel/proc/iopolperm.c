// The I/O policy that lets a file's owner past its permissions (IOPOL_TYPE_VFS_IGNORE_PERMISSIONS)
// is for programs entitled to it: one that is not is refused, of its process and of its thread
// alike, and reads it back as off. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>

int main(void) {
	for (int scope = 0; scope < 2; scope++)
		for (int policy = 0; policy < 2; policy++) {
			errno = 0;
			int r = setiopolicy_np(7, scope, policy);
			printf("%s, to set it %s: %s, and it is %d\n", scope ? "the thread's" : "the process's", policy ? "on" : "off",
			    r ? strerror(errno) : "done", getiopolicy_np(7, scope));
		}
	return 0;
}
