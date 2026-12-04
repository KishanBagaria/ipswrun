// A file opened by its volume and its number there (openbyid_np), which is the system's own
// programs' to do: one made here is refused whatever it names, as natively.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
	struct stat st; struct statfs sf;
	stat("/usr/lib/dyld", &st); statfs("/usr/lib/dyld", &sf);
	uint64_t obj = st.st_ino, none = 0x7fffffff12345ULL;
	fsid_t bad = {{0x7777, 0}};
#define T(n, e) errno = 0; { long r = (long)(e); printf("%s: %s errno %d\n", n, r < 0 ? "-1" : "opened", errno); if (r >= 0) close((int)r); }
	T("a file by its number", syscall(SYS_openbyid_np, &sf.f_fsid, &obj, O_RDONLY));
	T("to write", syscall(SYS_openbyid_np, &sf.f_fsid, &obj, O_WRONLY));
	T("a number there is no file of", syscall(SYS_openbyid_np, &sf.f_fsid, &none, O_RDONLY));
	T("a volume there is none of", syscall(SYS_openbyid_np, &bad, &obj, O_RDONLY));
	T("no volume named", syscall(SYS_openbyid_np, 0, &obj, O_RDONLY));
	T("no number named", syscall(SYS_openbyid_np, &sf.f_fsid, 0, O_RDONLY));
	return 0;
}
