// F_PATHPKG_CHECK parses the supplied path, without resolving the names.
// A successful -1 (no package) leaves carry clear and errno unchanged.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(const char *label, int fd, const char *path) {
	errno = 0;
	int n = fcntl(fd, F_PATHPKG_CHECK, path);
	printf("%s %d errno %d\n", label, n, errno);
}

static void raw(int fd, const char *path) {
	register int64_t x0 asm("x0") = fd, x1 asm("x1") = F_PATHPKG_CHECK;
	register const char *x2 asm("x2") = path;
	register int64_t x16 asm("x16") = 92;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1)
	             : "r"(x2), "r"(x16) : "cc", "memory");
	printf("raw %lld carry %u\n", x0, carry);
}

int main(void) {
	int fd = open("/", O_RDONLY), dev = open("/dev/null", O_RDONLY), ends[2];
	int sock = socket(AF_UNIX, SOCK_STREAM, 0), kq = kqueue();
	if (fd < 0 || dev < 0 || sock < 0 || kq < 0 || pipe(ends)) return 1;
	char path[512];
	snprintf(path, sizeof path, "%s/pathpkg.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int file = mkstemp(path);
	if (file < 0 || unlink(path) || mkfifo(path, 0600)) return 2;
	int fifo = open(path, O_RDWR);
	if (fifo < 0 || unlink(path)) return 3;
	check("file", file, "/one/two");
	check("fifo", fifo, "/one/two");
	check("device", dev, "/one/two");
	check("directory", fd, "/");
	check("empty", fd, "");
	check("relative", fd, "one/two");
	check("bad pointer", fd, NULL);
	check("pipe", ends[0], NULL);
	check("socket", sock, "/abc");
	check("kqueue", kq, "/abc");
	check("bad fd", -1, "/abc");
	raw(fd, "/a/b");
	raw(fd, "a/b");
	char large[1025];
	memset(large, 'x', sizeof large);
	large[0] = '/';
	large[1023] = 0;
	check("1023", fd, large);
	large[1023] = 'x';
	large[1024] = 0;
	check("1024", fd, large);
	size_t size = getpagesize();
	char *pages = mmap(NULL, size*2, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
	if (pages == MAP_FAILED || mprotect(pages+size, size, PROT_NONE)) return 4;
	memcpy(pages+size-2, "/", 2);
	check("at boundary", fd, pages+size-2);
	pages[size-1] = 'x';
	check("over boundary", fd, pages+size-2);
	// A booted Mac has the extension list from LaunchServices. A guest
	// running just this probe has an empty table, so these results differ.
	const char *cases[] = {
		"/A.app", "/nonexistent/Test.APP/Contents", "///no///other//T.aPp///",
		"/.hidden.app/X.app", "/./../X.tar.app/Y.bundle", "/A.app.more",
		"/A.framework", "/A.bundle", "/foo.pkg", "/bar.rtfd", "/foo.pages"
	};
	for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
		check(cases[i], file, cases[i]);
	return 0;
}
