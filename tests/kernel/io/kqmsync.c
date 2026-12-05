// What a watch of a file (EVFILT_VNODE) is told when what was written through a mapping shared
// with the file is written out: of a write, by msync of the pages that were written, whichever
// mapping and flags it is asked with, and of nothing by fsync or the mapping's going. It prints
// the same natively on a Mac as under ipswrun, but for a run in sixteen where the Mac had
// written the first page out on its own and told nothing at its msync. Not asked here: a page written with what it
// held, which a Mac tells of and ipswrun does not know of.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define PAGE 16384
static int q;
static void told(const char *what) {
	struct kevent e; struct timespec t = {0, 400000000}; int n = kevent(q, 0, 0, &e, 1, &t);
	if (n <= 0) { printf("%s: nothing\n", what); return; }
	printf("%s:", what);
	static const struct { unsigned bit; const char *name; } names[] = {{NOTE_DELETE, "delete"}, {NOTE_WRITE, "write"}, {NOTE_EXTEND, "extend"}, {NOTE_ATTRIB, "attrib"}, {NOTE_LINK, "link"}, {NOTE_RENAME, "rename"}, {NOTE_REVOKE, "revoke"}, {NOTE_FUNLOCK, "funlock"}};
	for (int i = 0; i < 8; i++) if (e.fflags & names[i].bit) printf(" %s", names[i].name);
	printf("\n");
}
int main(void) {
	char path[1024]; snprintf(path, sizeof path, "%s/kqms.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int f = mkstemp(path); ftruncate(f, 4 * PAGE);
	char *m = mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
	q = kqueue(); int w = open(path, O_EVTONLY);
	struct kevent e; EV_SET(&e, w, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE | NOTE_FUNLOCK, 0, 0); kevent(q, &e, 1, 0, 0, 0);
	told("at first");
	msync(m, 4 * PAGE, MS_SYNC); told("written out with nothing written");
	char c = m[0]; (void)c; msync(m, 4 * PAGE, MS_SYNC); told("written out after a page was read");
	m[0] = 'a'; told("a page written and not written out");
	msync(m + 2 * PAGE, PAGE, MS_SYNC); told("another page written out");
	msync(m, PAGE, MS_SYNC); told("the page written out");
	msync(m, PAGE, MS_SYNC); told("the page written out again");
	m[PAGE] = 'b'; msync(m, 4 * PAGE, MS_ASYNC); told("a page written and written out without waiting");
	msync(m, 4 * PAGE, MS_SYNC); told("and then waiting");
	m[3 * PAGE] = 'c'; msync(m, 4 * PAGE, MS_INVALIDATE); told("a page written and let go (MS_INVALIDATE)");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	m[0] = 'd'; msync(m, 4 * PAGE, MS_KILLPAGES); told("a page written and forgotten (MS_KILLPAGES)");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	m[0] = 'e'; msync(m, 4 * PAGE, MS_DEACTIVATE); told("a page written and set aside (MS_DEACTIVATE)");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	m[0] = 'f'; msync(m, 4 * PAGE, 0); told("a page written and written out with no flags");
	m[0] = 'g'; char b[4]; pread(f, b, 1, 0); printf("the file read: %c\n", b[0]); told("a page written and the file read");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	m[0] = 'h'; fsync(f); told("a page written and the file synced (fsync)");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	m[0] = 'i'; m[2 * PAGE] = 'i'; msync(m, 4 * PAGE, MS_SYNC); told("two pages written and written out");
	m[0] = 'j'; msync(m, PAGE, MS_SYNC); msync(m, PAGE, MS_SYNC); told("a page written and written out twice");
	char *r = mmap(0, 4 * PAGE, PROT_READ, MAP_SHARED, f, 0);
	m[0] = 'k'; msync(r, 4 * PAGE, MS_SYNC); told("a page written and written out by another mapping, to read only");
	msync(m, 4 * PAGE, MS_SYNC); told("and then by its own");
	pid_t p = fork();
	if (p == 0) { m[PAGE] = 'l'; msync(m, 4 * PAGE, MS_SYNC); _exit(0); }
	waitpid(p, 0, 0); told("a page written and written out by a copy of the process");
	p = fork();
	if (p == 0) { m[PAGE] = 'm'; _exit(0); }
	waitpid(p, 0, 0); told("a page written by a copy of the process that ended");
	msync(m, 4 * PAGE, MS_SYNC); told("and then written out");
	char *priv = mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0);
	priv[0] = 'n'; msync(priv, 4 * PAGE, MS_SYNC); told("a page of a mapping of its own (MAP_PRIVATE) written and written out");
	m[0] = 'o'; munmap(m, 4 * PAGE); told("a page written and the mapping taken away");
	munmap(r, 4 * PAGE); munmap(priv, 4 * PAGE); told("and every mapping");
	close(f); told("and the file closed");
	unlink(path); told("and removed");
	return 0;
}
