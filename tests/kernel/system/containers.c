// An app's container: a folder that the sandbox is told is one (sandbox_register_app_container),
// told is one no more, and asked about (sandbox_check_protected_app_container), which only a
// program with the entitlement beside this file may do. A Mac runs no such program of anyone's
// but Apple's while its protection is on, so what this prints was held against a Mac with it
// off (expected/containers/native.txt), as a user and as root. Without the entitlement each
// call is refused: see trusted.c.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int __sandbox_ms(const char *policy, int call, void *arg);

static const char *said(int r) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	if (r)
		snprintf(t, 64, "%d (%s)", r, strerror(errno));
	else
		snprintf(t, 64, "0");
	return t;
}

static const char *made(int fd) {
	uint64_t a[1] = {(uint64_t)fd};
	return said(__sandbox_ms("Sandbox", 75, a));
}

static const char *unmade(int fd) {
	uint64_t a[1] = {(uint64_t)fd};
	return said(__sandbox_ms("Sandbox", 76, a));
}

// asked is what the sandbox says of a descriptor, and the bytes it wrote of sixteen.
static const char *asked(int fd) {
	static char text[8][96];
	static int next;
	char *t = text[next++ % 8];
	unsigned char out[16];
	memset(out, 0xee, sizeof out);
	uint64_t a[3] = {(uint64_t)fd, (uint64_t)out, 0};
	int r = __sandbox_ms("Sandbox", 77, a), wrote = 0;
	const char *s = said(r);
	uint64_t answer;
	memcpy(&answer, out, 8);
	for (int i = 0; i < 16; i++)
		wrote += out[i] != 0xee;
	if (r)
		snprintf(t, 96, "%s", s);
	else
		snprintf(t, 96, "%#llx in %d bytes", (unsigned long long)answer, wrote);
	return t;
}

static const char *named(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return "not opened";
	const char *t = asked(fd);
	close(fd);
	return t;
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 2) { // another process, of a folder that was left a container
		int fd = open(argv[2], O_RDONLY);
		const char *r1 = asked(fd), *r2 = made(fd), *r3 = unmade(fd), *r4 = asked(fd);
		printf("in another process: asked %s; made one again: %s; made none: %s; asked %s\n", r1, r2, r3, r4);
		return 0;
	}
	char dir[64] = "/tmp/containersXXXXXX", sub[96], file[96], link[96], away[96], twin[96];
	if (!mkdtemp(dir))
		return 1;
	snprintf(sub, sizeof sub, "%s/sub", dir);
	snprintf(file, sizeof file, "%s/file", dir);
	snprintf(link, sizeof link, "%s/link", dir);
	snprintf(away, sizeof away, "%s-moved", dir);
	snprintf(twin, sizeof twin, "%s-twin", dir);
	mkdir(sub, 0755);
	close(open(file, O_WRONLY | O_CREAT, 0644));
	symlink("sub", link);
	int fd = open(dir, O_RDONLY);
	const char *r1 = asked(fd), *r2 = made(fd), *r3 = asked(fd), *r4 = made(fd);
	printf("a new folder: asked %s; made a container: %s; asked %s; made one again: %s\n", r1, r2, r3, r4);
	r1 = named(sub), r2 = named(file), r3 = named(link), r4 = named("/tmp");
	const char *r5 = named("/private/var"), *r6 = named("/usr/lib"), *r7 = named("/bin/ls");
	printf("what is in it: a folder %s; a file %s; a link to the folder %s; what it is in: %s; elsewhere: %s; the system's own: a folder %s, a file %s\n", r1, r2, r3, r4, r5, r6, r7);
	close(fd);
	r1 = named(dir);
	rename(dir, away);
	r2 = named(away);
	rename(away, dir);
	mkdir(twin, 0755);
	r3 = named(twin);
	rmdir(twin);
	printf("its descriptor closed and it opened again: %s; under another name: %s; a folder made beside it: %s\n", r1, r2, r3);
	int s = open(sub, O_RDONLY), f = open(file, O_RDONLY);
	r1 = made(s), r2 = asked(s), r3 = named(file), r4 = unmade(s), r5 = unmade(s), r6 = asked(s);
	printf("the folder in it: made a container: %s; asked %s; the file beside it %s; made none: %s; and again: %s; asked %s\n", r1, r2, r3, r4, r5, r6);
	r1 = made(f), r2 = unmade(f);
	printf("a file: made a container: %s; made none: %s\n", r1, r2);
	int p[2];
	pipe(p);
	r1 = made(p[0]), r2 = asked(p[0]), r3 = made(-1), r4 = unmade(-1), r5 = asked(-1);
	printf("a pipe: made a container: %s; asked %s; no descriptor: made one: %s; made none: %s; asked %s\n", r1, r2, r3, r4, r5);
	fd = open(dir, O_RDONLY);
	uint64_t nowhere[3] = {(uint64_t)fd, 0, 0}, bad[3] = {(uint64_t)fd, 8, 0};
	unsigned char out[16];
	memset(out, 0xee, sizeof out);
	uint64_t third[3] = {(uint64_t)fd, (uint64_t)out, (uint64_t)(out + 8)};
	r1 = said(__sandbox_ms("Sandbox", 77, nowhere)), r2 = said(__sandbox_ms("Sandbox", 77, bad)), r3 = said(__sandbox_ms("Sandbox", 77, third)), r4 = said(__sandbox_ms("Sandbox", 75, NULL));
	printf("asked with nowhere for the answer: %s; with a place that is none: %s; with a third argument: %s, which is left as it was: %d; made one with no arguments: %s\n", r1, r2, r3, out[8] == 0xee && out[15] == 0xee, r4);
	pid_t pid = fork();
	if (!pid) {
		execl(argv[0], argv[0], "after", dir, NULL);
		_exit(9);
	}
	waitpid(pid, NULL, 0);
	r1 = asked(fd), r2 = made(fd);
	unlink(link);
	unlink(file);
	rmdir(sub);
	int gone = rmdir(dir);
	r3 = asked(fd), r4 = unmade(fd);
	printf("after that: asked %s; made a container: %s; the folder removed: %d; asked %s; made none: %s\n", r1, r2, gone, r3, r4);
	return 0;
}
