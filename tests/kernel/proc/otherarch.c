// A program of another processor's alone is not run: a Mach-O of x86_64's, thin or as the only
// slice of a fat file, is EBADARCH to posix_spawn and to execve on a Mac with no Rosetta, and
// a thin one of a processor nothing translates too, a 32-bit one and one of the other byte order.
// One that is no program is ENOEXEC, and a fat file whose slices are not all in it, overlap or
// are twice of one processor EBADMACHO, whatever they are of. The files are made here, of
// headers alone.
// It prints the same on a Mac without Rosetta as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void put32(unsigned char *at, uint32_t v, int big) {
	for (int i = 0; i < 4; i++)
		at[i] = v >> 8 * (big ? 3 - i : i);
}

static void header(unsigned char *at, uint32_t magic, uint32_t cpu, uint32_t type, int big) {
	put32(at, magic, big), put32(at + 4, cpu, big), put32(at + 8, 3, big), put32(at + 12, type, big);
}

// slice is a fat file's nth, of a page from an offset.
static void slice(unsigned char *fat, int n, uint32_t cpu, uint32_t offset) {
	unsigned char *at = fat + 8 + 20 * n;
	put32(at, cpu, 1), put32(at + 4, 3, 1), put32(at + 8, offset, 1), put32(at + 12, 4096, 1), put32(at + 16, 12, 1);
}

static void try(const char *what, const unsigned char *bytes, size_t size) {
	char path[1100];
	const char *tmp = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/otherarch.%d", tmp ? tmp : "/tmp", (int)getpid());
	int d = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (d < 0) {
		printf("%s: no file could be made: errno %d\n", what, errno);
		return;
	}
	write(d, bytes, size);
	close(d);
	char *argv[] = {path, NULL};
	pid_t pid = 0;
	int spawned = posix_spawn(&pid, path, NULL, NULL, argv, environ);
	if (spawned == 0) {
		int status;
		waitpid(pid, &status, 0);
		printf("%-34s posix_spawn 0, ended %#x", what, status);
	} else
		printf("%-34s posix_spawn %d", what, spawned);
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		execve(path, argv, environ);
		_exit(errno);
	}
	int status;
	waitpid(pid, &status, 0);
	if (WIFEXITED(status))
		printf(", execve errno %d\n", WEXITSTATUS(status));
	else
		printf(", execve ended %#x\n", status);
	unlink(path);
}

int main(void) {
	unsigned char thin[4096] = {0}, fat[8192] = {0};
	const uint32_t x86_64 = 0x01000007, ppc64 = 0x01000012;
	put32(thin, 0xfeedfacf, 0);
	put32(thin + 12, 2, 0); // an executable, with no commands
	put32(thin + 4, x86_64, 0), put32(thin + 8, 3, 0);
	try("x86_64 alone", thin, sizeof thin);
	put32(fat, 0xcafebabe, 1), put32(fat + 4, 1, 1);
	put32(fat + 8, x86_64, 1), put32(fat + 12, 3, 1), put32(fat + 16, 4096, 1), put32(fat + 20, 4096, 1), put32(fat + 24, 12, 1);
	memcpy(fat + 4096, thin, 4096);
	try("fat, of x86_64 alone", fat, sizeof fat);
	put32(thin + 4, ppc64, 0), put32(thin + 8, 0, 0);
	try("ppc64 alone", thin, sizeof thin);

	const uint32_t i386 = 7, arm = 12, ppc = 18, arm64 = 0x0100000c, arm64_32 = 0x0200000c;
	const uint32_t bits32 = 0xfeedface, bits64 = 0xfeedfacf;
	header(thin, bits64, x86_64, 6, 0), try("x86_64 library", thin, sizeof thin);
	header(thin, bits32, i386, 2, 0), try("i386", thin, sizeof thin);
	header(thin, bits32, i386, 6, 0), try("i386 library", thin, sizeof thin);
	header(thin, bits32, arm, 2, 0), try("arm", thin, sizeof thin);
	header(thin, bits32, arm64_32, 2, 0), try("arm64_32", thin, sizeof thin);
	header(thin, bits32, ppc, 2, 1), try("ppc, big-endian", thin, sizeof thin);
	header(thin, bits32, ppc, 6, 1), try("ppc library, big-endian", thin, sizeof thin);
	header(thin, bits64, ppc64, 2, 1), try("ppc64, big-endian", thin, sizeof thin);

	static unsigned char two[12288];
	put32(two, 0xcafebabe, 1), put32(two + 4, 2, 1);
	header(two + 4096, bits64, x86_64, 2, 0), header(two + 8192, bits32, i386, 2, 0);
	slice(two, 0, x86_64, 4096), slice(two, 1, i386, 8192), try("fat, x86_64 and i386", two, sizeof two);
	slice(two, 1, x86_64, 8192), try("fat, x86_64 twice", two, sizeof two);
	slice(two, 1, arm64, 4096 + 2048), try("fat, slices that overlap", two, sizeof two);
	slice(two, 1, arm64, 1 << 20), try("fat, arm64 past the end", two, sizeof two);
	slice(two, 1, arm64, 8192), try("fat, arm64 that is i386", two, sizeof two);
	put32(two + 4, 0, 1), try("fat, of none", two, sizeof two);
	put32(two + 4, 5000, 1), try("fat, of more than a page has", two, sizeof two);
	return 0;
}
