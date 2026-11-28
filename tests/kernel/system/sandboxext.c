// Sandbox extensions: leave to use a file, which the kernel writes out for one process as a
// text (a token) that another gives back to it (sandbox_extension_issue_file, _consume and
// _release, and the calls under them). A token is told by its shape and never printed: it
// has a signature and the numbers of a file in it, which are one Mac's own. It prints the
// same natively on a Mac as under ipswrun.
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

char *sandbox_extension_issue_file(const char *extension_class, const char *path, uint32_t flags);
int64_t sandbox_extension_consume(const char *token);
int sandbox_extension_release(int64_t handle);
int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
int __sandbox_ms(const char *policy, int call, void *arg);

static char dir[1024], file[1100], gone[1100];

static const char *said(int failed) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 64, "%s", failed ? strerror(errno) : "done");
	return t;
}

// shape tells a token by its fields, with the semicolons between them.
static void shape(const char *what, const char *token, const char *of) {
	if (!token) {
		printf("%s: none, %s\n", what, strerror(errno));
		return;
	}
	char *copy = strdup(token), *field[16], *rest = copy;
	int n = 0;
	while (n < 11 && (field[n] = strsep(&rest, ";")))
		n++;
	if (n < 11 || !rest) {
		printf("%s: a token of %d fields\n", what, n + (rest != NULL));
		return;
	}
	int hex = strlen(field[0]) == 64;
	for (char *c = field[0]; *c; c++)
		hex &= isxdigit(*c) && !isupper(*c);
	struct stat st;
	int there = !stat(of, &st);
	char device[16], number[32], path[1100], real[1100];
	snprintf(device, sizeof device, "%08x", st.st_dev);
	snprintf(number, sizeof number, "%016llx", (unsigned long long)st.st_ino);
	snprintf(path, sizeof path, "%s", realpath(dir, real) ? real : "?");
	if (strcmp(of, dir))
		snprintf(path + strlen(path), sizeof path - strlen(path), "/%s", strrchr(of, '/') + 1);
	for (char *c = path; *c; c++)
		*c = tolower(*c);
	printf("%s: a signature of 64 small hex digits: %d; then %s, %s, %s, %s; the class's length %s and the class \"%s\"; there %s; the device and number are those of %s: %d %d; then %s; and the path, links followed and in small letters: %d\n", what, hex, field[1],
	       field[2], field[3], field[4], field[5], field[6], field[7], there ? "what it names" : "nothing", there && !strcmp(field[8], device), there && !strcmp(field[9], number), field[10], !strcmp(rest, path));
	free(copy);
}

static void take(const char *what, const char *token) {
	errno = 0;
	long long n = sandbox_extension_consume(token);
	printf("  %s: %lld%s%s\n", what, n, n < 0 ? ", " : "", n < 0 ? strerror(errno) : "");
}

static void let_go(long long n) {
	errno = 0;
	int r = sandbox_extension_release(n);
	printf("  let go of %lld: %s\n", n, said(r));
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 3) { // the program a confined process became
		take("the program it becomes takes the first", argv[2]);
		take("and the one of a file that is not there", argv[3]);
		return 0;
	}
	fclose(stderr); // the library says each failure there as well, with the path
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	snprintf(dir, sizeof dir, "%s/SandboxExt.XXXXXX", tmp);
	if (!mkdtemp(dir))
		return 1;
	if (dir[strlen(tmp) - 1] == '/') // a TMPDIR that ends in a slash
		memmove(dir + strlen(tmp) - 1, dir + strlen(tmp), strlen(dir + strlen(tmp)) + 1);
	snprintf(file, sizeof file, "%s/A File.TXT", dir);
	snprintf(gone, sizeof gone, "%s/Not There", dir);
	close(open(file, O_CREAT | O_WRONLY, 0644));
	char was[1024];
	getcwd(was, sizeof was);
	chdir(dir);

	char *first = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", file, 0);
	shape("a file, to read and write", first, file);
	shape("to read", sandbox_extension_issue_file("com.apple.app-sandbox.read", file, 0), file);
	shape("with a class nothing has", sandbox_extension_issue_file("no.such.class", file, 0), file);
	shape("with no class", sandbox_extension_issue_file("", file, 0), file);
	char *missing = sandbox_extension_issue_file("com.apple.app-sandbox.read", gone, 0);
	shape("a file that is not there", missing, gone);
	if (missing) {
		struct stat st;
		char number[32], *field = missing;
		stat(dir, &st);
		snprintf(number, sizeof number, ";%016llx;", (unsigned long long)st.st_ino);
		for (int i = 0; i < 9 && field; i++)
			field = strchr(field + 1, ';');
		printf("  its number is that of the directory it would be in: %d\n", field && !strncmp(field, number, strlen(number)));
	}
	shape("a directory", sandbox_extension_issue_file("com.apple.app-sandbox.read", dir, 0), dir);
	errno = 0;
	char *t = sandbox_extension_issue_file("com.apple.app-sandbox.read", "/nonexistent/x", 0);
	printf("a file in a directory that is not there: %s\n", t ? "a token" : strerror(errno));
	errno = 0;
	t = sandbox_extension_issue_file("com.apple.app-sandbox.read", "", 0);
	printf("no path: %s\n", t ? "a token" : strerror(errno));
	char *again = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", file, 0);
	char *relative = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", "A File.TXT", 0);
	char up[1200];
	snprintf(up, sizeof up, "%s/./A File.TXT", dir);
	char *dotted = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", up, 0);
	printf("asked again it is the same token: %d; by its name from the directory: %d; by a path with a step in place: %d\n", first && again && !strcmp(first, again), first && relative && !strcmp(first, relative),
	       first && dotted && !strcmp(first, dotted));
	t = sandbox_extension_issue_file("com.apple.app-sandbox.read", file, 1);
	printf("with the flag 1 the library asks nothing and says: %s\n", t ? t : "nothing");
	errno = 0;
	t = sandbox_extension_issue_file("com.apple.app-sandbox.read", file, 4);
	printf("with the flag 4: %s\n", t ? "a token" : strerror(errno));

	// The call itself: {a class, a kind, what of, flags, where the token goes, a pid, its version}.
	static char room[16368];
	uint64_t a[7] = {(uint64_t) "com.apple.app-sandbox.read", 0, (uint64_t)file, 0, (uint64_t)room, 0, 0};
	errno = 0;
	int r = __sandbox_ms("Sandbox", 5, a);
	printf("the call itself: %s, and what it wrote is the token the library gives: %d\n", said(r), !strcmp(room, sandbox_extension_issue_file("com.apple.app-sandbox.read", file, 0)));
	a[1] = 9;
	printf("of a kind there is not (9): %s", said(__sandbox_ms("Sandbox", 5, a)));
	a[1] = 0, a[0] = 0;
	printf("; with no class: %s", said(__sandbox_ms("Sandbox", 5, a)));
	a[0] = (uint64_t) "c", a[2] = 0;
	printf("; with no path: %s", said(__sandbox_ms("Sandbox", 5, a)));
	a[2] = (uint64_t)file, a[4] = 0;
	printf("; with nowhere to write it: %s", said(__sandbox_ms("Sandbox", 5, a)));
	printf("; with no arguments: %s\n", said(__sandbox_ms("Sandbox", 5, NULL)));
	a[2] = (uint64_t) "/nonexistent/x";
	printf("with nowhere to write it, of a file in a directory that is not there: %s", said(__sandbox_ms("Sandbox", 5, a)));
	char as_directory[1200], longest[300], far[1200] = "";
	snprintf(as_directory, sizeof as_directory, "%s/", gone);
	a[2] = (uint64_t)as_directory, a[4] = (uint64_t)room;
	printf("; a name that is not there, written as a directory: %s", said(__sandbox_ms("Sandbox", 5, a)));
	memset(longest, 'c', sizeof longest);
	longest[254] = 0;
	a[0] = (uint64_t)longest, a[2] = (uint64_t)file;
	printf("; with a class of 254 letters: %s", said(__sandbox_ms("Sandbox", 5, a)));
	longest[254] = 'c', longest[255] = 0;
	printf(", of 255: %s", said(__sandbox_ms("Sandbox", 5, a)));
	while (strlen(far) < 1100)
		strcat(far, "./");
	strcat(far, "A File.TXT");
	a[0] = (uint64_t) "c", a[2] = (uint64_t)far;
	printf("; of a path of more than 1100 letters that names the file: %s\n", said(__sandbox_ms("Sandbox", 5, a)));

	// Taking a token, of a process that has put no profile on.
	printf("a process that is not confined:\n");
	take("takes a token", first);
	take("again", first);
	char *bad = strdup(first);
	bad[strlen(bad) - 1] ^= 1;
	take("one whose last letter was changed", bad);
	bad = strdup(first);
	bad[0] = bad[0] == '0' ? '1' : '0';
	take("one whose first was", bad);
	bad = strdup(first);
	bad[strlen(bad) - 3] = 0;
	take("one cut short", bad);
	take("an empty one", "");
	take("one made up", "0123;4567;not a token");
	take("the library's \"invalid\"", "invalid");
	uint64_t number = 77, c[3] = {(uint64_t)first, strlen(first), (uint64_t)&number};
	r = __sandbox_ms("Sandbox", 6, c);
	printf("  the call itself, given a length that leaves out the byte that ends it: %s, and the number is left as it was: %d\n", said(r), number == 77);
	c[1]++;
	r = __sandbox_ms("Sandbox", 6, c);
	printf("  given the whole length: %s, and the number is %llu; with no arguments: %s\n", said(r), (unsigned long long)number, said(__sandbox_ms("Sandbox", 6, NULL)));
	c[1] += 10;
	r = __sandbox_ms("Sandbox", 6, c);
	printf("  given a length past its end: %s", said(r));
	c[1] = 0;
	printf("; no length: %s", said(__sandbox_ms("Sandbox", 6, c)));
	c[1] = 1ull << 27;
	printf("; one of 1<<27: %s", said(__sandbox_ms("Sandbox", 6, c)));
	c[1] = 1ull << 31;
	printf("; of 1<<31: %s", said(__sandbox_ms("Sandbox", 6, c)));
	c[1] = strlen(first) + 1, c[2] = 0;
	printf("; with nowhere for the number: %s", said(__sandbox_ms("Sandbox", 6, c)));
	c[0] = (uint64_t) "0123;4567;not a token", c[1] = 22;
	printf(", and so of one made up: %s\n", said(__sandbox_ms("Sandbox", 6, c)));
	let_go(0);
	let_go(1);
	let_go(123456);
	printf("  the call itself with no arguments: %s\n", said(__sandbox_ms("Sandbox", 7, NULL)));
	unlink(file);
	take("a token whose file has since gone", first);
	close(open(file, O_CREAT | O_WRONLY, 0644));

	// And of one that has: what it takes it holds under a number.
	char *second = sandbox_extension_issue_file("com.apple.app-sandbox.read", file, 0);
	pid_t child = fork();
	if (!child) {
		char *error = NULL;
		printf("a process that puts a profile on, one that allows everything: %s\n", said(sandbox_init("(version 1)(allow default)", 0, &error)));
		take("takes a token", first);
		let_go(1);
		let_go(1);
		take("the same again, let go of", first);
		take("another", second);
		take("the first, which it holds", first);
		let_go(2);
		take("the first, let go of once and taken twice", first);
		take("another it holds", second);
		take("one of a file that is not there", missing);
		take("one made up", "0123;4567;not a token");
		let_go(0);
		let_go(99);
		let_go(-1);
		pid_t copy = fork();
		if (!copy) {
			take("a copy of it takes the first", first);
			take("and the second", second);
			let_go(3);
			let_go(3);
			let_go(3);
			let_go(3);
			char path[4096];
			snprintf(path, sizeof path, "%s/%s", was, argv[0]);
			execl(argv[0][0] == '/' ? argv[0] : path, argv[0], "became", first, missing, NULL);
			_exit(9);
		}
		waitpid(copy, NULL, 0);
		take("after its copy let go of the second, it takes it", second);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	take("the process that made it, still not confined, takes a token", first);
	unlink(file);
	chdir(was);
	rmdir(dir);
	return 0;
}
