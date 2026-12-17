// Sandbox extensions that are not of a file: leave to look up a Mach service, to open an IOKit
// user client of a class, and one of no name (sandbox_extension_issue_mach,
// _iokit_registry_entry_class and _generic, each also to a process by its audit token or its
// pid), and what taking them does. A token's signature, pid and version are one Mac's own and
// are never printed: what is printed of them is what they are. It prints the same natively on a
// Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define WEAK __attribute__((weak_import))
WEAK char *sandbox_extension_issue_mach(const char *extension_class, const char *name, uint32_t flags);
WEAK char *sandbox_extension_issue_mach_to_process(const char *extension_class, const char *name, uint32_t flags, audit_token_t);
WEAK char *sandbox_extension_issue_mach_to_process_by_pid(const char *extension_class, const char *name, uint32_t flags, pid_t);
WEAK char *sandbox_extension_issue_iokit_registry_entry_class(const char *extension_class, const char *name, uint32_t flags);
WEAK char *sandbox_extension_issue_iokit_registry_entry_class_to_process(const char *extension_class, const char *name, uint32_t flags, audit_token_t);
WEAK char *sandbox_extension_issue_iokit_registry_entry_class_to_process_by_pid(const char *extension_class, const char *name, uint32_t flags, pid_t);
WEAK char *sandbox_extension_issue_generic(const char *extension_class, uint32_t flags);
WEAK char *sandbox_extension_issue_generic_to_process(const char *extension_class, uint32_t flags, audit_token_t);
WEAK char *sandbox_extension_issue_generic_to_process_by_pid(const char *extension_class, uint32_t flags, pid_t);
int64_t sandbox_extension_consume(const char *token);
int sandbox_extension_release(int64_t handle);
int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
int __sandbox_ms(const char *policy, int call, void *arg);

static audit_token_t self;
static unsigned self_pid, self_version;

static void who(void) {
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n);
	self_pid = self.val[5], self_version = self.val[7];
}

// shape prints a token with its signature, pid and version said by what they are.
static void shape(const char *what, const char *token) {
	if (!token) {
		printf("%s: none, %s\n", what, strerror(errno));
		return;
	}
	const char *semi = strchr(token, ';');
	int hex = semi && semi - token == 64;
	for (const char *c = token; hex && c < semi; c++)
		hex = (*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f');
	unsigned kind, flags, pid, version;
	int at = 0;
	if (!hex || sscanf(semi + 1, "%2x;%8x;%8x;%8x;%n", &kind, &flags, &pid, &version, &at) != 4 || !at) {
		printf("%s: a token of another shape\n", what);
		return;
	}
	const char *whose = pid == 0 && version == 0 ? "no process" : pid == self_pid && version == self_version ? "this process" : pid == 1 && version ? "launchd, with a version" : "another";
	printf("%s: a signature of 64 small hex digits; kind %02x, flags %08x, for %s; then %s\n", what, kind, flags, whose, semi + 1 + at);
}

static char room[16368];

// call is the call itself: {a class, a kind, a name, flags, where the token goes, a pid, a version}.
static void call(const char *what, const char *class, uint64_t kind, const char *name, uint64_t flags, int nowhere, uint64_t pid, uint64_t version) {
	memset(room, 0, sizeof room);
	uint64_t a[7] = {(uint64_t)class, kind, (uint64_t)name, flags, nowhere ? 0 : (uint64_t)room, pid, version};
	errno = 0;
	if (__sandbox_ms("Sandbox", 5, a))
		printf("  %s: %s\n", what, strerror(errno));
	else
		shape(what, room);
}

static char *issued(uint64_t kind, uint64_t flags, uint64_t pid, uint64_t version) {
	memset(room, 0, sizeof room);
	uint64_t a[7] = {(uint64_t) "x.y", kind, kind == 0 ? (uint64_t) "/private/tmp" : (uint64_t) "com.apple.x", flags, (uint64_t)room, pid, version};
	return __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(room);
}

static void take(const char *what, const char *token) {
	errno = 0;
	long long n = sandbox_extension_consume(token);
	printf("  %s: %lld%s%s\n", what, n, n < 0 ? ", " : "", n < 0 ? strerror(errno) : "");
}

static void let_go(long long n) {
	errno = 0;
	int r = sandbox_extension_release(n);
	printf("  let go of %lld: %s\n", n, r ? strerror(errno) : "done");
}

// The tokens taken: of each kind, for the caller, for this process, for launchd and for no process.
static const char *kinds[] = {"a file's", "a Mach service's", "an IOKit class's", "a generic one"};
static const char *whom[] = {"for whoever takes it", "for this process", "for launchd by its pid", "for no process"};
static char *tokens[4][4];

static void issue_all(void) {
	who();
	for (int k = 0; k < 4; k++) {
		tokens[k][0] = issued(k, 0, 0, 0);
		tokens[k][1] = issued(k, 0x30000, self_pid, self_version);
		tokens[k][2] = issued(k, 0x10000, 1, 0);
		tokens[k][3] = issued(k, 0x30000, 0, 0);
	}
}

static void take_all(const char *who) {
	printf("%s:\n", who);
	for (int k = 0; k < 4; k++)
		for (int w = 0; w < 4; w++) {
			char what[128];
			snprintf(what, sizeof what, "takes %s %s", kinds[k], whom[w]);
			take(what, tokens[k][w]);
		}
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	fclose(stderr); // the library says each failure there as well
	if (argc > 2) { // the program a process became, with the tokens it had for itself
		printf("the program a %s process became, under the same pid:\n", argv[1]);
		for (int i = 2; i < argc; i++)
			take(kinds[i - 2], argv[i]);
		return 0;
	}
	who();
	if (!sandbox_extension_issue_mach || !sandbox_extension_issue_generic_to_process_by_pid) {
		printf("this release's library has no calls for these\n");
		return 0;
	}

	shape("a Mach service", sandbox_extension_issue_mach("com.apple.app-sandbox.mach", "com.Apple.Some;Service", 0));
	shape("an IOKit class", sandbox_extension_issue_iokit_registry_entry_class("com.apple.app-sandbox.iokit", "RootDomainUserClient", 0));
	shape("a generic one", sandbox_extension_issue_generic("com.apple.security.exception.generic", 0));
	shape("a Mach service, with the flag 4", sandbox_extension_issue_mach("c", "x", 4));
	shape("a Mach service, with the flags 0x72", sandbox_extension_issue_mach("c", "x", 0x72));
	shape("a Mach service, for this process", sandbox_extension_issue_mach_to_process("c", "x", 0, self));
	shape("a Mach service, for this process by its pid", sandbox_extension_issue_mach_to_process_by_pid("c", "x", 0, getpid()));
	shape("a Mach service, for launchd by its pid", sandbox_extension_issue_mach_to_process_by_pid("c", "x", 0, 1));
	shape("an IOKit class, for this process", sandbox_extension_issue_iokit_registry_entry_class_to_process("c", "x", 0, self));
	shape("an IOKit class, for this process by its pid", sandbox_extension_issue_iokit_registry_entry_class_to_process_by_pid("c", "x", 4, getpid()));
	shape("a generic one, for this process", sandbox_extension_issue_generic_to_process("c", 0, self));
	shape("a generic one, for this process by its pid", sandbox_extension_issue_generic_to_process_by_pid("c", 0, getpid()));
	audit_token_t other = self;
	other.val[7]++;
	shape("a Mach service, for this process with another version", sandbox_extension_issue_mach_to_process("c", "x", 0, other));
	shape("a generic one, for a pid no process has", sandbox_extension_issue_generic_to_process_by_pid("c", 0, 99998));

	printf("the call itself:\n");
	char longest[1100];
	memset(longest, 'a', sizeof longest);
	for (int k = 1; k <= 3; k++) {
		const char *name = k == 3 ? NULL : "x";
		char what[128];
#define CALL(text, ...)                                    \
	snprintf(what, sizeof what, "kind %d, %s", k, text); \
	call(what, __VA_ARGS__)
		CALL("an empty class and name", "", k, k == 3 ? NULL : "", 0, 0, 0, 0);
		CALL("of no class", NULL, k, name, 0, 0, 0, 0);
		CALL("of no name", "c", k, NULL, 0, 0, 0, 0);
		CALL("a name that cannot be read", "c", k, (char *)8, 0, 0, 0, 0);
		CALL("a class that cannot be read", (char *)8, k, name, 0, 0, 0, 0);
		longest[254] = 0;
		CALL("a class of 254 bytes, said by its length", longest, k, name, 0, 0, 0, 0);
		longest[254] = 'a', longest[255] = 0;
		CALL("a class of 255 bytes", longest, k, name, 0, 0, 0, 0);
		CALL("a class of 255 bytes and no name", longest, k, NULL, 0, 0, 0, 0);
		longest[255] = 'a', longest[1024] = 0;
		CALL("a name of 1024 bytes", "c", k, longest, 0, 0, 0, 0);
		longest[1024] = 'a';
		CALL("the flag 8", "c", k, name, 8, 0, 0, 0);
		CALL("the flags 0x88", "c", k, name, 0x88, 0, 0, 0);
		CALL("the flag 1", "c", k, name, 1, 0, 0, 0);
		CALL("the flag 0x80", "c", k, name, 0x80, 0, 0, 0);
		CALL("the flag 0x20000 alone", "c", k, name, 0x20000, 0, self_pid, self_version);
		CALL("the flags 0x10004 and a pid of nothing", "c", k, name, 0x10004, 0, 0, 7);
		CALL("the flags 0x30000, no pid and a version", "c", k, name, 0x30000, 0, 0, 7);
		CALL("the flags 0x10080 and a pid no process has", "c", k, name, 0x10080, 0, 99998, 0);
		CALL("the flags 0x10080 and its own pid", "c", k, name, 0x10080, 0, self_pid, 0);
		CALL("the flags 0x10008 and a pid no process has", "c", k, name, 0x10008, 0, 99998, 0);
		CALL("a pid of 64 bits", "c", k, name, 0x10000, 0, (1ull << 32) | self_pid, 0);
		CALL("its pid and a version of 64 bits", "c", k, name, 0x30000, 0, self_pid, (1ull << 32) | self_version);
		CALL("a pid and version without the flags for one", "c", k, name, 0x10, 0, self_pid, self_version);
		CALL("nowhere to write it", "c", k, name, 0, 1, 0, 0);
		CALL("nowhere to write it and the flag 0x80", "c", k, name, 0x80, 1, 0, 0);
		CALL("nowhere to write it and a pid no process has", "c", k, name, 0x10000, 1, 99998, 0);
	}
	call("a file's, for this process with a version of 64 bits", "c", 0, "/private/tmp", 0x30000, 0, self_pid, (1ull << 32) | self_version);
	call("a file's, for this process by a pid of 64 bits", "c", 0, "/private/tmp", 0x30000, 0, (1ull << 32) | self_pid, self_version);
	call("kind 7", "c", 7, "x", 0, 1, 0, 0);
	call("kind 7, of no class", NULL, 7, "x", 8, 1, 0, 0);

	issue_all();
	char *prefixed[] = {issued(1, 4, 0, 0), issued(1, 0x30004, self_pid, self_version), issued(3, 4, 0, 0)};
	char *unclassed = issued(0, 0x40, 0, 0), *same_iokit = issued(2, 0, 0, 0);
	memset(room, 0, sizeof room);
	uint64_t a[7] = {(uint64_t) "x.z", 0, (uint64_t) "/private/tmp", 0, (uint64_t)room, 0, 0};
	char *other_class = __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(room);
	a[0] = (uint64_t) "x.y", a[1] = 1, a[2] = (uint64_t) "com.apple.X";
	char *other_name = __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(room);
	a[0] = (uint64_t) "a;", a[2] = (uint64_t) "b";
	char *semicolon_class = __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(room);
	a[0] = (uint64_t) "a", a[2] = (uint64_t) ";b";
	char *semicolon_name = __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(room);
	take_all("a process that is not confined");
	take("a generic one with the flag 4", prefixed[2]);
	let_go(1);
	pid_t child = fork();
	if (!child) {
		take_all("a copy of it");
		_exit(0);
	}
	waitpid(child, NULL, 0);
	child = fork();
	if (!child) {
		issue_all();
		char *args[] = {argv[0], "not confined", tokens[0][1], tokens[1][1], tokens[2][1], tokens[3][1], NULL};
		execv(argv[0], args);
		_exit(9);
	}
	waitpid(child, NULL, 0);
	child = fork();
	if (!child) {
		issue_all();
		char *error = NULL;
		sandbox_init("(version 1)(allow default)", 0, &error);
		char *args[] = {argv[0], "confined", tokens[0][1], tokens[1][1], tokens[2][1], tokens[3][1], NULL};
		execv(argv[0], args);
		_exit(9);
	}
	waitpid(child, NULL, 0);
	child = fork();
	if (!child) {
		char *error = NULL;
		sandbox_init("(version 1)(allow default)", 0, &error);
		take_all("a copy that puts a profile on");
		issue_all();
		take_all("and its own tokens");
		take("its Mach service's again", tokens[1][0]);
		let_go(2);
		let_go(2);
		let_go(2);
		take("the generic one, let go of", tokens[3][0]);
		take("a Mach service's with the flag 4", prefixed[0]);
		take("and for this process", prefixed[1]);
		take("a generic one with the flag 4", prefixed[2]);
		take("a file's, with no storage class", unclassed);
		take("a file's of another class", other_class);
		take("a Mach service's for another name", other_name);
		take("a Mach service's of the class \"a;\" and name \"b\"", semicolon_class);
		take("and of the class \"a\" and name \";b\"", semicolon_name);
		take("an IOKit class's of the same class and name", same_iokit);
		for (int k = 0; k < 4; k++) {
			char what[64];
			snprintf(what, sizeof what, "kind %d with the flag 4, issued by it", k);
			call(what, "c", k, k == 0 ? "/private/tmp" : k == 3 ? NULL : "com.apple.x", 4, 0, 0, 0);
		}
		_exit(0);
	}
	waitpid(child, NULL, 0);
	return 0;
}
