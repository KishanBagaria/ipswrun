// Whether the kernel takes code on trust (AMFI's call 95, which Security asks before it checks
// a signature any other way), of one of the release's own programs and of this one, and what
// the call refuses; and the name of the sandbox profile a process is under
// (sandbox_proc_getprofilename), of processes under none. It prints the same natively on a Mac
// as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int __mac_syscall(const char *policy, int call, void *arg);
int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
int sandbox_proc_getprofilename(audit_token_t *of, char *name, size_t *room);

#define CS_OPS_CDHASH 5

// trusted asks of a hash of so many bytes, and prints the answer and what was written.
static void trusted(const char *what, const uint8_t *hash, uint32_t length) {
	uint64_t a[3] = {(uint64_t)hash, 0xaaaaaaaa00000000 | length, 0xeeeeeeeeeeeeeeee};
	int r = __mac_syscall("AMFI", 95, a);
	if (r)
		printf("%s: %s, and nothing written %d\n", what, strerror(errno), a[2] == 0xeeeeeeeeeeeeeeee);
	else
		printf("%s: %llu\n", what, a[2]);
}

static void named(const char *what, audit_token_t of) {
	char name[256] = "nothing written";
	size_t room = sizeof name;
	int r = sandbox_proc_getprofilename(&of, name, &room);
	printf("%s: %s, \"%s\", room %zu\n", what, r ? strerror(errno) : "0", name, room);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	uint8_t own[20], sleeps[24];
	memset(sleeps, 0x5a, sizeof sleeps);
	printf("this program's hash: %s\n", csops(getpid(), CS_OPS_CDHASH, own, sizeof own) ? strerror(errno) : "0");
	pid_t pid;
	char *argv[] = {"sleep", "30", NULL};
	if (posix_spawn(&pid, "/bin/sleep", NULL, NULL, argv, NULL))
		return 1;
	printf("the hash of /bin/sleep as it runs: %s\n", csops(pid, CS_OPS_CDHASH, sleeps, 20) ? strerror(errno) : "0");
	trusted("is /bin/sleep taken on trust", sleeps, 20);
	trusted("is this program", own, 20);
	trusted("/bin/sleep by 21 bytes", sleeps, 21);
	trusted("by 19 bytes", sleeps, 19);
	trusted("by none", sleeps, 0);
	trusted("no hash", NULL, 20);
	errno = 0;
	printf("no arguments: %s\n", __mac_syscall("AMFI", 95, NULL) ? strerror(errno) : "0");

	audit_token_t self, other;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n))
		return 1;
	named("the profile this program is under", self);
	other = self;
	other.val[7]++;
	named("by a version that is not its", other);
	other = self;
	other.val[5] = 99999;
	named("of a pid no process has", other);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return 0;
}
