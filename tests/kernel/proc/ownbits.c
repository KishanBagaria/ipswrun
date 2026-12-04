// A program whose file has the set-user-ID or the set-group-ID bit and is the user's own, of
// the user's own group: it is raised to nobody, is not told it was (issetugid), and dyld leaves
// its environment be. And what AMFI says dyld may do, by the flags it is asked with. (What a
// file of root's, of another user's and of another group's makes of a process was measured in
// a virtual machine, where there is a root to make such files, and is in emulator/spawn.go.)
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int __mac_syscall(const char *policy, int call, void *arg);
extern char **environ;

static void policy(void) {
	printf("  what dyld may do, asked with the flags 0 to 3:");
	for (uint64_t in = 0; in < 4; in++) {
		uint64_t out = 0;
		struct {
			uint64_t in;
			uint64_t *out;
		} asked = {in, &out};
		if (__mac_syscall("AMFI", 90, &asked))
			printf(" %s", strerror(errno));
		else
			printf(" %#llx", (unsigned long long)out);
	}
	printf("\n");
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1) {
		uid_t saved = geteuid();
		printf("%s: acts as who it is: user %s, group %s; raised: %d; what it asked of dyld is %s\n", argv[1], getuid() == geteuid() ? "yes" : "no", getgid() == getegid() ? "yes" : "no", issetugid(), getenv("DYLD_FALLBACK_LIBRARY_PATH") ? "kept" : "gone");
		printf("  to who it is and back: %d, %d\n", seteuid(getuid()), seteuid(saved));
		policy();
		return 0;
	}
	char self[4096], dir[4096], path[4200];
	uint32_t size = sizeof self;
	_NSGetExecutablePath(self, &size);
	snprintf(dir, sizeof dir, "%s/ownbits.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir)) return 1;
	setenv("DYLD_FALLBACK_LIBRARY_PATH", "/usr/lib", 1);
	static const struct {
		const char *name;
		mode_t mode;
	} kinds[] = {{"plain", 0755}, {"set-user-ID", 04755}, {"set-group-ID", 02755}, {"both", 06755}};
	for (int i = 0; i < 4; i++) {
		snprintf(path, sizeof path, "%s/%s", dir, kinds[i].name);
		int from = open(self, O_RDONLY), to = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
		char buffer[65536];
		for (ssize_t n; (n = read(from, buffer, sizeof buffer)) > 0;) write(to, buffer, (size_t)n);
		close(from);
		close(to);
		struct stat st;
		int changed = chmod(path, kinds[i].mode);
		stat(path, &st);
		printf("a copy of mode %o: chmod %d, then %o, its owner's %s, its group's %s\n", kinds[i].mode, changed, st.st_mode & 07777, st.st_uid == getuid() ? "own" : "another's", st.st_gid == getgid() ? "own" : "another's");
		for (int how = 0; how < 2; how++) {
			char *args[] = {path, how ? "become by execve" : "started by posix_spawn", NULL};
			pid_t pid = 0;
			if (how) {
				if ((pid = fork()) == 0) {
					execve(path, args, environ);
					_exit(127);
				}
			} else if (posix_spawn(&pid, path, NULL, NULL, args, environ)) {
				printf("posix_spawn: %s\n", strerror(errno));
				continue;
			}
			int status = 0;
			waitpid(pid, &status, 0);
			if (status) printf("  ended with %#x\n", status);
		}
		unlink(path);
	}
	rmdir(dir);
	return 0;
}
