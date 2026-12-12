// An exec within one boot keeps the session, sentinel and signed image
// hash, but draws fresh entropy. Never print the random values.
#include <errno.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

extern int getentropy(void *, size_t);
extern uintptr_t __stack_chk_guard;

struct sample {
	char session[37], sentinel[13], hash[41];
	uintptr_t guard;
	unsigned char random[256];
};

int main(int argc, char **argv, char **envp, char **apple) {
	struct sample now = {0}, before;
	size_t n = sizeof now.session;
	if (sysctlbyname("kern.bootsessionuuid", now.session, &n, NULL, 0) || n != sizeof now.session) return 1;
	n = sizeof now.sentinel;
	if (sysctlbyname("security.mac.sandbox.sentinel", now.sentinel, &n, NULL, 0) || n != sizeof now.sentinel) return 2;
	const char key[] = "executable_boothash=";
	for (; *apple; ++apple) {
		if (!strncmp(*apple, key, sizeof key - 1))
			strlcpy(now.hash, *apple + sizeof key - 1, sizeof now.hash);
	}
	now.guard = __stack_chk_guard;
	if (getentropy(now.random, sizeof now.random)) return 3;
	if (argc == 1) {
		char self[1024];
		uint32_t size = sizeof self;
		int fd[2];
		if (_NSGetExecutablePath(self, &size) || pipe(fd)) return 4;
		if (write(fd[1], &now, sizeof now) != sizeof now || dup2(fd[0], STDIN_FILENO) < 0) return 5;
		if (fd[0] != STDIN_FILENO) close(fd[0]);
		close(fd[1]);
		char *args[] = {self, "again", NULL};
		execve(self, args, envp);
		return 6;
	}
	if (read(STDIN_FILENO, &before, sizeof before) != sizeof before) return 7;
	printf("same session %d, same sentinel %d, same signed image hash %d\n",
	       !strcmp(now.session, before.session), !strcmp(now.sentinel, before.sentinel),
	       strlen(now.hash) == 40 && !strcmp(now.hash, before.hash));
	printf("new guard %d, second byte zero %d, new entropy %d\n", now.guard != before.guard,
	       ((now.guard | before.guard) & 0xff00) == 0, !!memcmp(now.random, before.random, sizeof now.random));
	if (strcmp(now.session, before.session) || strcmp(now.sentinel, before.sentinel) ||
	    strlen(now.hash) != 40 || strcmp(now.hash, before.hash) || now.guard == before.guard ||
	    ((now.guard | before.guard) & 0xff00) || !memcmp(now.random, before.random, sizeof now.random))
		return 10;
	if (getentropy(before.random, sizeof before.random) || !memcmp(now.random, before.random, sizeof now.random)) return 8;
	if (getentropy(now.random, 0) || getentropy(now.random, 257) != -1 || errno != EINVAL) return 9;
	return 0;
}
