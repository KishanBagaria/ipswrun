// Which of proc_pidinfo's flavours may a process ask of another user's process? Run as root: a
// child that has become nobody asks of root's (its parent), of launchd and of the kernel, and root
// asks of the child. Where a program is, the short record, the unique one, the coalitions and the
// platform are anyone's to ask; every other flavour is refused (EPERM) to another user, and not
// to root. Too little room is said (ENOMEM) before the refusal: the least room each refused
// flavour takes is printed, and an errno where something else than the refusal is said at it.
// Flavour 35, which the kernel's source does not have, is not asked.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize); // libproc.h, which the iOS SDK has not

static char buf[1 << 16];

static int anyones(int flavor) {
	return flavor == 11 || flavor == 13 || flavor == 17 || flavor == 20 || flavor == 30;
}

// ask prints the flavours refused (EPERM) of pid, of the first to the last, and what each that
// is anyone's to ask was answered: a size, or an errno.
static void ask(const char *who, int pid, int first, int last, int open) {
	printf("%s:", who);
	for (int flavor = first; flavor <= last; flavor++) {
		if (flavor == 16 || (anyones(flavor) && !open)) continue;
		errno = 0;
		int r = proc_pidinfo(pid, flavor, 0, buf, flavor == 11 ? 4096 : sizeof buf);
		if (r <= 0 && errno == EPERM) printf(" %d", flavor);
		else if (anyones(flavor)) printf(" (%d: %s)", flavor, r > 0 ? "answered" : errno ? "an error" : "0");
		else if (r <= 0 && errno) printf(" (%d: errno %d)", flavor, errno);
	}
	printf("\n");
	fflush(stdout);
}

// least prints, for each flavour of pid that is not anyone's, the least room it is not told is too
// little (ENOMEM), and what it is then told if that is not EPERM.
static void least(const char *who, int pid) {
	printf("%s, least room:", who);
	for (int flavor = 1; flavor <= 34; flavor++) {
		if (flavor == 16 || anyones(flavor)) continue;
		int low = 0, high = sizeof buf, e = 0;
		while (low < high) {
			int mid = (low + high) / 2;
			errno = 0;
			if (proc_pidinfo(pid, flavor, 0, buf, mid) <= 0 && errno == ENOMEM) low = mid + 1;
			else high = mid;
		}
		errno = 0;
		if (proc_pidinfo(pid, flavor, 0, buf, low) <= 0) e = errno;
		printf(e == EPERM ? " %d:%d" : " %d:%d(errno %d)", flavor, low, e);
	}
	printf("\n");
	fflush(stdout);
}

int main(void) {
	if (getuid() != 0) return 2;
	int ready[2], done[2];
	if (pipe(ready) || pipe(done)) return 3;
	pid_t root = getpid(), child = fork();
	if (child == 0) {
		if (setgid(-2) || setuid(-2)) _exit(4);
		ask("nobody of root's", root, 1, 34, 1);
		ask("nobody of launchd", 1, 1, 34, 1);
		ask("nobody of the kernel", 0, 1, 34, 0);
		least("nobody of root's", root);
		least("nobody of the kernel", 0);
		char c = 0;
		write(ready[1], &c, 1);
		read(done[0], &c, 1);
		_exit(0);
	}
	char c;
	if (read(ready[0], &c, 1) != 1) return 5;
	// Of the flavours answered here of any process: its descriptors, the full records, the
	// task's, where it is and its files, its file ports, its unique record, its kind of CPU.
	printf("root of nobody's:");
	const int flavors[] = {1, 2, 3, 4, 9, 13, 14, 17, 18, 19, 20, 30};
	for (unsigned i = 0; i < sizeof flavors / sizeof *flavors; i++) {
		errno = 0;
		int r = proc_pidinfo(child, flavors[i], 0, buf, sizeof buf);
		printf(" %d:%s", flavors[i], r > 0 ? "answered" : errno == EPERM ? "EPERM" : "other");
	}
	printf("\n");
	write(done[1], &c, 1);
	int status;
	waitpid(child, &status, 0);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 6;
}
