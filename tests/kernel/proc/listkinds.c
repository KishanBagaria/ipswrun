// Ask proc_listpids about a private terminal before and after taking it as
// the session's controlling terminal, and about a process with no kdebug filter.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int proc_listpids(uint32_t, uint32_t, void *, int);
enum { PROC_TTY_ONLY = 3, PROC_KDBG_ONLY = 7 };

static int includes_self(uint32_t kind, uint32_t of) {
	pid_t list[16384];
	errno = 0;
	int bytes = proc_listpids(kind, of, list, sizeof list);
	if (bytes < 0 || (bytes == 0 && errno))
		return -1;
	for (int i = 0; i < bytes / (int)sizeof *list; i++)
		if (list[i] == getpid())
			return 1;
	return 0;
}

static void sizes(uint32_t kind, uint32_t of) {
	pid_t pid;
	int room = proc_listpids(kind, of, NULL, 0);
	errno = 0;
	int bytes = proc_listpids(kind, of, &pid, sizeof pid - 1);
	printf("kind %u estimates room %d, short buffer returns %d with ENOMEM %d\n",
	    kind, room > 0 && room % sizeof pid == 0, bytes, errno == ENOMEM);
}

static int check(int master) {
	if (setsid() < 0)
		return 1;
	int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
	struct stat st;
	if (slave < 0 || fstat(slave, &st) < 0)
		return 2;
	uint32_t dev = st.st_rdev;
	printf("on opening without control %d\n", includes_self(PROC_TTY_ONLY, dev));
	if (ioctl(slave, TIOCSCTTY, 0) < 0)
		return 3;
	printf("after taking control %d, other device %d\n",
	    includes_self(PROC_TTY_ONLY, dev), includes_self(PROC_TTY_ONLY, dev ^ 1));
	pid_t list[2] = {0, -1};
	int bytes = proc_listpids(PROC_TTY_ONLY, dev, list, sizeof list - 1);
	printf("terminal bytes %d, self %d, next untouched %d\n", bytes, list[0] == getpid(), list[1] == -1);
	printf("kdebug includes self %d, with own pid as argument %d\n",
	    includes_self(PROC_KDBG_ONLY, 0), includes_self(PROC_KDBG_ONLY, getpid()));
	sizes(PROC_TTY_ONLY, dev);
	sizes(PROC_KDBG_ONLY, 0);
	return 0;
}

int main(void) {
	int master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) < 0 || unlockpt(master) < 0)
		return 4;
	pid_t child = fork();
	if (child == 0)
		return check(master);
	int status;
	if (child < 0 || waitpid(child, &status, 0) < 0 || !WIFEXITED(status))
		return 5;
	return WEXITSTATUS(status);
}
