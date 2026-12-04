// A thread of root's taking another user's place for what it asks of the kernel (settid, which
// libpthread calls pthread_setugid_np) and going back: whom it then is, whom the threads it
// starts, those there before and the work it gives a queue are, what is refused, and whose a
// file it makes is. Run as root.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#define NONE (~0u - 100)
static void who(const char *when) {
	gid_t g[32]; uid_t tu = 9999; gid_t tg = 9999;
	errno = 0; int t = syscall(SYS_gettid, &tu, &tg); int te = errno;
	int n = getgroups(32, g);
	printf("%s: uid %d, effective %d, gid %d, effective %d, issetugid %d, gettid %d errno %d (%d, %d), in", when, getuid(), geteuid(), getgid(), getegid(), issetugid(), t, te, (int)tu, (int)tg);
	if (t == 0 && n == 1) printf(" one group, %d", (int)g[0]);
	else if (t == 0) printf(" %d groups", n);
	else printf(" its own groups");
	printf("\n");
}
#include <dispatch/dispatch.h>
static dispatch_semaphore_t go, done;
static void *other(void *x) { who("a thread started by it meanwhile"); return 0; }
static void *older(void *x) { dispatch_semaphore_wait(go, DISPATCH_TIME_FOREVER); who("a thread started before, meanwhile"); dispatch_semaphore_signal(done); return 0; }
static int st(uid_t u, gid_t g) { errno = 0; return syscall(SYS_settid, u, g); }
int main(void) {
	char f[256]; struct stat s;
	snprintf(f, sizeof f, "/tmp/tid.%d", getpid());
	go = dispatch_semaphore_create(0); done = dispatch_semaphore_create(0);
	pthread_t o; pthread_create(&o, 0, older, 0);
	who("at first");
	int r = st(NONE, NONE); printf("back to its own with none taken: %d errno %d\n", r, errno);
	r = st(24, 24); printf("taking (24, 24): %d errno %d\n", r, errno);
	who("then");
	pthread_t t; pthread_create(&t, 0, other, 0); pthread_join(t, 0);
	dispatch_semaphore_signal(go); dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
	dispatch_async(dispatch_get_global_queue(0, 0), ^{ who("work it gave to a queue, meanwhile"); dispatch_semaphore_signal(done); });
	dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
	r = st(25, 25); printf("taking another over it: %d errno %d\n", r, errno);
	r = st(24, 24); printf("the same again: %d errno %d\n", r, errno);
	errno = 0; int fd = open("/etc/master.passwd", O_RDONLY); printf("root's file read: %d errno %d\n", fd < 0 ? -1 : 0, errno); if (fd >= 0) close(fd);
	errno = 0; r = access("/etc/master.passwd", R_OK); printf("asked whether it may be: %d errno %d\n", r, errno);
	errno = 0; fd = open(f, O_CREAT | O_WRONLY, 0644); printf("a file made: %d errno %d", fd < 0 ? -1 : 0, errno);
	if (fd >= 0) { fstat(fd, &s); printf(", its owner %d", (int)s.st_uid); close(fd); }
	printf("\n");
	errno = 0; r = chown(f, 0, 0); printf("given to root: %d errno %d\n", r, errno);
	r = st(NONE, NONE); printf("back to its own: %d errno %d\n", r, errno);
	who("then");
	r = st(NONE, NONE); printf("back again: %d errno %d\n", r, errno);
	r = st(24, NONE); printf("taking a user and no group: %d errno %d\n", r, errno);
	who("then");
	r = st(NONE, 24); printf("back, with a group named: %d errno %d\n", r, errno);
	r = st(0, 0); printf("taking root's own: %d errno %d\n", r, errno);
	who("then");
	r = st(NONE, NONE); printf("back: %d errno %d\n", r, errno);
	unlink(f);
	r = st(24, 24); printf("taking (24, 24) once more: %d errno %d\n", r, errno);
	uid_t u8[2] = {7777, 8888};
	errno = 0; r = syscall(SYS_gettid, &u8[0], &u8[1]); printf("asked whose into two numbers side by side: %d errno %d (%d, %d)\n", r, errno, (int)u8[0], (int)u8[1]);
	r = st(NONE, NONE); printf("back: %d errno %d\n", r, errno);
	return 0;
}
