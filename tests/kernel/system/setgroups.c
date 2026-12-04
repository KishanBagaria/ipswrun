// The groups root's process is in, set by setgroups and initgroups: what is then said of them,
// what is refused, and that a thread that has taken another's place (settid) sets its own and
// leaves the process's. Each case in a child, as none can be undone. Run as root.
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
#define NONE (~0u - 100)
static gid_t before[32]; static int nbefore;
static int list; // whether to say the groups even where they are those it began in, as root's are not the same everywhere
static void groups(const char *when) {
	gid_t g[32]; int n = getgroups(32, g);
	printf("%s: gid %d, effective %d, issetugid %d, ", when, (int)getgid(), (int)getegid(), issetugid());
	if (!list && n == nbefore && !memcmp(g, before, n * sizeof *g)) { printf("in the groups it began in\n"); return; }
	printf("in %d:", n);
	for (int i = 0; i < n; i++) printf(" %d", (int)g[i]);
	printf("\n");
}
static int init(int n, gid_t *g, uid_t u) { errno = 0; return syscall(SYS_initgroups, n, g, u); }
static int set(int n, gid_t *g) { errno = 0; return syscall(SYS_setgroups, n, g); }
static int st(uid_t u, gid_t g) { errno = 0; return syscall(SYS_settid, u, g); }
static void in_child(void (*f)(void)) { fflush(stdout); pid_t p = fork(); if (!p) { list = 1; f(); fflush(stdout); _exit(0); } int s; waitpid(p, &s, 0); }
static gid_t three[] = {24, 25, 26}, other[] = {25, 26}, twice[] = {24, 24, 25, 24}, many[17];
static void c1(void) { int r = init(3, three, 24); printf("initgroups (24, 25, 26) for 24: %d errno %d\n", r, errno); groups(" then");
	r = init(2, other, 24); printf(" again, (25, 26): %d errno %d\n", r, errno); groups(" then"); }
static void c2(void) { int r = init(0, 0, 0); printf("initgroups of none: %d errno %d\n", r, errno); groups(" then"); }
static void c3(void) { int r = set(3, three); printf("setgroups (24, 25, 26): %d errno %d\n", r, errno); groups(" then");
	r = set(0, 0); printf(" setgroups of none: %d errno %d\n", r, errno); groups(" then"); }
static void c4(void) { int r = init(4, twice, 24); printf("initgroups (24, 24, 25, 24): %d errno %d\n", r, errno); groups(" then"); }
static void c5(void) { int r = init(17, many, 0); printf("initgroups of 17: %d errno %d\n", r, errno);
	r = init(16, many, 0); printf(" of 16 zeros: %d errno %d\n", r, errno); groups(" then");
	r = init(2, (gid_t *)8, 0); printf(" from nowhere: %d errno %d\n", r, errno);
	r = set(17, many); printf(" setgroups of 17: %d errno %d\n", r, errno);
	r = set(2, (gid_t *)8); printf(" setgroups from nowhere: %d errno %d\n", r, errno); groups(" then"); }
static dispatch_semaphore_t go, done;
static void *older(void *x) { dispatch_semaphore_wait(go, DISPATCH_TIME_FOREVER); list = 0; groups(" a thread started before, meanwhile"); dispatch_semaphore_signal(done); return 0; }
static void *newer(void *x) { groups(" a thread it starts"); return 0; }
static void c6(void) {
	go = dispatch_semaphore_create(0); done = dispatch_semaphore_create(0);
	pthread_t o, n; pthread_create(&o, 0, older, 0);
	int r = st(24, 24); printf("a thread that took (24, 24): %d errno %d\n", r, errno); groups(" is");
	r = init(3, three, 24); printf(" initgroups (24, 25, 26) for 24: %d errno %d\n", r, errno); groups(" then");
	dispatch_semaphore_signal(go); dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER); list = 1;
	pthread_create(&n, 0, newer, 0); pthread_join(n, 0);
	r = set(2, other); printf(" setgroups (25, 26): %d errno %d\n", r, errno); groups(" then");
	r = st(NONE, NONE); printf(" back: %d errno %d\n", r, errno); list = 0; groups(" then"); list = 1;
	r = st(24, 24); printf(" taking it again: %d errno %d\n", r, errno); groups(" then");
	r = st(NONE, NONE); }
int main(void) {
	nbefore = getgroups(32, before);
	groups("at first");
	in_child(c1); in_child(c2); in_child(c3); in_child(c4); in_child(c5); in_child(c6);
	groups("at last");
	return 0;
}
