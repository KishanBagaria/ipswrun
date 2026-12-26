// select holds its fileprocs while it sleeps. poll registers one-shot
// knotes instead. Both keep the caller's original descriptors privately.
#include "socketinfo.h"
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/wait.h>

enum { reading, excepting, precise, polling };
enum { active, idle, replace, same, ready, timeout, protect, interrupted };
static int method, change, first[2], other[2], answer;
static _Atomic int started;
static fd_set *asked;
static struct pollfd entries[2];

static void handle(int sig) {}

static void *worker(void *arg) {
	struct timeval tv = {0, change == timeout ? 75000 : 800000};
	struct timespec ts = {0, tv.tv_usec * 1000};
	int n = (first[0] > other[0] ? first[0] : other[0]) + 1;
	int r;
	started = 1;
	switch (method) {
	case reading: r = select(n, asked, NULL, NULL, &tv); break;
	case excepting: r = select(n, NULL, NULL, asked, &tv); break;
	case precise: r = pselect(n, asked, NULL, NULL, &ts, NULL); break;
	default: r = poll(entries, 2, tv.tv_usec / 1000); break;
	}
	answer = r < 0 ? -errno : r;
	return NULL;
}

static void blocked(pthread_t t) {
	for (int i = 0; i < 500; i++) {
		usleep(1000);
		if (!started) continue;
		thread_basic_info_data_t info;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		if (thread_info(pthread_mach_thread_np(t), THREAD_BASIC_INFO, (thread_info_t)&info, &count)) exit(2);
		if (info.run_state == TH_STATE_WAITING) return;
	}
	exit(3);
}

static int bits(void) {
	return !!FD_ISSET(first[0], asked) + 2 * !!FD_ISSET(other[0], asked);
}

static void test(int kind, int call, int how) {
	if (kind ? socketpair(AF_UNIX, kind, 0, first) : pipe(first)) exit(4);
	if (pipe(other)) exit(5);
	int alias = dup(first[0]);
	if (alias < 0) exit(6);
	method = call;
	change = how;
	FD_ZERO(asked);
	FD_SET(first[0], asked);
	FD_SET(other[0], asked);
	entries[0] = (struct pollfd){first[0], POLLIN, 0x1234};
	entries[1] = (struct pollfd){other[0], POLLIN, 0x1234};
	started = 0;
	pthread_t thread;
	if (pthread_create(&thread, NULL, worker, NULL)) exit(7);
	blocked(thread);
	int before = bits();
	switch (how) {
	case active: if (close(first[0])) exit(8); break;
	case idle: if (close(alias)) exit(9); break;
	case replace: if (dup2(other[0], first[0]) < 0) exit(10); break;
	case same: if (dup2(alias, first[0]) < 0) exit(11); break;
	case protect: if (mprotect(asked, getpagesize(), PROT_READ)) exit(12); break;
	case interrupted: if (pthread_kill(thread, SIGUSR1)) exit(13); break;
	}
	if (how != timeout && how != interrupted && (call == polling || how == ready || how == idle || how == protect)) {
		if (write(other[1], "x", 1) != 1) exit(14);
	}
	if (pthread_join(thread, NULL)) exit(15);
	if (how == protect && mprotect(asked, getpagesize(), PROT_READ | PROT_WRITE)) exit(16);
	printf("type %d call %d change %d -> %d", kind, call, how, answer);
	if (call == polling) printf(" events %x/%x", entries[0].revents, entries[1].revents);
	else printf(" sets %d/%d", before, bits());
	if (kind) printf(" drain %d", !!(get(3, how == idle ? first[0] : alias).state & 0x4000));
	puts("");
	if (how != idle) close(alias);
	if (how != active) close(first[0]);
	close(first[1]);
	close(other[0]);
	close(other[1]);
}

static void mask(int n, int fd) {
	fd_set s;
	FD_ZERO(&s);
	FD_SET(fd, &s);
	struct timeval tv = {0, 0};
	int r = select(n, &s, NULL, NULL, &tv);
	printf("nfds %d bit %d -> %d kept %d\n", n, fd, r < 0 ? -errno : r, !!FD_ISSET(fd, &s));
}

static void times(int fd, long sec, long part) {
	struct timeval tv = {sec, (int)part};
	struct timespec ts = {sec, part};
	fd_set s;
	FD_ZERO(&s);
	FD_SET(fd, &s);
	int r = select(fd + 1, &s, NULL, NULL, &tv);
	printf("time %ld/%ld -> %d", sec, part, r < 0 ? -errno : r);
	FD_SET(fd, &s);
	r = pselect(fd + 1, &s, NULL, NULL, &ts, NULL);
	printf("/%d\n", r < 0 ? -errno : r);
}

// fork compacts the table to the descriptors still open, independent
// of how many shared cache files dyld opened during startup.
static int limits(void) {
	mask(-1, 4);
	mask(0, 4);
	mask(4, 4);
	mask(5, 4);
	mask(32, 31);
	mask(65, 64);
	int p[2];
	if (pipe(p) || write(p[1], "x", 1) != 1) return 18;
	if (dup2(p[0], 69) < 0) return 19;
	mask(32, 31);
	mask(65, 64);
	mask(70, 69);
	mask(69, 69);
	times(p[0], -1, 0);
	times(p[0], 0, -1);
	times(p[0], 0, 999999);
	times(p[0], 0, 1000000);
	times(p[0], 0, 1000000000);
	times(p[0], 0, 1000000001);
	times(p[0], 100000000, 0);
	times(p[0], 100000001, 0);
	times(p[0], 2147483647, 0);
	times(p[0], 2147483648L, 0);
	return 0;
}

int main(void) {
	alarm(30);
	pid_t pid = fork();
	if (!pid) return limits();
	int status;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || status) return 20;
	struct sigaction sa = {.sa_handler = handle};
	if (sigaction(SIGUSR1, &sa, NULL)) return 1;
	asked = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (asked == MAP_FAILED) return 17;
	for (int kind = 0; kind <= SOCK_DGRAM; kind++) {
		for (int call = reading; call <= polling; call++) {
			test(kind, call, active);
			test(kind, call, replace);
			if (call == excepting) continue;
			test(kind, call, same);
			test(kind, call, idle);
		}
	}
	for (int call = reading; call <= polling; call++) {
		if (call == excepting) continue;
		test(SOCK_STREAM, call, ready);
		test(SOCK_STREAM, call, timeout);
		test(SOCK_STREAM, call, interrupted);
		if (call != polling) test(SOCK_STREAM, call, protect);
	}
	return 0;
}
