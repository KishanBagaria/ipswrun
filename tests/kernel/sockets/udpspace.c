// UDP send space includes controls. Change the data, destination and
// control value during a wait to show which ones sendit already copied.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct msghdr_x {
	struct msghdr h;
	size_t len;
};
ssize_t sendmsg_x(int, const struct msghdr_x *, unsigned, int);

enum { immediate, timeout, resize, wake, shrink, shut, interrupt };
static const char *actions[] = {"nb", "timeout", "resize", "wake", "shrink", "shutdown", "interrupt"};
static int fd, flags, result;
static struct msghdr_x msg;
static _Atomic int started;
static volatile sig_atomic_t caught;
static void note(int sig) { caught = sig; }

static void set(int s, int level, int option, int value) {
	if (setsockopt(s, level, option, &value, sizeof value)) exit(1);
}

static void *sendone(void *arg) {
	started = 1;
	int n = arg ? sendmsg_x(fd, &msg, 1, flags) : sendmsg(fd, &msg.h, flags);
	result = n < 0 ? -errno : n;
	return NULL;
}

static void wait_for_send(pthread_t thread) {
	while (!started) usleep(1000);
	for (;;) {
		thread_basic_info_data_t info;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		if (thread_info(pthread_mach_thread_np(thread), THREAD_BASIC_INFO, (thread_info_t)&info, &count)) exit(2);
		if (info.run_state == TH_STATE_WAITING) {
			thread_extended_info_data_t more;
			count = THREAD_EXTENDED_INFO_COUNT;
			if (thread_info(pthread_mach_thread_np(thread), THREAD_EXTENDED_INFO, (thread_info_t)&more, &count)) exit(14);
			printf("waiting %d/%d %d/%d ", info.run_state, info.flags, more.pth_run_state, more.pth_flags);
			return;
		}
		usleep(1000);
	}
}

static void run(int six, int connected, int limit, int action, int how, int batch) {
	int family = six ? AF_INET6 : AF_INET;
	int r = socket(family, SOCK_DGRAM, 0);
	fd = socket(family, SOCK_DGRAM, 0);
	struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 b = {sizeof b, AF_INET6};
	b.sin6_addr = in6addr_loopback;
	void *addr = six ? (void *)&b : (void *)&a;
	socklen_t size = six ? sizeof b : sizeof a;
	if (bind(r, addr, size) || getsockname(r, addr, &size)) exit(3);
	if (connected && connect(fd, addr, size)) exit(4);
	set(r, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? 35 : IP_RECVTOS, 1);
	set(fd, SOL_SOCKET, SO_SNDBUF, limit);
	struct timeval tv = {0, action == resize || action == timeout ? 125000 : 900000};
	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv)) exit(5);
	if (action == immediate && fcntl(fd, F_SETFL, O_NONBLOCK)) exit(6);
	int control[] = {16, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? 36 : IP_TOS, 24};
	char bytes[] = "abc";
	struct iovec v[] = {{bytes, 1}, {bytes + 1, 2}};
	msg = (struct msghdr_x){{connected ? NULL : addr, connected ? 0 : size, v, 2, control, sizeof control, 0}, 0};
	flags = how;
	started = caught = 0;
	if (action == immediate || action == timeout) {
		sendone(batch ? &msg : NULL);
	} else {
		pthread_t thread;
		if (pthread_create(&thread, NULL, sendone, NULL)) exit(7);
		wait_for_send(thread);
		bytes[0] = 'Z';
		v[1].iov_len = 1;
		control[3] = 16;
		a.sin_port = b.sin6_port = 0;
		if (action == interrupt) {
			if (pthread_kill(thread, SIGUSR1)) exit(8);
		} else if (action == shut) {
			if (shutdown(fd, SHUT_WR)) exit(9);
		} else {
			set(fd, SOL_SOCKET, SO_SNDBUF, action == shrink ? 15 : 40);
			if (action != resize) set(fd, SOL_SOCKET, SO_SNDLOWAT, 1);
		}
		if (pthread_join(thread, NULL)) exit(10);
	}
	if (getsockname(fd, addr, &size)) exit(11);
	printf("%d %s %s %d %s flags%x = %d bound%d signal%d", six ? 6 : 4, connected ? "peer" : "to",
		batch ? "batch" : "one", limit, actions[action], flags, result, !!(six ? b.sin6_port : a.sin_port), caught);
	if (result >= 0) {
		struct pollfd p = {r, POLLIN, 0};
		char data[5] = {0};
		int c[32] = {0};
		struct iovec part = {data, sizeof data};
		struct msghdr h = {NULL, 0, &part, 1, c, sizeof c, 0};
		if (poll(&p, 1, 1000) != 1 || recvmsg(r, &h, 0) != 3) exit(12);
		printf(" %s %d/%d=%d", data, c[1], c[2], c[3]);
	}
	puts("");
	close(fd);
	close(r);
}

int main(void) {
	struct sigaction action = {.sa_handler = note};
	if (sigaction(SIGUSR1, &action, NULL) || sigaction(SIGPIPE, &action, NULL)) return 13;
	for (int six = 0; six < 2; six++) for (int c = 0; c < 2; c++) {
		for (int n = 15; n <= 19; n++) for (int batch = 0; batch <= 1; batch++)
			run(six, c, n, immediate, 0, batch);
		run(six, c, 18, timeout, 0, 0);
		run(six, c, 18, timeout, 0x20000, 0); // MSG_NBIO
		run(six, c, 18, resize, 0, 0);
		run(six, c, 18, wake, MSG_DONTWAIT, 0);
		run(six, c, 18, shrink, 0, 0);
		run(six, c, 18, interrupt, 0, 0);
		if (c) run(six, c, 18, shut, 0, 0);
	}
	return 0;
}
