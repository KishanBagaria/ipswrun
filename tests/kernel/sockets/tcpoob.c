// TCP urgent byte and mark. Report what each readiness API sees before
// and after reaching the mark, including peeks and inline urgent data.
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct msghdr_x {
	struct msghdr h;
	size_t len;
};
ssize_t recvmsg_x(int, const struct msghdr_x *, unsigned, int);

static int result(int n) { return n < 0 ? -errno : n; }

static int loop(int *sender, int *receiver) {
	int l = socket(AF_INET, SOCK_STREAM, 0);
	*sender = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof a;
	if (bind(l, (void *)&a, n) || getsockname(l, (void *)&a, &n) || listen(l, 1) ||
	    connect(*sender, (void *)&a, n) || (*receiver = accept(l, NULL, NULL)) < 0)
		return -1;
	close(l);
	return 0;
}

static void state(int fd) {
	int mark = -1, n = -1;
	ioctl(fd, SIOCATMARK, &mark);
	ioctl(fd, FIONREAD, &n);
	struct pollfd f = {fd, POLLIN|POLLPRI|POLLRDBAND, 0};
	poll(&f, 1, 0);
	fd_set set;
	FD_ZERO(&set);
	FD_SET(fd, &set);
	struct timeval now = {0};
	int ex = result(select(fd+1, NULL, NULL, &set, &now));
	printf(" mark %d n %d poll %#x except %d", mark, n, f.revents, ex);
	int kq = kqueue();
	struct timespec zero = {0};
	struct kevent change, event;
	EV_SET(&change, fd, EVFILT_EXCEPT, EV_ADD, NOTE_OOB, 0, NULL);
	int r = result(kevent(kq, &change, 1, &event, 1, &zero));
	printf(" event %d", r);
	if (r > 0) printf("/%#x/%lld", event.fflags, (long long)event.data);
	puts("");
	close(kq);
}

static void take(int fd, int flags) {
	char b[16] = {0};
	struct iovec v = {b, sizeof b-1};
	struct msghdr h = {.msg_iov = &v, .msg_iovlen = 1};
	int n = result(recvmsg(fd, &h, flags|MSG_DONTWAIT));
	printf("take %#x %d '%s' flags %#x", flags, n, b, h.msg_flags);
	state(fd);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int mode = 0; mode < 6; mode++) {
		int s,t;
		if (loop(&s,&t)) return 1;
		int in = mode == 3;
		socklen_t len = sizeof in;
		if (in && setsockopt(t, SOL_SOCKET, SO_OOBINLINE, &in, len)) return 1;
		if (getsockopt(t, SOL_SOCKET, SO_OOBINLINE, &in, &len)) return 1;
		char first;
		if (send(s, "z", 1, 0) != 1 || recv(t, &first, 1, 0) != 1) return 1;
		printf("mode %d inline %d", mode, in);
		int n = mode == 0 ? 1 : 3;
		printf(" sent %d", result(send(s, "ab!", n, MSG_OOB)));
		usleep(20000);
		state(t);
		if (mode == 4) {
			printf("second %d", result(send(s, "c?", 2, MSG_OOB)));
			usleep(20000);
			state(t);
		}
		printf("after %d", result(send(s, "xy", 2, 0)));
		usleep(20000);
		state(t);
		if (mode == 5) {
			char b[16] = {0};
			struct iovec v = {b, sizeof b-1};
			struct msghdr_x m = {{.msg_iov = &v, .msg_iovlen = 1}, 0};
			int r = result(recvmsg_x(t, &m, 1, MSG_DONTWAIT));
			printf("batch %d %zu '%s'", r, m.len, b);
			state(t);
			take(t, MSG_OOB);
			close(s); close(t);
			continue;
		}
		if (mode == 1) take(t, MSG_OOB);
		if (mode != 0) {
			take(t, MSG_PEEK);
			take(t, 0);
		}
		if (mode != 1) {
			take(t, MSG_OOB|MSG_PEEK);
			take(t, MSG_OOB);
		}
		take(t, 0);
		take(t, MSG_OOB);
		close(s); close(t);
	}
	return 0;
}
