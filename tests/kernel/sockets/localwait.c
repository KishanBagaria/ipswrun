// UNIX stream receive has two distinct waits. A delayed writer closes
// its send side even when the receive did not consume the initial data.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

enum { waitStream = 0x200, nbio = 0x20000 };
enum { plain, control, boundary, eof, low, bare, late };

static void rights(int fd, int length) {
	int c[] = {CMSG_LEN(sizeof(int)), SOL_SOCKET, SCM_RIGHTS, STDERR_FILENO};
	struct iovec data = {"ab", length};
	struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
	if (sendmsg(fd, &msg, 0) != length) exit(1);
}

static void partial(int kind, int flags, int nonblock) {
	int fds[2], threshold = 4;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) exit(2);
	int r = fds[0], w = fds[1];
	if (nonblock && fcntl(r, F_SETFL, O_NONBLOCK)) exit(3);
	if (kind == low && setsockopt(r, SOL_SOCKET, SO_RCVLOWAT, &threshold, sizeof threshold)) exit(4);
	if (kind == control || kind == bare) rights(w, kind == bare ? 0 : 2);
	else if (write(w, "ab", 2) != 2) exit(5);
	if (kind == boundary) rights(w, 2);
	if (kind == eof && shutdown(w, SHUT_WR)) exit(6);
	pid_t child = 0;
	if (kind != eof && kind != boundary) {
		child = fork();
		if (child < 0) exit(7);
		if (child == 0) {
			usleep(25000);
			if (kind == late) rights(w, 2);
			else if (write(w, "cde", 3) != 3) _exit(1);
			if (shutdown(w, SHUT_WR)) _exit(1);
			_exit(0);
		}
	}
	char bytes[6] = {0};
	struct iovec into[] = {{bytes, 1}, {bytes + 1, 4}};
	int c[4] = {0};
	struct msghdr msg = {.msg_iov = into, .msg_iovlen = 2, .msg_control = c, .msg_controllen = sizeof c};
	int got = recvmsg(r, &msg, flags);
	if (got < 0) got = -errno;
	int installed = msg.msg_controllen == sizeof c && c[3] > 0;
	if (installed) close(c[3]);
	int status;
	if (child && (waitpid(child, &status, 0) != child || status)) exit(8);
	int queued = -1;
	socklen_t n = sizeof queued;
	if (getsockopt(r, SOL_SOCKET, SO_NREAD, &queued, &n)) exit(9);
	printf("%d %x nb%d got%d '%s' control%u fd%d left%d\n",
	    kind, flags, nonblock, got, bytes, msg.msg_controllen, installed, queued);
	close(r);
	close(w);
}

int main(void) {
	int modes[] = {0, MSG_DONTWAIT, nbio, 0};
	int waits[] = {MSG_WAITALL, waitStream};
	for (int k = plain; k <= late; k++)
		for (int i = 0; i < 2; i++)
			for (int j = 0; j < 4; j++)
				for (int peek = 0; peek < 2; peek++)
					partial(k, waits[i] | modes[j] | (peek ? MSG_PEEK : 0), j == 3);
	return 0;
}
