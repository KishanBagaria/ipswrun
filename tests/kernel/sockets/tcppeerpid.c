// Compare TCP_PEER_PID with our own pid on both sides of a local connection.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/event.h>
#include <sys/uio.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static void peer(int fd, const char *stage) {
	pid_t pid = -1;
	socklen_t n = sizeof(pid);
	int r = getsockopt(fd, IPPROTO_TCP, 0x204, &pid, &n);
	printf("%s error %d size %u self %d\n", stage, r ? errno : 0, n, pid == getpid());
}

// Compare file bytes (pru_send) with headers and trailers (writev),
// and check whether a rejected kqueue watch changes the last owner.
enum operation { FILE_ONLY, HEADER, EMPTY_HEADER, TRAILER, VNODE };
static int from_child(int client, int server, enum operation op) {
	static const char *names[] = {"child file", "child header", "empty header", "trailer", "vnode"};
	char bytes[2];
	if (write(client, "x", 1) != 1 || read(server, bytes, 1) != 1) return 1;
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		if (op == VNODE) {
			int k = kqueue();
			struct kevent change;
			EV_SET(&change, client, EVFILT_VNODE, EV_ADD, NOTE_WRITE, 0, NULL);
			_exit(k < 0 || kevent(k, &change, 1, NULL, 0, NULL) != -1 || errno != EINVAL);
		}
		int file = open("/etc/hosts", O_RDONLY);
		struct iovec iov = {(void *)"x", op != EMPTY_HEADER};
		struct sf_hdtr hdtr = {0};
		if (op == TRAILER) {
			hdtr.trailers = &iov;
			hdtr.trl_cnt = 1;
		} else if (op != FILE_ONLY) {
			hdtr.headers = &iov;
			hdtr.hdr_cnt = 1;
		}
		off_t n = 1 + (op == HEADER);
		_exit(file < 0 || sendfile(file, client, 0, &n, op == FILE_ONLY ? NULL : &hdtr, 0)
		    || n != 1 + (op == HEADER || op == TRAILER));
	}
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
	int count = 1 + (op == HEADER || op == TRAILER);
	if (op != VNODE && recv(server, bytes, count, MSG_WAITALL) != count) return 1;
	peer(server, names[op]);
	return 0;
}

int main(void) {
	struct sockaddr_in a = {.sin_len = sizeof(a), .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof(a);
	int l = socket(AF_INET, SOCK_STREAM, 0);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (l < 0 || c < 0) return 1;
	peer(c, "fresh");
	if (bind(l, (void *)&a, n) || getsockname(l, (void *)&a, &n) || listen(l, 1)) return 2;
	peer(l, "listening");
	if (connect(c, (void *)&a, n)) return 3;
	// Let the server finish the handshake before checking the queued peer.
	usleep(50000);
	peer(c, "queued");
	int s = accept(l, NULL, NULL);
	if (s < 0) return 4;
	peer(c, "client");
	peer(s, "server");
	fflush(stdout);
	for (int op = FILE_ONLY; op <= VNODE; op++) if (from_child(c, s, op)) return 6 + op;
	close(c);
	char b;
	if (read(s, &b, 1) != 0) return 5;
	peer(s, "eof");
	close(s);
	close(l);
	return 0;
}
