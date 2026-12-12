// Compare TCP_PEER_PID with our own pid on both sides of a local connection.
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static void peer(int fd, const char *stage) {
	pid_t pid = -1;
	socklen_t n = sizeof(pid);
	int r = getsockopt(fd, IPPROTO_TCP, 0x204, &pid, &n);
	printf("%s error %d size %u self %d\n", stage, r ? errno : 0, n, pid == getpid());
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
	close(c);
	char b;
	if (read(s, &b, 1) != 0) return 5;
	peer(s, "eof");
	close(s);
	close(l);
	return 0;
}
