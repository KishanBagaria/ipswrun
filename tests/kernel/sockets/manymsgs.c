// Several datagrams in one call (sendmsg_x, recvmsg_x) and the end of a connection that keeps
// its socket (disconnectx): what each says of UDP sockets on the machine's own address, of local
// sockets, of TCP, and of what is no socket. It prints the same natively on a Mac as under
// ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

struct msghdr_x {
	void *msg_name;
	socklen_t msg_namelen;
	struct iovec *msg_iov;
	int msg_iovlen;
	void *msg_control;
	socklen_t msg_controllen;
	int msg_flags;
	size_t msg_datalen;
};
ssize_t recvmsg_x(int s, const struct msghdr_x *msgp, u_int cnt, int flags);
ssize_t sendmsg_x(int s, const struct msghdr_x *msgp, u_int cnt, int flags);

static const char *said(long r) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 64, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 64, "%ld", r);
	return t;
}

static struct sockaddr_in here(int s) {
	struct sockaddr_in in = {.sin_len = sizeof in, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof in;
	bind(s, (struct sockaddr *)&in, sizeof in);
	getsockname(s, (struct sockaddr *)&in, &len);
	return in;
}

static struct msghdr_x msgs[8];
static struct iovec parts[8];
static char bytes[8][32];
static struct sockaddr_in from[8];

// fill makes n messages of one part each: to send, the words given; to receive, room for 31.
static void fill(int n, const char **words, int names) {
	memset(msgs, 0, sizeof msgs), memset(from, 0, sizeof from);
	for (int i = 0; i < n; i++) {
		memset(bytes[i], 0, 32);
		if (words)
			strcpy(bytes[i], words[i]);
		parts[i] = (struct iovec){bytes[i], words ? strlen(words[i]) : 31};
		msgs[i].msg_iov = &parts[i], msgs[i].msg_iovlen = 1;
		if (names)
			msgs[i].msg_name = &from[i], msgs[i].msg_namelen = sizeof from[i];
	}
}

// got says what n messages were left as after a receive.
static const char *got(int n) {
	static char text[4][512];
	static int next;
	char *t = text[next++ % 4];
	int at = 0;
	t[0] = 0;
	for (int i = 0; i < n; i++)
		at += snprintf(t + at, 512 - at, "%s\"%s\" length %zu marks %#x name %d%s", i ? ", " : "", bytes[i], msgs[i].msg_datalen, msgs[i].msg_flags, (int)msgs[i].msg_namelen,
		               from[i].sin_family ? " of the Internet" : "");
	return t;
}

static const char *words[] = {"one", "second", "the third", "4", "five five", "six", "seven", "eight"};

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	int file = open("/dev/null", O_RDWR);
	// UDP, the sender connected to the receiver.
	int to = socket(AF_INET, SOCK_DGRAM, 0), by = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in where = here(to), whence = here(by);
	(void)whence;
	printf("connect: %s\n", said(connect(by, (struct sockaddr *)&where, sizeof where)));
	fill(3, words, 0);
	printf("sendmsg_x of three by a connected UDP socket: %s; lengths after: %zu, %zu, %zu\n", said(sendmsg_x(by, msgs, 3, 0)), msgs[0].msg_datalen, msgs[1].msg_datalen, msgs[2].msg_datalen);
	fill(2, NULL, 0);
	printf("recvmsg_x of two: %s", said(recvmsg_x(to, msgs, 2, 0)));
	printf(": %s\n", got(2));
	fill(4, NULL, 1);
	printf("recvmsg_x of four with one left, with names: %s", said(recvmsg_x(to, msgs, 4, 0)));
	printf(": %s\n", got(2));
	fill(2, NULL, 0);
	printf("recvmsg_x with nothing there, not to wait: %s\n", said(recvmsg_x(to, msgs, 2, MSG_DONTWAIT)));
	fcntl(to, F_SETFL, O_NONBLOCK);
	printf("by a socket that does not wait: %s\n", said(recvmsg_x(to, msgs, 2, 0)));
	fcntl(to, F_SETFL, 0);

	// What is asked wrongly.
	fill(2, words, 0);
	printf("sendmsg_x: of none: %s; by no descriptor: %s; by a file: %s; with MSG_DONTWAIT: %s; with MSG_OOB: %s; with MSG_EOR: %s\n", said(sendmsg_x(by, msgs, 0, 0)), said(sendmsg_x(99, msgs, 1, 0)),
	       said(sendmsg_x(file, msgs, 1, 0)), said(sendmsg_x(by, msgs, 1, MSG_DONTWAIT)), said(sendmsg_x(by, msgs, 1, MSG_OOB)), said(sendmsg_x(by, msgs, 1, MSG_EOR)));
	msgs[0].msg_flags = 0x8, msgs[0].msg_datalen = 77;
	printf("sendmsg_x with marks and a length set: %s", said(sendmsg_x(by, msgs, 1, 0)));
	printf("; then marks %#x length %zu\n", msgs[0].msg_flags, msgs[0].msg_datalen);
	msgs[1].msg_iovlen = 0;
	printf("sendmsg_x with a second message of no parts: %s", said(sendmsg_x(by, msgs, 2, 0)));
	fill(1, words, 0);
	msgs[0].msg_iovlen = 0;
	printf("; with a first of none: %s; from nowhere: %s; with messages nowhere: %s\n", said(sendmsg_x(by, msgs, 1, 0)), said(sendmsg_x(by, (void *)8, 1, 0)), said(sendmsg_x(by, NULL, 1, 0)));
	fill(8, NULL, 0);
	printf("what all that sent, received eight at a time: %s", said(recvmsg_x(to, msgs, 8, 0)));
	printf(": %s\n", got(4));
	fill(2, NULL, 0);
	printf("recvmsg_x: of none: %s; of 1025: %s; by no descriptor: %s; by a file: %s; with MSG_PEEK: %s; with MSG_WAITALL: %s\n", said(recvmsg_x(to, msgs, 0, MSG_DONTWAIT)),
	       said(recvmsg_x(to, msgs, 1025, MSG_DONTWAIT)), said(recvmsg_x(99, msgs, 1, 0)), said(recvmsg_x(file, msgs, 1, 0)), said(recvmsg_x(to, msgs, 1, MSG_PEEK | MSG_DONTWAIT)),
	       said(recvmsg_x(to, msgs, 1, MSG_WAITALL | MSG_DONTWAIT)));

	// A datagram longer than its room, and marks set beforehand.
	fill(3, words, 0);
	sendmsg_x(by, msgs, 3, 0);
	fill(3, NULL, 0);
	parts[1].iov_len = 3;
	printf("recvmsg_x of three, the second with room for three bytes: %s", said(recvmsg_x(to, msgs, 3, 0)));
	printf(": %s\n", got(3));
	fill(3, words, 0);
	msgs[2].msg_iov = (void *)8;
	printf("sendmsg_x of three, the third's parts nowhere: %s\n", said(sendmsg_x(by, msgs, 3, 0)));
	fill(2, words, 0);
	sendmsg_x(by, msgs, 2, 0);
	fill(2, NULL, 0);
	msgs[0].msg_flags = 0x10, msgs[1].msg_datalen = 77;
	printf("recvmsg_x with marks set on the first and a length on the second: %s", said(recvmsg_x(to, msgs, 2, 0)));
	printf(": %s\n", got(2));

	// One that waits is given what comes.
	if (!fork()) {
		usleep(200000);
		fill(2, words + 4, 0);
		sendmsg_x(by, msgs, 2, 0);
		_exit(0);
	}
	fill(4, NULL, 0);
	printf("recvmsg_x that waits for what is sent later: %s", said(recvmsg_x(to, msgs, 4, 0)));
	printf(": \"%s\" length %zu\n", bytes[0], msgs[0].msg_datalen);
	usleep(400000);
	fill(4, NULL, 0);
	printf("and after: %s", said(recvmsg_x(to, msgs, 4, MSG_DONTWAIT)));
	printf(": %s\n", got(1));

	// UDP connected to nobody: to an address, and to none.
	int loose = socket(AF_INET, SOCK_DGRAM, 0);
	fill(2, words, 0);
	printf("sendmsg_x by a UDP socket connected to nobody: %s", said(sendmsg_x(loose, msgs, 2, 0)));
	msgs[0].msg_name = &where, msgs[0].msg_namelen = sizeof where, msgs[1].msg_name = &where, msgs[1].msg_namelen = sizeof where;
	printf("; to an address: %s", said(sendmsg_x(loose, msgs, 2, 0)));
	fill(4, NULL, 1);
	printf("; received: %s", said(recvmsg_x(to, msgs, 4, MSG_DONTWAIT)));
	printf(": %s\n", got(2));

	// Local sockets and TCP.
	int pair[2], stream[2];
	socketpair(AF_UNIX, SOCK_DGRAM, 0, pair), socketpair(AF_UNIX, SOCK_STREAM, 0, stream);
	fill(3, words, 0);
	printf("local datagram sockets: sendmsg_x of three: %s", said(sendmsg_x(pair[0], msgs, 3, 0)));
	fill(4, NULL, 0);
	printf("; recvmsg_x of four: %s", said(recvmsg_x(pair[1], msgs, 4, MSG_DONTWAIT)));
	printf(": %s\n", got(3));
	fill(3, words, 0);
	printf("local stream sockets: sendmsg_x of three: %s", said(sendmsg_x(stream[0], msgs, 3, 0)));
	char all[64] = {0};
	printf("; received: %s", said(recv(stream[1], all, 63, MSG_DONTWAIT)));
	printf(": \"%s\"\n", all);
	int waits = socket(AF_INET, SOCK_STREAM, 0), calls = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in served = here(waits);
	listen(waits, 1);
	connect(calls, (struct sockaddr *)&served, sizeof served);
	int answered = accept(waits, NULL, NULL);
	fill(3, words, 0);
	printf("TCP: sendmsg_x of three: %s", said(sendmsg_x(calls, msgs, 3, 0)));
	usleep(100000);
	memset(all, 0, sizeof all);
	printf("; received: %s", said(recv(answered, all, 63, MSG_DONTWAIT)));
	printf(": \"%s\"\n", all);

	// disconnectx.
	printf("disconnectx: of a connected UDP socket: %s, again: %s, then a send by it: %s; of one connected to nobody: %s\n", said(disconnectx(by, 0, 0)), said(disconnectx(by, 0, 0)),
	       said(send(by, "x", 1, 0)), said(disconnectx(loose, 0, 0)));
	printf("connected again: %s, a send: %s; of another association: %s; of another connection: %s; of all of them: %s\n", said(connect(by, (struct sockaddr *)&where, sizeof where)),
	       said(send(by, "x", 1, 0)), said(disconnectx(by, 1, 0)), said(disconnectx(by, 0, 5)), said(disconnectx(by, 0xffffffff, 0xffffffff)));
	printf("of local sockets: datagram %s, stream %s; of no descriptor: %s; of a file: %s\n", said(disconnectx(pair[0], 0, 0)), said(disconnectx(stream[0], 0, 0)), said(disconnectx(99, 0, 0)),
	       said(disconnectx(file, 0, 0)));
	return 0;
}
