// TCP between sockets of the machine itself (127.0.0.1): one is bound, listens and accepts,
// another connects, and they talk, within a process and between two. It says what each call
// answers and what the ends are named, and never a port's number, which is the kernel's to
// choose. It prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 48, "%s", r < 0 ? strerror(errno) : "done");
	return t;
}

static struct sockaddr_in here(int port) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	return a;
}

// named says an address: its length and family, where it is, and whether it has a port.
static const char *named(struct sockaddr_in *a, socklen_t len) {
	static char text[4][96];
	static int next;
	char *t = text[next++ % 4];
	snprintf(t, 96, "%u bytes, of length %d and family %d, at %s, with a port %d", len, a->sin_len, a->sin_family, inet_ntoa(a->sin_addr), a->sin_port != 0);
	return t;
}

static int port_of(int s) {
	struct sockaddr_in a = {0};
	socklen_t len = sizeof a;
	getsockname(s, (struct sockaddr *)&a, &len);
	return ntohs(a.sin_port);
}


// num says what a call answered: its number, or what went wrong.
static const char *num(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

// polled says what poll answers of a socket asked about everything, at once.
static const char *polled(int s) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI, 0};
	int r = poll(&p, 1, 0);
	snprintf(t, 48, "%d%s%s%s%s%s", r, p.revents & POLLIN ? " in" : "", p.revents & POLLOUT ? " out" : "", p.revents & POLLPRI ? " pri" : "", p.revents & POLLHUP ? " hangup" : "", p.revents & (POLLERR | POLLNVAL) ? " wrong" : "");
	return t;
}

// arrived waits until something has come to a socket: what was sent to it, or the end.
static void arrived(int s) {
	struct pollfd p = {s, POLLIN, 0};
	poll(&p, 1, 5000);
}

// dropped waits until a socket's connection is no more, which is when it no longer says whom
// it is connected to.
static void dropped(int s) {
	for (int i = 0; i < 5000; i++) {
		struct sockaddr_in a;
		socklen_t len = sizeof a;
		if (getpeername(s, (struct sockaddr *)&a, &len))
			return;
		usleep(1000);
	}
}

static int wrong(int s) {
	int e = -1;
	socklen_t len = sizeof e;
	if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len))
		return -1;
	return e;
}

static int option(int s, int which) {
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(s, SOL_SOCKET, which, &v, &len))
		return -1;
	return v;
}

// A listener for what follows, the port it has, and a connection made through it: the end
// that connected and the end that was accepted.
static int waiting, at, near, served;

static void connection(void) {
	struct sockaddr_in a = here(at);
	near = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(near, (struct sockaddr *)&a, sizeof a) || (served = accept(waiting, NULL, NULL)) < 0) {
		perror("connection");
		_exit(9);
	}
}

static const char *peer(int s) {
	struct sockaddr_in a;
	socklen_t len = sizeof a;
	return said(getpeername(s, (struct sockaddr *)&a, &len));
}

// seen is what one of a kqueue's filters says of a socket, asked afresh.
static const char *seen(int s, int filter) {
	static char text[4][64];
	static int next;
	char *t = text[next++ % 4];
	struct kevent k, o;
	struct timespec none = {0, 0};
	int kq = kqueue();
	EV_SET(&k, s, filter, EV_ADD, 0, 0, 0);
	memset(&o, 0, sizeof o);
	int r = kevent(kq, &k, 1, &o, 1, &none);
	close(kq);
	if (r == 1)
		snprintf(t, 64, "%ld%s, with %x", (long)o.data, o.flags & EV_EOF ? " and the end" : "", o.fflags);
	else
		snprintf(t, 64, "nothing");
	return t;
}

// news is how many events a kqueue has, waiting for one for as long as it is told to, and
// whether the first is the end.
static const char *news(int kq, int wait) {
	static char text[4][32];
	static int next;
	char *t = text[next++ % 4];
	struct kevent o[2];
	struct timespec limit = {wait, 0};
	int r = kevent(kq, NULL, 0, o, 2, &limit);
	snprintf(t, 32, "%d%s", r, r > 0 && o[0].flags & EV_EOF ? " and the end" : "");
	return t;
}

// more is what a connection does when an end of it is closed, sends no more or is reset, what
// a socket whose connection was refused is, and what ports stay taken.
static void more(void) {
	char buf[64];
	struct sockaddr_in a;
	struct stat st;
	int v, one = 1;
	signal(SIGPIPE, SIG_IGN);
	waiting = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	if (bind(waiting, (struct sockaddr *)&a, sizeof a) || listen(waiting, 16)) {
		perror("listener");
		_exit(9);
	}
	at = port_of(waiting);

	connection();
	close(served);
	arrived(near);
	printf("the other end closed: poll %s; whom it is connected to: %s; a read: %s", polled(near), peer(near), num(read(near, buf, sizeof buf)));
	printf("; set to send at once: %s; to receive no more: %s", said(setsockopt(near, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)), said(shutdown(near, SHUT_RDWR)));
	printf("; a write: %s", num(write(near, "x", 1)));
	dropped(near);
	printf("; poll %s; another: %s; a read: %s; again: %s; its error: %d", polled(near), num(write(near, "x", 1)), num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), wrong(near));
	printf("; whom it is connected to: %s; its name has a port still: %d\n", peer(near), port_of(near) != 0);
	close(near);

	connection();
	close(served);
	arrived(near);
	printf("the other end closed, and this one says it sends no more: %s; again: %s; whom it is connected to: %s\n", said(shutdown(near, SHUT_WR)), said(shutdown(near, SHUT_WR)), peer(near));
	close(near);

	connection();
	write(near, "hello", 5);
	arrived(served);
	write(served, "abc", 3);
	arrived(near);
	close(served);
	dropped(near);
	v = -1;
	ioctl(near, FIONREAD, &v);
	printf("the other end closed with something unread: poll %s; %d wait; a read: %s; again: %s; again: %s; a write: %s\n", polled(near), v, num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), num(write(near, "x", 1)));
	close(near);
	connection();
	write(near, "x", 1);
	arrived(served);
	close(served);
	dropped(near);
	printf("and with its error asked for first: %d; again: %d; a read: %s\n", wrong(near), wrong(near), num(read(near, buf, sizeof buf)));
	close(near);

	connection();
	printf("an end says it sends no more: %s; again: %s; a write: %s; poll %s", said(shutdown(near, SHUT_WR)), said(shutdown(near, SHUT_WR)), num(write(near, "x", 1)), polled(near));
	arrived(served);
	printf("; the other: poll %s; a read: %s; to receive no more: %s; it writes: %s", polled(served), num(read(served, buf, sizeof buf)), said(shutdown(served, SHUT_RD)), num(write(served, "y", 1)));
	arrived(near);
	printf(", read as: %s\n", num(read(near, buf, sizeof buf)));
	close(near), close(served);

	// A process that writes twice to an end whose other is closed is ended by the second
	// write, unless the socket was told to make no signal.
	for (int quiet = 0; quiet < 2; quiet++) {
		connection();
		close(served);
		arrived(near);
		pid_t child = fork();
		if (!child) {
			signal(SIGPIPE, SIG_DFL);
			if (quiet && setsockopt(near, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one))
				_exit(8);
			if (write(near, "x", 1) != 1)
				_exit(7);
			dropped(near);
			_exit(write(near, "x", 1) < 0 && errno == EPIPE ? 40 : 6);
		}
		int status;
		waitpid(child, &status, 0);
		if (quiet)
			printf("; told to make no signal, it ends with %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status));
		else
			printf("a process that writes twice to an end whose other is closed ends by the signal %d", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
		close(near);
	}

	int fresh = socket(AF_INET, SOCK_STREAM, 0);
	printf("a socket connected to nobody: a read: %s; a write: %s; poll %s; to send no more: %s; a kqueue: %s to read, %s to write", num(read(fresh, buf, sizeof buf)), num(write(fresh, "x", 1)), polled(fresh), said(shutdown(fresh, SHUT_WR)), seen(fresh, EVFILT_READ), seen(fresh, EVFILT_WRITE));
	printf("; one that listens: a read: %s; a write: %s; poll %s; to send no more: %s\n", num(read(waiting, buf, sizeof buf)), num(write(waiting, "x", 1)), polled(waiting), said(shutdown(waiting, SHUT_WR)));

	int gone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(gone, (struct sockaddr *)&a, sizeof a);
	int nowhere = port_of(gone);
	close(gone);
	int refused = socket(AF_INET, SOCK_STREAM, 0);
	a = here(nowhere);
	printf("a connection refused: %s; its error: %d; poll %s; a read: %s; a write: %s; without the signal: %s", said(connect(refused, (struct sockaddr *)&a, sizeof a)), wrong(refused), polled(refused), num(read(refused, buf, sizeof buf)), num(write(refused, "x", 1)), num(send(refused, "x", 1, MSG_NOSIGNAL)));
	a = here(at);
	printf("; whom it is connected to: %s; its name has a port: %d; connected again, to one that listens: %s; it listens: %s", peer(refused), port_of(refused) != 0, said(connect(refused, (struct sockaddr *)&a, sizeof a)), said(listen(refused, 1)));
	printf("; a kqueue: %s to read, %s to write\n", seen(refused, EVFILT_READ), seen(refused, EVFILT_WRITE));
	close(refused);

	int hasty = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(hasty, F_SETFL, O_NONBLOCK);
	a = here(at);
	printf("one that does not wait connects: %s", said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	struct pollfd out = {hasty, POLLOUT, 0};
	poll(&out, 1, 5000);
	printf("; poll %s; its error: %d; again: %s", polled(hasty), wrong(hasty), said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	close(accept(waiting, NULL, NULL));
	close(hasty);
	hasty = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(hasty, F_SETFL, O_NONBLOCK);
	a = here(nowhere);
	printf("; to nothing: %s", said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	arrived(hasty);
	printf("; poll %s; its error: %d; again: %d", polled(hasty), wrong(hasty), wrong(hasty));
	fcntl(waiting, F_SETFL, O_NONBLOCK);
	printf("; an accept that does not wait, with nobody there: %s\n", said(accept(waiting, NULL, NULL)));
	fcntl(waiting, F_SETFL, 0);
	close(hasty);

	int s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	printf("connected to the port 0: %s", said(connect(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0), a.sin_family = 0;
	printf("; bound to an address of no family: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0), a.sin_len = 0;
	printf("; that says it has no length: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	printf("; of 8 bytes: %s", said(bind(s, (struct sockaddr *)&a, 8)));
	char wide[32] = {0};
	memcpy(wide, &a, sizeof a);
	printf("; of 32: %s", said(bind(s, (struct sockaddr *)wide, sizeof wide)));
	a = here(at), a.sin_family = 0;
	printf("; connected to one of no family: %s", said(connect(s, (struct sockaddr *)&a, sizeof a)));
	close(accept(waiting, NULL, NULL));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	printf("; to one of 8 bytes: %s\n", said(connect(s, (struct sockaddr *)&a, 8)));
	close(s);

	// Which ports stay taken.
	int lone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lone, (struct sockaddr *)&a, sizeof a);
	listen(lone, 4);
	int its = port_of(lone);
	close(lone);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(its);
	printf("bound to the port of one that listened, had nobody and is closed: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s);
	lone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lone, (struct sockaddr *)&a, sizeof a);
	listen(lone, 4);
	its = port_of(lone);
	int from = socket(AF_INET, SOCK_STREAM, 0), mine = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(from, (struct sockaddr *)&a, sizeof a);
	int chosen = port_of(from);
	a = here(its);
	printf("; one with a port of its own connects: %s, and keeps it: %d", said(connect(from, (struct sockaddr *)&a, sizeof a)), port_of(from) == chosen);
	int taken = accept(lone, NULL, NULL);
	close(lone);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(its);
	printf("; to the port of one that is closed while an end it accepted is open: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	a = here(chosen);
	printf("; to that of the end that connected: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(taken);
	arrived(from);
	close(from);
	a = here(its);
	printf("; once both are closed, the accepted one first, to its port: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	printf("; one told the address may be used again: %s, %s\n", said(setsockopt(mine, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)), said(bind(mine, (struct sockaddr *)&a, sizeof a)));
	close(s), close(mine);

	int unnamed = socket(AF_INET, SOCK_STREAM, 0);
	listen(unnamed, 4);
	socklen_t len = sizeof a;
	memset(&a, 0x55, sizeof a);
	getsockname(unnamed, (struct sockaddr *)&a, &len);
	printf("one that listens with no name of its own is named: %s", named(&a, len));
	s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in to = here(port_of(unnamed));
	connect(s, (struct sockaddr *)&to, sizeof to);
	int end = accept(unnamed, NULL, NULL);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getsockname(end, (struct sockaddr *)&a, &len);
	printf("; the end it accepts: %s", named(&a, len));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getpeername(s, (struct sockaddr *)&a, &len);
	printf("; whom the other is connected to: %s\n", named(&a, len));
	close(s), close(end), close(unnamed);

	connection();
	fstat(near, &st);
	v = -1;
	printf("a connected socket is: mode %o, %lld long, of device %d and number %llu, with blocks of %d; it holds %d to send and %d to receive, wants room for %d and takes %d; at a mark: %s %d", st.st_mode, (long long)st.st_size, (int)st.st_dev, (unsigned long long)st.st_ino, (int)st.st_blksize, option(near, SO_SNDBUF), option(near, SO_RCVBUF), option(near, SO_SNDLOWAT), option(near, SO_RCVLOWAT), said(ioctl(near, SIOCATMARK, &v)), v);
	write(served, "hello", 5);
	arrived(near);
	fstat(near, &st);
	v = -1;
	ioctl(near, FIONREAD, &v);
	printf("; with 5 to read: %lld long, %d and %d wait", (long long)st.st_size, v, option(near, SO_NREAD));
	close(served);
	arrived(near);
	fstat(near, &st);
	printf("; the other closed: mode %o", st.st_mode);
	fstat(waiting, &st);
	printf("; one that listens: mode %o, with blocks of %d, holding %d and %d", st.st_mode, (int)st.st_blksize, option(waiting, SO_SNDBUF), option(waiting, SO_RCVBUF));
	fstat(fresh, &st);
	printf("; one connected to nobody: mode %o, with blocks of %d, holding %d and %d\n", st.st_mode, (int)st.st_blksize, option(fresh, SO_SNDBUF), option(fresh, SO_RCVBUF));
	close(near), close(fresh);

	connection();
	printf("a kqueue says of a connected socket: %s to write", seen(near, EVFILT_WRITE));
	write(served, "abc", 3);
	shutdown(served, SHUT_WR);
	arrived(near);
	read(near, buf, 1);
	arrived(near);
	printf("; the other having written 3, of which 1 is read, and sending no more: %s to read, %s to write", seen(near, EVFILT_READ), seen(near, EVFILT_WRITE));
	close(served);
	printf("; and closed: %s to read, %s to write; of one that listens with nobody waiting: %s", seen(near, EVFILT_READ), seen(near, EVFILT_WRITE), seen(waiting, EVFILT_READ));
	close(near);
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	arrived(waiting);
	printf("; with one: %s\n", seen(waiting, EVFILT_READ));
	served = accept(waiting, NULL, NULL);

	// A descriptor sent beside a byte goes nowhere.
	char beside[CMSG_SPACE(sizeof(int))], room[64];
	memset(beside, 0, sizeof beside);
	struct iovec piece = {"x", 1}, into = {buf, 8};
	struct msghdr sent = {.msg_iov = &piece, .msg_iovlen = 1, .msg_control = beside, .msg_controllen = sizeof beside};
	struct msghdr got = {.msg_iov = &into, .msg_iovlen = 1, .msg_control = room, .msg_controllen = sizeof room};
	struct cmsghdr *h = CMSG_FIRSTHDR(&sent);
	h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &one, sizeof one);
	printf("a byte sent with a descriptor beside it: %s", num(sendmsg(near, &sent, 0)));
	arrived(served);
	long r = recvmsg(served, &got, 0);
	printf("; received: %s, with %d beside it, marked %x; a send of nothing: %s\n", num(r), (int)got.msg_controllen, got.msg_flags, num(send(near, "", 0, 0)));

	// More than fits: a write that does not wait takes what the two ends hold, and can be
	// written again once the other has read it.
	static char big[65536];
	printf("a write of 65536 with nobody reading: %s", num(write(near, big, sizeof big)));
	long back = 0;
	while (back < (long)sizeof big && (r = read(served, big, sizeof big)) > 0)
		back += r;
	printf(", read back: %ld", back);
	fcntl(near, F_SETFL, O_NONBLOCK);
	long total = 0;
	for (int quiet = 0; quiet < 50;) { // until nothing more has gone in for a while
		if ((r = write(near, big, sizeof big)) > 0)
			total += r, quiet = 0;
		else
			usleep(2000), quiet++;
	}
	printf("; one that does not wait takes more than it says it holds: %d, and then: %s; poll %s", total > option(near, SO_SNDBUF), num(write(near, big, sizeof big)), polled(near));
	back = 0;
	while (back < total && (r = read(served, big, sizeof big)) > 0)
		back += r;
	out.fd = near;
	poll(&out, 1, 5000);
	printf("; the other having read all of it: %d; poll %s\n", back == total, polled(near));
	close(near), close(served);

	// What a socket is said to be once it has ended one way, both ways, or was reset.
	connection();
	shutdown(near, SHUT_WR);
	fstat(near, &st);
	printf("one that sends no more: mode %o", st.st_mode);
	arrived(served);
	fstat(served, &st);
	printf("; the other, with nothing unread: mode %o; whom one that listens is connected to: %s", st.st_mode, peer(waiting));
	shutdown(served, SHUT_WR);
	arrived(near);
	fstat(near, &st);
	printf("; both having ended: mode %o; whom the first to end is connected to: %s; the second: %s\n", st.st_mode, peer(near), peer(served));
	close(near), close(served);
	refused = socket(AF_INET, SOCK_STREAM, 0);
	a = here(nowhere);
	connect(refused, (struct sockaddr *)&a, sizeof a);
	fstat(refused, &st);
	printf("one whose connection was refused: mode %o, with blocks of %d, holding %d and %d", st.st_mode, (int)st.st_blksize, option(refused, SO_SNDBUF), option(refused, SO_RCVBUF));
	close(refused);
	refused = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(refused, F_SETFL, O_NONBLOCK);
	connect(refused, (struct sockaddr *)&a, sizeof a);
	arrived(refused);
	printf("; and did not wait: a kqueue: %s to read, %s to write; its error: %d; then: %s to read\n", seen(refused, EVFILT_READ), seen(refused, EVFILT_WRITE), wrong(refused), seen(refused, EVFILT_READ));
	close(refused);
	connection();
	write(near, "x", 1);
	arrived(served);
	write(served, "abc", 3);
	arrived(near);
	close(served);
	dropped(near);
	fstat(near, &st);
	printf("one that was reset, with 3 unread: mode %o; a kqueue: %s to read; told its address may be used again: %s", st.st_mode, seen(near, EVFILT_READ), said(setsockopt(near, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)));
	printf("; read: %s; a look: %s; again: %s; mode %o; a read: %s; a look: %s; a kqueue: %s to read\n", num(read(near, buf, sizeof buf)), num(recv(near, buf, sizeof buf, MSG_PEEK)), num(recv(near, buf, sizeof buf, MSG_PEEK)), (fstat(near, &st), st.st_mode), num(read(near, buf, sizeof buf)), num(recv(near, buf, sizeof buf, MSG_PEEK)), seen(near, EVFILT_READ));
	close(near);

	// A look at what waits says in the message that it was one.
	connection();
	write(served, "hello", 5);
	arrived(near);
	struct iovec where = {buf, 8};
	struct msghdr looked = {.msg_iov = &where, .msg_iovlen = 1};
	long seenof = recvmsg(near, &looked, MSG_PEEK);
	printf("a look at 5 that wait: %s, marked %x", num(seenof), looked.msg_flags);
	seenof = recvmsg(near, &looked, MSG_PEEK | MSG_DONTWAIT);
	printf("; one that is not to wait: %s, marked %x", num(seenof), looked.msg_flags);
	seenof = recvmsg(near, &looked, 0);
	printf("; a receive: %s, marked %x\n", num(seenof), looked.msg_flags);
	close(near), close(served);

	// A write that waits for room, of which some has gone, when the other closes with it unread.
	connection();
	pid_t writer = fork();
	if (!writer) {
		static char much[4 << 20];
		signal(SIGPIPE, SIG_DFL);
		close(served);
		long done = write(near, much, sizeof much);
		_exit(done < 0 && errno == EPIPE ? 41 : 42);
	}
	close(near);
	for (int still = 0, had = -1; still < 100;) { // until no more of it has come for a while: the writer waits
		v = 0;
		ioctl(served, FIONREAD, &v);
		still = v == had && v > 0 ? still + 1 : 0;
		had = v;
		usleep(2000);
	}
	close(served);
	int how;
	waitpid(writer, &how, 0);
	printf("a process waiting to write 4 MB, when the other closes with what came of it unread, ends by the signal %d\n", WIFSIGNALED(how) ? WTERMSIG(how) : -WEXITSTATUS(how));

	// A kqueue told only what is new: what is ready when the watch is made, and then what
	// comes, and that there is room again once what the socket wrote has gone over.
	connection();
	int towrite = kqueue(), toread = kqueue();
	struct kevent watch;
	EV_SET(&watch, near, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, NULL);
	kevent(towrite, &watch, 1, NULL, 0, NULL);
	EV_SET(&watch, near, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	kevent(toread, &watch, 1, NULL, 0, NULL);
	printf("a kqueue told only what is new of a connected socket, to write: %s; again: %s; to read: %s", news(towrite, 5), news(towrite, 0), news(toread, 0));
	write(near, "x", 1);
	printf("; it writes 1, to write: %s", news(towrite, 5));
	write(served, "abc", 3);
	printf("; 3 written to it, to read: %s; again: %s", news(toread, 5), news(toread, 0));
	read(near, buf, 1);
	printf("; 1 of them read: %s", news(toread, 0));
	close(served);
	printf("; the other closed with 1 unread, to read: %s, to write: %s\n", news(toread, 5), news(towrite, 5));
	close(near), close(towrite), close(toread);

	// Ends that were never accepted.
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	write(near, "hi", 2);
	close(near);
	arrived(waiting);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	served = accept(waiting, (struct sockaddr *)&a, &len);
	arrived(served);
	printf("one that connected, wrote 2 and closed is accepted: %s, from %s; read: %s; again: %s; written to: %s", said(served), named(&a, len), num(read(served, buf, sizeof buf)), num(read(served, buf, sizeof buf)), num(write(served, "x", 1)));
	close(served);
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	close(waiting);
	dropped(near);
	printf("; one that listens closed before it accepts: poll %s; a read: %s; a write: %s\n", polled(near), num(read(near, buf, sizeof buf)), num(write(near, "x", 1)));
	close(near);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	struct sockaddr_in a, b;
	socklen_t len;
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	printf("a socket: %s", said(listener));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	int r = getsockname(listener, (struct sockaddr *)&a, &len);
	printf("; its name before it has one: %s, %s", said(r), named(&a, len));
	len = sizeof a;
	printf("; whom it is connected to: %s\n", said(getpeername(listener, (struct sockaddr *)&a, &len)));
	a = here(0);
	printf("bound to this machine, at a port of the kernel's choosing: %s", said(bind(listener, (struct sockaddr *)&a, sizeof a)));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getsockname(listener, (struct sockaddr *)&a, &len);
	printf("; its name: %s, %s; bound again: ", said(r), named(&a, len));
	b = here(0);
	printf("%s\n", said(bind(listener, (struct sockaddr *)&b, sizeof b)));
	int port = port_of(listener);

	int other = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("another bound to the same port: %s", said(bind(other, (struct sockaddr *)&b, sizeof b)));
	b.sin_addr.s_addr = inet_addr("192.0.2.1");
	b.sin_port = 0;
	printf("; to an address that is not this machine's: %s", said(bind(other, (struct sockaddr *)&b, sizeof b)));
	printf("\n");
	close(other);

	printf("it accepts before it listens: %s", said(accept(listener, NULL, NULL)));
	printf("; it listens: %s; again: %s\n", said(listen(listener, 5)), said(listen(listener, 5)));

	int client = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("another connects: %s", said(connect(client, (struct sockaddr *)&b, sizeof b)));
	printf("; again: %s", said(connect(client, (struct sockaddr *)&b, sizeof b)));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getpeername(client, (struct sockaddr *)&a, &len);
	printf("; whom it is connected to: %s, %s, the port it asked for %d", said(r), named(&a, len), ntohs(a.sin_port) == port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getsockname(client, (struct sockaddr *)&a, &len);
	int client_port = ntohs(a.sin_port);
	printf("; its own name: %s, %s, another port %d\n", said(r), named(&a, len), client_port != port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	int served = accept(listener, (struct sockaddr *)&a, &len);
	printf("it is accepted: %s, from %s, the connecting one's port %d", said(served), named(&a, len), ntohs(a.sin_port) == client_port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getsockname(served, (struct sockaddr *)&a, &len);
	printf("; the accepted end's name: %s, the listener's port %d\n", named(&a, len), ntohs(a.sin_port) == port);

	char buf[64] = "";
	printf("the connecting end writes: %ld", (long)write(client, "hello", 5));
	printf("; the accepted end reads: %ld \"%s\"", (long)read(served, buf, sizeof buf - 1), buf);
	printf("; it answers: %ld", (long)send(served, "and back", 8, 0));
	memset(buf, 0, sizeof buf);
	printf("; which is read: %ld \"%s\"\n", (long)recv(client, buf, sizeof buf - 1, 0), buf);
	int type = 0, error = 99, nodelay = 99;
	socklen_t size = sizeof type;
	r = getsockopt(client, SOL_SOCKET, SO_TYPE, &type, &size);
	printf("its kind: %s, %d", said(r), type);
	size = sizeof error;
	r = getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &size);
	printf("; its error: %s, %d", said(r), error);
	int one = 1;
	printf("; set to send at once: %s", said(setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)));
	size = sizeof nodelay;
	r = getsockopt(client, IPPROTO_TCP, TCP_NODELAY, &nodelay, &size);
	printf(", read back: %s, %d\n", said(r), nodelay != 0);
	printf("the connecting end says it sends no more: %s", said(shutdown(client, SHUT_WR)));
	printf("; the accepted end reads: %ld", (long)read(served, buf, sizeof buf));
	printf("; and still writes: %ld", (long)write(served, "last", 4));
	memset(buf, 0, sizeof buf);
	printf(", read as: %ld \"%s\"", (long)read(client, buf, sizeof buf - 1), buf);
	close(served);
	printf("; the accepted end closed, the other reads: %ld\n", (long)read(client, buf, sizeof buf));
	close(client);

	// Another process connects.
	pid_t child = fork();
	if (!child) {
		int s = socket(AF_INET, SOCK_STREAM, 0);
		b = here(port);
		if (connect(s, (struct sockaddr *)&b, sizeof b))
			_exit(1);
		char in[16] = "";
		write(s, "from a copy", 11);
		read(s, in, sizeof in - 1);
		_exit(strcmp(in, "to a copy") ? 2 : 0);
	}
	served = accept(listener, NULL, NULL);
	memset(buf, 0, sizeof buf);
	long got = read(served, buf, sizeof buf - 1);
	write(served, "to a copy", 9);
	int status;
	waitpid(child, &status, 0);
	printf("a copy of the process connects and writes: read %ld \"%s\"; it ends with %d having read the answer\n", got, buf, WEXITSTATUS(status));
	close(served);

	close(listener);
	other = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("connected to the port once the listener is closed: %s", said(connect(other, (struct sockaddr *)&b, sizeof b)));
	printf("; written to, connected to nobody: %s", said(send(other, "x", 1, MSG_NOSIGNAL)));
	close(other);
	other = socket(AF_INET, SOCK_STREAM, 0);
	printf("; one that listens with no name of its own: %s, with a port %d\n", said(listen(other, 1)), port_of(other) != 0);
	close(other);
	more();
	return 0;
}
