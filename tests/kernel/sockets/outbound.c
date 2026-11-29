// TCP to an address that is not the machine's own, which ipswrun carries by a socket of the
// host's when it is run with --network. It needs a server outside the run and is in no list of
// tests: it is run by hand. The server is this program itself, run natively:
//
//   clang -arch arm64 -mmacosx-version-min=11.0 -Wl,-no_fixup_chains -o /tmp/outbound tests/kernel/sockets/outbound.c
//   /tmp/outbound serve $(ipconfig getifaddr en0) > /tmp/ports &     # prints "<port> <dead port>"
//   read port dead < /tmp/ports; here=$(ipconfig getifaddr en0)
//   /tmp/outbound $here $port silent=$dead noway=2001:db8::1
//   ipswrun --network <release> /tmp/outbound $here $port silent=$dead noway=2001:db8::1
//   /tmp/outbound $here $port stop                                   # ends the server
//
// The address has to be one of the Mac's that is not 127.0.0.1, so that the connection is not
// one within the emulated machine and yet goes nowhere. The dead port is one nobody has. A Mac
// whose firewall is in stealth mode (net.inet.tcp.blackhole is 2), as the one this was measured
// on, answers nothing there but at 127.0.0.1, and a connection to it stays on its way: silent=.
// A Mac that is not refuses it: refused=, which was therefore not measured. noway= is an address
// of the newer domain that the Mac has no way to. Each may be left out, and its part is then
// not run. With "more" it also says what ipswrun stops at, not having built it: run natively,
// that is what a Mac answers there. It prints the same natively as under ipswrun
// (expected/outbound/native.txt, and native-more.txt with "more"), and never a port's number.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { big = 1500000 };

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "done");
	return t;
}

static unsigned char at(long i) { return (unsigned char)(i * 31 + 7); }

static unsigned sum(unsigned s, const unsigned char *b, long n, long from) {
	for (long i = 0; i < n; i++)
		s += b[i] * (unsigned)((from + i) % 251 + 1);
	return s;
}

static struct sockaddr_in where;

// all writes all of something, waiting as it has to.
static long all(int fd, const void *data, long n) {
	long done = 0;
	while (done < n) {
		long r = write(fd, (const char *)data + done, n - done);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return done ? done : r;
		done += r;
	}
	return done;
}

// serve is the other end, run natively: one connection at a time, each asked for one thing by
// its first byte.
static int serve(const char *address) {
	static unsigned char buf[65536];
	char last[64] = "nothing";
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
	inet_pton(AF_INET, address, &a.sin_addr);
	socklen_t len = sizeof a;
	int l = socket(AF_INET, SOCK_STREAM, 0), dead = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in d = a;
	if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 16) || getsockname(l, (struct sockaddr *)&a, &len) ||
		bind(dead, (struct sockaddr *)&d, sizeof d) || getsockname(dead, (struct sockaddr *)&d, &len)) {
		perror("serve");
		return 1;
	}
	close(dead); // a port nobody has
	printf("%d %d\n", ntohs(a.sin_port), ntohs(d.sin_port));
	fflush(stdout);
	signal(SIGPIPE, SIG_IGN);
	for (;;) {
		int c = accept(l, 0, 0);
		char what = 0;
		if (c < 0 || read(c, &what, 1) != 1) {
			close(c);
			continue;
		}
		long n, total = 0;
		unsigned s = 0;
		switch (what) {
		case 'e': // says back what it is sent
			while ((n = read(c, buf, sizeof buf)) > 0)
				all(c, buf, n);
			break;
		case 'c': // a word, and the end
			all(c, "bye", 3);
			break;
		case 'r': { // a reset
			struct linger now = {1, 0};
			setsockopt(c, SOL_SOCKET, SO_LINGER, &now, sizeof now);
			break;
		}
		case 's': // reads much, slowly, and says what it came to
			usleep(500000);
			while (total < big && (n = read(c, buf, sizeof buf)) > 0) {
				s = sum(s, buf, n, total);
				total += n;
				usleep(1000);
			}
			n = snprintf((char *)buf, sizeof buf, "%ld bytes that come to %u", total, s);
			all(c, buf, n);
			break;
		case 'b': // sends much
			while (total < big) {
				n = big - total < (long)sizeof buf ? big - total : (long)sizeof buf;
				for (long i = 0; i < n; i++)
					buf[i] = at(total + i);
				if (all(c, buf, n) != n)
					break;
				total += n;
			}
			break;
		case 'h': // reads until no more comes, and then says how much and sends more
			while ((n = read(c, buf, sizeof buf)) > 0)
				total += n;
			n = snprintf((char *)buf, sizeof buf, "%ld bytes and then %s; ", total, n ? strerror(errno) : "the end");
			all(c, buf, n);
			for (total = 0; total < 200000; total += n) {
				n = 200000 - total < (long)sizeof buf ? 200000 - total : (long)sizeof buf;
				for (long i = 0; i < n; i++)
					buf[i] = at(total + i);
				all(c, buf, n);
			}
			break;
		case 'u': // sends something that is not read, and remembers what then comes
			memset(buf, 'u', 5000);
			all(c, buf, 5000);
			// fall through
		case 'w': // remembers what comes
			while ((n = read(c, buf, sizeof buf)) > 0)
				total += n;
			snprintf(last, sizeof last, "%ld bytes and then %s", total, n ? strerror(errno) : "the end");
			break;
		case 'q': // says what it remembers
			all(c, last, strlen(last));
			break;
		case 'x':
			return 0;
		}
		close(c);
	}
}

static int more;

// name says a socket's two names by what they are and not by their numbers.
static void names(int fd) {
	struct sockaddr_in a = {0};
	socklen_t len = sizeof a;
	long r = getsockname(fd, (struct sockaddr *)&a, &len);
	printf("  its own name: %s", said(r));
	if (!r)
		printf(", %u bytes, of length %d and family %d, at the server's address %d, with a port %d", len, a.sin_len, a.sin_family, a.sin_addr.s_addr == where.sin_addr.s_addr, a.sin_port != 0);
	memset(&a, 0, sizeof a);
	len = sizeof a;
	r = getpeername(fd, (struct sockaddr *)&a, &len);
	printf("\n  the other's name: %s", said(r));
	if (!r)
		printf(", %u bytes, of length %d and family %d, at the server's address %d and port %d", len, a.sin_len, a.sin_family, a.sin_addr.s_addr == where.sin_addr.s_addr, a.sin_port == where.sin_port);
	printf("\n");
}

static void wrong(int fd) {
	int e = -1;
	socklen_t len = sizeof e;
	long r = getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &len);
	printf("  what went wrong: %s, %s\n", said(r), e ? strerror(e) : "nothing");
}

static void polled(int fd, int ms) {
	struct pollfd p = {.fd = fd, .events = POLLIN | POLLOUT};
	int r = poll(&p, 1, ms);
	printf("  poll: %d,%s%s%s%s%s\n", r, p.revents & POLLIN ? " to read" : "", p.revents & POLLOUT ? " to write" : "", p.revents & POLLHUP ? " hung up" : "",
		p.revents & POLLERR ? " an error" : "", p.revents & POLLNVAL ? " no descriptor" : "");
}

// kqueued says what a kqueue has of a socket within a while.
static void kqueued(int fd, int ms) {
	int kq = kqueue();
	struct kevent set[2], got[2];
	EV_SET(&set[0], fd, EVFILT_READ, EV_ADD, 0, 0, 0);
	EV_SET(&set[1], fd, EVFILT_WRITE, EV_ADD, 0, 0, 0);
	struct timespec wait = {ms / 1000, ms % 1000 * 1000000};
	int n = kevent(kq, set, 2, got, 2, &wait);
	printf("  kqueue: %d", n);
	for (int i = 0; i < n; i++)
		printf(", %s%s%s", got[i].filter == EVFILT_READ ? "to read" : "to write", got[i].flags & EV_EOF ? " at its end" : "", got[i].fflags ? " with something wrong" : "");
	printf("\n");
	close(kq);
}

static void sendOne(int fd, const char *what) {
	long r = send(fd, "x", 1, 0);
	printf("  %s: %s\n", what, said(r));
}

static void receive(int fd, const char *what) {
	char buf[64];
	long r = recv(fd, buf, sizeof buf - 1, 0);
	if (r > 0) {
		buf[r] = 0;
		printf("  %s: %ld bytes, \"%s\"\n", what, r, buf);
	} else
		printf("  %s: %s\n", what, r ? strerror(errno) : "the end");
}

// link is a socket connected to the server and asked for something.
static int link_(char what) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	long r = connect(fd, (struct sockaddr *)&where, sizeof where);
	if (r || write(fd, &what, 1) != 1)
		printf("  a connection asking for %c: %s\n", what, said(-1));
	return fd;
}

// remembered asks the server what came to it of the connection before.
static void remembered(void) {
	int fd = link_('q');
	receive(fd, "what the server had of it");
	close(fd);
}

static void rang(int sig) { (void)sig; }

int main(int argc, char **argv) {
	setvbuf(stdout, 0, _IOLBF, 0);
	if (argc == 3 && !strcmp(argv[1], "serve"))
		return serve(argv[2]);
	if (argc < 3)
		return fprintf(stderr, "usage: outbound serve <address> | outbound <address> <port> [stop] [silent=<port>] [refused=<port>] [noway=<address>] [more]\n"), 2;
	signal(SIGPIPE, SIG_IGN);
	where = (struct sockaddr_in){.sin_len = sizeof where, .sin_family = AF_INET, .sin_port = htons(atoi(argv[2]))};
	inet_pton(AF_INET, argv[1], &where.sin_addr);
	struct sockaddr_in nobody = where, far = where;
	const char *noway = 0;
	int silent = 0, refused = 0;
	for (int i = 3; i < argc; i++) {
		if (!strcmp(argv[i], "stop"))
			return close(link_('x')), 0;
		if (!strcmp(argv[i], "more"))
			more = 1;
		if (!strncmp(argv[i], "silent=", 7))
			silent = 1, far.sin_port = htons(atoi(argv[i] + 7));
		if (!strncmp(argv[i], "refused=", 8))
			refused = 1, nobody.sin_port = htons(atoi(argv[i] + 8));
		if (!strncmp(argv[i], "noway=", 6))
			noway = argv[i] + 6;
	}
	static unsigned char buf[65536];
	long r;

	printf("a connection that waits\n");
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	int on = 1;
	printf("  told to send at once: %s\n", said(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on)));
	printf("  told to ask whether the other is there: %s\n", said(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on)));
	printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&where, sizeof where)));
	names(fd);
	wrong(fd);
	printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&where, sizeof where)));
	printf("  send: %s\n", said(send(fd, "ehello", 6, 0)));
	receive(fd, "receive");
	polled(fd, 0);
	printf("  to send no more: %s\n", said(shutdown(fd, SHUT_WR)));
	receive(fd, "receive");
	polled(fd, 0);
	kqueued(fd, 0);
	names(fd);
	printf("  close: %s\n", said(close(fd)));

	if (refused) {
		printf("a connection that waits, to a port nobody has\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&nobody, sizeof nobody)));
		wrong(fd);
		polled(fd, 0);
		kqueued(fd, 0);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&nobody, sizeof nobody)));
		sendOne(fd, "send");
		receive(fd, "receive");
		if (more)
			names(fd);
		close(fd);
	}

	printf("a connection that does not wait\n");
	fd = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(fd, F_SETFL, O_NONBLOCK);
	printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&where, sizeof where)));
	struct pollfd out = {.fd = fd, .events = POLLOUT};
	r = poll(&out, 1, 2000);
	printf("  poll for writing: %ld,%s%s\n", r, out.revents & POLLOUT ? " to write" : "", out.revents & POLLHUP ? " hung up" : "");
	wrong(fd);
	printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&where, sizeof where)));
	names(fd);
	printf("  send: %s\n", said(send(fd, "ehello", 6, 0)));
	out.events = POLLIN;
	poll(&out, 1, 2000);
	receive(fd, "receive");
	receive(fd, "receive again");
	close(fd);

	if (refused) {
		printf("a connection that does not wait, to a port nobody has\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, O_NONBLOCK);
		printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&nobody, sizeof nobody)));
		out.fd = fd, out.events = POLLOUT, out.revents = 0;
		r = poll(&out, 1, 2000);
		printf("  poll for writing: %ld,%s%s\n", r, out.revents & POLLOUT ? " to write" : "", out.revents & POLLHUP ? " hung up" : "");
		polled(fd, 0);
		kqueued(fd, 0);
		wrong(fd);
		wrong(fd);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&nobody, sizeof nobody)));
		sendOne(fd, "send");
		receive(fd, "receive");
		close(fd);
	}

	if (silent) {
		printf("a connection that does not wait, to where nothing answers\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, O_NONBLOCK);
		printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		polled(fd, 300);
		kqueued(fd, 100);
		wrong(fd);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		printf("  connect elsewhere: %s\n", said(connect(fd, (struct sockaddr *)&where, sizeof where)));
		sendOne(fd, "send");
		receive(fd, "receive");
		struct sockaddr_in own = {0};
		socklen_t len = sizeof own;
		r = getsockname(fd, (struct sockaddr *)&own, &len);
		printf("  its own name: %s, with an address %d and a port %d\n", said(r), own.sin_addr.s_addr != 0, own.sin_port != 0);
		len = sizeof own;
		r = getpeername(fd, (struct sockaddr *)&own, &len);
		printf("  the other's name: %s\n", said(r));
		if (more)
			printf("  to send no more: %s\n", said(shutdown(fd, SHUT_WR)));
		printf("  close: %s\n", said(close(fd)));

		printf("a connection that waits, to where nothing answers, until a signal\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		struct timeval soon = {0, 300000};
		printf("  told to wait no longer than a while to send: %s\n", said(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &soon, sizeof soon)));
		struct sigaction act = {.sa_handler = rang, .sa_flags = SA_RESTART};
		sigaction(SIGALRM, &act, 0);
		struct timeval began, ended;
		gettimeofday(&began, 0);
		alarm(1);
		r = connect(fd, (struct sockaddr *)&far, sizeof far);
		const char *how = said(r);
		gettimeofday(&ended, 0);
		long ms = (ended.tv_sec - began.tv_sec) * 1000 + (ended.tv_usec - began.tv_usec) / 1000;
		printf("  connect: %s, after its own time %d and at the signal %d\n", how, ms < 800, ms >= 800 && ms < 3000);
		wrong(fd);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		sendOne(fd, "send");
		close(fd);

		printf("a connection that waits, to where nothing answers, for as long as it was told\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		int longest = -1;
		len = sizeof longest;
		r = getsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &longest, &len);
		printf("  how long a connection may take: %s, %d\n", said(r), longest);
		for (int i = 0; i < 5; i++) {
			int told[] = {-1, 75, 0, 100000, 1};
			r = setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &told[i], sizeof told[i]);
			const char *how = said(r);
			len = sizeof longest;
			getsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &longest, &len);
			printf("  told %d: %s, and then %d\n", told[i], how, longest);
		}
		gettimeofday(&began, 0);
		r = connect(fd, (struct sockaddr *)&far, sizeof far);
		how = said(r);
		gettimeofday(&ended, 0);
		ms = (ended.tv_sec - began.tv_sec) * 1000 + (ended.tv_usec - began.tv_usec) / 1000;
		printf("  connect: %s, after about that long %d\n", how, ms >= 800 && ms < 3000);
		wrong(fd);
		polled(fd, 0);
		kqueued(fd, 0);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		sendOne(fd, "send");
		receive(fd, "receive");
		names(fd);
		printf("  to send no more: %s\n", said(shutdown(fd, SHUT_WR)));
		close(fd);

		printf("a connection that does not wait, to where nothing answers, for as long as it was told\n");
		fd = socket(AF_INET, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, O_NONBLOCK);
		longest = 1;
		printf("  told 1: %s\n", said(setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &longest, sizeof longest)));
		printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		out.fd = fd, out.events = POLLOUT, out.revents = 0;
		r = poll(&out, 1, 5000);
		printf("  poll for writing: %ld,%s%s\n", r, out.revents & POLLOUT ? " to write" : "", out.revents & POLLHUP ? " hung up" : "");
		polled(fd, 0);
		kqueued(fd, 0);
		wrong(fd);
		wrong(fd);
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		sendOne(fd, "send");
		receive(fd, "receive");
		names(fd);
		close(fd);
	}

	if (noway) {
		struct sockaddr_in6 far = {.sin6_len = sizeof far, .sin6_family = AF_INET6, .sin6_port = htons(9)};
		inet_pton(AF_INET6, noway, &far.sin6_addr);
		printf("a connection of the newer domain to where there is no way\n");
		fd = socket(AF_INET6, SOCK_STREAM, 0);
		printf("  connect: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		wrong(fd);
		struct sockaddr_in6 own = {0};
		socklen_t len = sizeof own;
		r = getsockname(fd, (struct sockaddr *)&own, &len);
		printf("  its own name: %s, with a port %d\n", said(r), own.sin6_port != 0);
		polled(fd, 0);
		sendOne(fd, "send");
		printf("  connect again: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		close(fd);
		fd = socket(AF_INET6, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, O_NONBLOCK);
		printf("  connect of one that does not wait: %s\n", said(connect(fd, (struct sockaddr *)&far, sizeof far)));
		wrong(fd);
		close(fd);
	}

	printf("much sent to one that reads slowly\n");
	fd = link_('s');
	static unsigned char much[big];
	for (long i = 0; i < big; i++)
		much[i] = at(i);
	r = write(fd, much, big / 2);
	printf("  a write of %d bytes: %ld\n", big / 2, r);
	fcntl(fd, F_SETFL, O_NONBLOCK);
	long sent = big / 2, again = 0;
	while (sent < big) {
		r = write(fd, much + sent, big - sent);
		if (r < 0 && errno == EAGAIN) {
			again++;
			out.fd = fd, out.events = POLLOUT;
			poll(&out, 1, 5000);
			continue;
		}
		if (r <= 0)
			break;
		sent += r;
	}
	printf("  the rest without waiting: %ld bytes in all, told to wait at least once %d\n", sent, again > 0);
	fcntl(fd, F_SETFL, 0);
	receive(fd, "what the server made of it");
	printf("  which is right: %u\n", sum(0, much, big, 0));
	receive(fd, "receive");
	close(fd);

	printf("much sent by the server, read slowly\n");
	fd = link_('b');
	usleep(500000);
	long got = 0;
	unsigned s = 0;
	while ((r = read(fd, buf, 30000)) > 0) {
		s = sum(s, buf, r, got);
		got += r;
		if (got % 7 == 0)
			usleep(500);
	}
	printf("  read: %ld bytes, right %d, and then %s\n", got, s == sum(0, much, big, 0), r ? strerror(errno) : "the end");
	polled(fd, 0);
	close(fd);

	printf("the server closes\n");
	fd = link_('c');
	out.fd = fd, out.events = POLLIN;
	poll(&out, 1, 2000);
	usleep(200000);
	polled(fd, 0);
	kqueued(fd, 0);
	receive(fd, "receive");
	receive(fd, "receive");
	polled(fd, 0);
	sendOne(fd, "send");
	usleep(300000);
	sendOne(fd, "send again");
	wrong(fd);
	wrong(fd);
	receive(fd, "receive");
	polled(fd, 0);
	close(fd);

	printf("the server closes, and what went wrong is not asked for\n");
	fd = link_('c');
	usleep(200000);
	receive(fd, "receive");
	sendOne(fd, "send");
	usleep(300000);
	sendOne(fd, "send again");
	receive(fd, "receive");
	receive(fd, "receive");
	names(fd);
	close(fd);

	printf("the server resets\n");
	fd = link_('r');
	out.fd = fd, out.events = POLLIN;
	poll(&out, 1, 2000);
	usleep(200000);
	polled(fd, 0);
	kqueued(fd, 0);
	receive(fd, "receive");
	receive(fd, "receive");
	sendOne(fd, "send");
	wrong(fd);
	names(fd);
	close(fd);

	printf("the server resets one that waits to receive\n");
	fd = link_('r');
	receive(fd, "receive");
	close(fd);

	printf("to send no more, and then read the rest\n");
	fd = link_('h');
	printf("  a write of 100000 bytes: %ld\n", write(fd, much, 100000));
	printf("  to send no more: %s\n", said(shutdown(fd, SHUT_WR)));
	sendOne(fd, "send");
	got = 0, s = 0;
	char word[64] = "";
	while ((r = read(fd, buf, sizeof buf)) > 0) {
		for (long i = 0; i < r; i++) {
			long n = strlen(word);
			if (n < 2 || word[n - 2] != ';')
				word[n] = buf[i], word[n + 1] = 0;
			else
				s += buf[i] * (unsigned)(got++ % 251 + 1);
		}
	}
	printf("  read: \"%s\" and %ld bytes, right %d, and then %s\n", word, got, s == sum(0, much, 200000, 0), r ? strerror(errno) : "the end");
	close(fd);

	printf("closed with something unread\n");
	fd = link_('u');
	out.fd = fd, out.events = POLLIN;
	poll(&out, 1, 2000);
	usleep(200000);
	printf("  close: %s\n", said(close(fd)));
	remembered();

	printf("closed with nothing unread\n");
	fd = link_('w');
	printf("  send: %s\n", said(send(fd, "abc", 3, 0)));
	printf("  close: %s\n", said(close(fd)));
	remembered();

	printf("closed and told to linger for no time\n");
	fd = link_('w');
	struct linger now = {1, 0};
	printf("  told so: %s\n", said(setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof now)));
	printf("  send: %s\n", said(send(fd, "abc", 3, 0)));
	usleep(200000);
	printf("  close: %s\n", said(close(fd)));
	remembered();

	printf("much sent, and closed at once\n");
	fd = link_('w');
	printf("  a write of %d bytes: %ld\n", big, write(fd, much, big));
	printf("  close: %s\n", said(close(fd)));
	remembered();
	return 0;
}
