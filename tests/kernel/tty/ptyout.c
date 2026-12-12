// PTY output transformations and the line editor share the cursor column.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/event.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static int master, slave;
static struct termios ts;
static const tcflag_t edit = ICANON | IEXTEN | ECHO | ECHOCTL | ECHOE;

static void start(tcflag_t in, tcflag_t out, tcflag_t local) {
	master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (master < 0 || grantpt(master) || unlockpt(master)) exit(1);
	slave = open(ptsname(master), O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (slave < 0 || tcgetattr(slave, &ts)) exit(2);
	ts.c_iflag = in;
	ts.c_oflag = out;
	ts.c_lflag = local;
	ts.c_cc[VERASE] = 127;
	ts.c_cc[VWERASE] = 23;
	ts.c_cc[VLNEXT] = 22;
	ts.c_cc[VDISCARD] = 15;
	ts.c_cc[VREPRINT] = 18;
	if (tcsetattr(slave, TCSANOW, &ts)) exit(3);
}

static void finish(void) {
	close(master);
	close(slave);
}

static void put(int fd, const char *bytes) {
	if (write(fd, bytes, strlen(bytes)) != (ssize_t)strlen(bytes)) exit(4);
}

static void show(const char *what, int fd) {
	unsigned char buf[2048];
	ssize_t n;
	printf("%s ", what);
	while ((n = read(fd, buf, sizeof buf)) > 0)
		for (int i = 0; i < n; i++) printf("%02x", buf[i]);
	if (n < 0 && errno != EAGAIN) exit(5);
	puts(".");
}

static void line(const char *what, tcflag_t in, tcflag_t out, tcflag_t local, const char *bytes) {
	start(in, out, local);
	put(master, bytes);
	show(what, master);
	show("line", slave);
	finish();
}

static void water(speed_t speed, int low) {
	start(0, OPOST, 0);
	if (cfsetspeed(&ts, speed) || tcsetattr(slave, TCSANOW, &ts)) exit(9);
	char b[2048];
	memset(b, 'a', sizeof b);
	int k = kqueue();
	struct kevent ev;
	EV_SET(&ev, slave, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	struct timespec zero = {0};
	if (kevent(k, &ev, 1, &ev, 1, &zero) != 1) exit(10);
	printf("speed %lu room %ld", (unsigned long)speed, (long)ev.data);
	struct pollfd fd = {slave, POLLOUT, 0};
	if (write(slave, b, low) != low) exit(11);
	printf(" low %d", poll(&fd, 1, 0));
	put(slave, "x");
	printf(" above %d", poll(&fd, 1, 0));
	printf(" wrote %zd", write(slave, b, sizeof b));
	printf(" held %zd", read(master, b, sizeof b));
	memset(b, '\n', sizeof b);
	printf(" special %zd\n", write(slave, b, sizeof b));
	if (read(master, b, sizeof b) < 0) exit(12);
	close(k);
	finish();
}

static void capacity(void) {
	char b[2048];
	for (int i = 0; i < 5; i++) {
		start(IMAXBEL, OPOST, i ? ICANON : 0);
		if (i >= 3) {
			if (cfsetspeed(&ts, i == 3 ? B300 : B2400) || tcsetattr(slave, TCSANOW, &ts)) exit(8);
		}
		memset(b, 'a', sizeof b);
		if (i == 1) b[0] = '\n';
		ssize_t n = write(master, b, sizeof b);
		ssize_t again = write(master, "\n", 1);
		int err = again < 0 ? errno : 0;
		struct pollfd q = {master, POLLOUT, 0};
		int ready = poll(&q, 1, 0);
		int held = 0;
		ioctl(slave, FIONREAD, &held);
		int bells = 0;
		ssize_t nb;
		while ((nb = read(master, b, sizeof b)) > 0) {
			for (int j = 0; j < nb; j++) if (b[j] != 7) exit(7);
			bells += nb;
		}
		printf("full %d wrote %zd again %zd/%d ready %d/%d held %d bells %d\n",
		    i, n, again, err, ready, q.revents, held, bells);
		if (held) {
			ssize_t used = read(slave, b, sizeof b);
			printf("read %zd retry %zd\n", used, write(master, "q", 1));
		}
		finish();
	}
	start(0, OPOST|OXTABS, edit);
	memset(b, 'a', sizeof b);
	b[1020] = '\n';
	ssize_t n = write(slave, b, 1022);
	ssize_t tab = write(slave, "\t", 1);
	int err = tab < 0 ? errno : 0;
	printf("output %zd tab %zd/%d\n", n, tab, err);
	put(master, "xyz\n");
	ssize_t got = read(master, b, sizeof b);
	if (got < 2) exit(6);
	printf("drain %zd tail %02x%02x\n", got, (unsigned char)b[got-2], (unsigned char)b[got-1]);
	put(slave, "\t");
	show("retry", master);
	show("input", slave);
	finish();
}

int main(void) {
	tcflag_t flags[] = {0, OPOST, OPOST|ONLCR, OPOST|ONOEOT, OPOST|OCRNL|ONLCR,
	    OPOST|ONOCR, OPOST|ONLRET|ONOCR, OPOST|OCRNL|ONOCR, OPOST|OXTABS,
	    OPOST|OXTABS|ONLCR|ONOEOT|ONOCR, OPOST|OFILL|OFDEL|NLDLY|CRDLY|TAB2};
	for (unsigned i = 0; i < sizeof flags/sizeof *flags; i++) {
		start(0, flags[i], 0);
		put(slave, "\r\rA\r\n\rB\004C\b\t.\n\t\r");
		printf("%lx ", (unsigned long)flags[i]);
		show("out", master);
		finish();
	}
	start(0, OPOST|OXTABS, edit);
	put(slave, "ab\003\303\251");
	put(slave, "\tZ\t\b\t\n\t");
	show("columns", master);
	put(slave, "abc");
	put(master, "x\t\177\n");
	show("prompt", master);
	finish();
	line("tab", 0, OPOST, edit, "ab\t\177z\n");
	line("expanded", 0, OPOST|OXTABS, edit, "ab\t\177z\n");
	line("quoted", 0, OPOST, edit, "a\026\t\177\026\n\177!\n");
	line("bytes", 0, OPOST, edit, "a\303\251\177\n");
	line("utf8", IUTF8, OPOST, edit, "a\303\251\177\360\237\230\200\177\n");
	line("continuation", IUTF8, OPOST, edit, "ab\200\177\n");
	line("print", 0, OPOST, (edit & ~ECHOE)|ECHOPRT, "abc\177\177d\177\n");
	line("print-kill", 0, OPOST, (edit & ~ECHOE)|ECHOPRT|ECHOK, "ab\177\025c\n");
	line("both", 0, OPOST, edit|ECHOPRT, "abc\177\177d\n");
	line("alternate", 0, OPOST, edit|ALTWERASE, "a1_x.+bc!\027\n");
	line("punct", 0, OPOST, edit|ALTWERASE, "a1_x.+b \027\n");
	line("parity", PARMRK, OPOST, edit, "a\377b\n");
	line("ignored", PARMRK|IGNBRK|IGNPAR, OPOST, edit, "a\377b\n");
	start(0, OPOST, edit);
	put(master, "ab\017");
	put(slave, "lost");
	show("discard", master);
	put(master, "x");
	put(slave, "ok");
	show("resume", master);
	put(master, "\017\017");
	put(slave, "end");
	show("toggle", master);
	finish();
	capacity();
	water(B300, 32);
	water(B2400, 120);
	water(B9600, 256);
	return 0;
}
