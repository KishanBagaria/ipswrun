// An address given to an interface (SIOCAIFADDR), and what the kernel then tells of it on its
// event sockets and its routing sockets: root gives the loopback the address it has, as configd
// does when it starts. Who is told, how what waits is counted (FIONREAD, SO_NREAD, poll, a
// kqueue), and how a message is looked at, cut short and taken. The events are numbered as
// they happen on a machine, so an event's number is left out and the last one's only said to be
// the second's. Run as root; measured as root in a virtual machine of macOS 27.2.
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/event.h>
#include <sys/kern_event.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static int s;
static unsigned seen;
static int add(const char *m) {
	struct ifaliasreq r; memset(&r, 0, sizeof r);
	strlcpy(r.ifra_name, "lo0", sizeof r.ifra_name);
	struct sockaddr_in *x = (struct sockaddr_in *)&r.ifra_addr;
	x->sin_len = 16; x->sin_family = AF_INET; inet_pton(AF_INET, "127.0.0.1", &x->sin_addr);
	x = (struct sockaddr_in *)&r.ifra_mask;
	if (m) { x->sin_len = 16; x->sin_family = AF_INET; inet_pton(AF_INET, m, &x->sin_addr); }
	return ioctl(s, SIOCAIFADDR, &r);
}
static void state(const char *what, int fd) {
	usleep(300000);
	int n = -1, nr = -1; socklen_t l = 4;
	ioctl(fd, FIONREAD, &n); getsockopt(fd, SOL_SOCKET, SO_NREAD, &nr, &l);
	struct pollfd p = {fd, POLLIN | POLLOUT | POLLPRI | POLLRDBAND, 0}; poll(&p, 1, 0);
	int kq = kqueue(); struct kevent k, o; EV_SET(&k, fd, EVFILT_READ, EV_ADD, 0, 0, 0);
	struct timespec z = {0, 0}; int got = kevent(kq, &k, 1, &o, 1, &z);
	printf("%s: FIONREAD %d SO_NREAD %d poll %x kevent %d", what, n, nr, p.revents, got);
	if (got == 1) printf(" data %ld flags %x fflags %x", (long)o.data, o.flags, o.fflags);
	printf("\n"); close(kq);
}
static void take(const char *what, int fd, int room, int flags) {
	unsigned char b[2048]; struct sockaddr_storage from; socklen_t fl = sizeof from; memset(&from, 0, sizeof from);
	struct iovec v = {b, room}; struct msghdr h = {&from, fl, &v, 1, 0, 0, 0};
	fcntl(fd, F_SETFL, O_NONBLOCK);
	errno = 0; ssize_t n = recvmsg(fd, &h, flags);
	printf("%s: room %d flags %x: %zd errno %d msgflags %x from %d bytes:", what, room, flags, n, errno, h.msg_flags, h.msg_namelen);
	for (int i = 0; i < (int)h.msg_namelen && i < 32; i++) printf("%02x", ((unsigned char *)&from)[i]);
	printf(" |");
	for (ssize_t i = 0; i < n; i++) {
		if (what[0] == 'e' && i >= 16 && i < 20) { // an event's number
			if (i == 16) memcpy(&seen, b + 16, 4), printf(" (number)");
			continue;
		}
		printf("%s%02x", i % 4 ? "" : " ", b[i]);
	}
	printf("\n");
}
static int evsock(unsigned c, unsigned sub) {
	int ev = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
	struct kev_request f = {KEV_VENDOR_APPLE, c, sub};
	ioctl(ev, SIOCSKEVFILT, &f); return ev;
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	int e0 = evsock(1, 0), e1 = evsock(1, 1), e6 = evsock(1, 6), eany = evsock(0, 0), eio = evsock(2, 0), enone = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
	int r0 = socket(PF_ROUTE, SOCK_RAW, 0), r2 = socket(PF_ROUTE, SOCK_RAW, 2), r17 = socket(PF_ROUTE, SOCK_RAW, 17), r30 = socket(PF_ROUTE, SOCK_RAW, 30);
	printf("add with mask: %d\n", add("255.0.0.0"));
	state("event, network class", e0); state("event, subclass 1", e1); state("event, subclass 6", e6);
	state("event, any class", eany); state("event, class 2", eio); state("event, no filter set", enone);
	state("route, protocol 0", r0); state("route, protocol 2", r2); state("route, protocol 17", r17); state("route, protocol 30", r30);
	take("event peek", e0, 2048, MSG_PEEK); take("event short", e0, 20, 0); take("event next", e0, 2048, 0);
	take("event sub1", e1, 2048, 0); take("event any", eany, 2048, 0); take("event nofilter", enone, 2048, 0);
	take("route peek", r0, 2048, MSG_PEEK); take("route short", r0, 20, 0);
	state("route after a short read", r0);
	take("route", r0, 2048, 0); take("route", r0, 2048, 0); take("route", r0, 2048, 0); take("route", r0, 2048, 0);
	take("route2", r2, 2048, 0); take("route2", r2, 2048, 0); take("route2", r2, 2048, 0); take("route2", r2, 2048, 0); take("route2", r2, 2048, 0);
	printf("add without mask: %d\n", add(0));
	state("event, network class", e0); state("route, protocol 0", r0);
	take("event", e0, 2048, 0); take("event", e0, 2048, 0);
	unsigned id = 0;
	int asked = ioctl(e0, SIOCGKEVID, &id);
	printf("the last event's number: %d, the one just read's: %s\n", asked, id == seen ? "yes" : "no");
	// What is refused: nothing in it, an interface there is none of, a socket of the newer domain.
	const char *names[] = {"lo0", "nope0", ""};
	for (int six = 0; six < 2; six++)
		for (int i = 0; i < 3; i++) {
			int d = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
			struct ifaliasreq r;
			memset(&r, 0, sizeof r), strlcpy(r.ifra_name, names[i], sizeof r.ifra_name);
			errno = 0;
			int e = ioctl(d, SIOCAIFADDR, &r);
			printf("nothing in it, of \"%s\", %s domain: %d errno %d\n", names[i], six ? "newer" : "older", e, errno);
			close(d);
		}
	return 0;
}
