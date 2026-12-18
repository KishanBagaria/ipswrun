// What a datagram socket of the Internet, of either domain, is told by SO_RANDOMPORT (that a
// port the kernel chooses is to be one at random) and SO_DELEGATED (that it is used on behalf of
// another process), and says back. Measured as a user on a virtual machine of macOS 27.3.
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#define SO_RANDOMPORT_ 0x1082
#define SO_DELEGATED_ 0x1107

static void set(const char *what, int s, int opt, const void *v, socklen_t len) {
	int r = setsockopt(s, SOL_SOCKET, opt, v, len);
	printf("%s: %d %s\n", what, r, r ? strerror(errno) : "");
}

static void get(const char *what, int s, int opt, socklen_t len) {
	unsigned char b[8];
	memset(b, 0xaa, sizeof b);
	socklen_t l = len;
	int r = getsockopt(s, SOL_SOCKET, opt, b, &l);
	printf("%s: %d %s length %u:", what, r, r ? strerror(errno) : "", l);
	for (unsigned k = 0; k < len && k < sizeof b; k++)
		printf(" %02x", b[k]);
	printf("\n");
}

int main(void) {
	int families[] = {AF_INET, AF_INET6};
	for (int f = 0; f < 2; f++) {
		printf("== %s\n", families[f] == AF_INET ? "older" : "newer");
		int s = socket(families[f], SOCK_DGRAM, 0);
		int one = 1, zero = 0, two = 2;
		long long eight = 1;
		get("random, fresh", s, SO_RANDOMPORT_, 4);
		set("random in no bytes", s, SO_RANDOMPORT_, &one, 0);
		set("random in two bytes", s, SO_RANDOMPORT_, &one, 2);
		set("random 1", s, SO_RANDOMPORT_, &one, 4);
		get("random", s, SO_RANDOMPORT_, 4);
		get("random in eight bytes", s, SO_RANDOMPORT_, 8);
		get("random in two bytes", s, SO_RANDOMPORT_, 2);
		set("random 2", s, SO_RANDOMPORT_, &two, 4);
		get("random", s, SO_RANDOMPORT_, 4);
		set("random 0", s, SO_RANDOMPORT_, &zero, 4);
		get("random", s, SO_RANDOMPORT_, 4);
		set("random in eight bytes", s, SO_RANDOMPORT_, &eight, 8);
		get("random", s, SO_RANDOMPORT_, 4);

		int me = getpid(), launchd = 1, none = 99999, negative = -5;
		long long me8 = me;
		set("delegated in no bytes", s, SO_DELEGATED_, &me, 0);
		set("delegated in three bytes", s, SO_DELEGATED_, &me, 3);
		set("delegated to 0", s, SO_DELEGATED_, &zero, 4);
		set("delegated to itself", s, SO_DELEGATED_, &me, 4);
		set("delegated to itself in eight bytes", s, SO_DELEGATED_, &me8, 8);
		set("delegated to launchd", s, SO_DELEGATED_, &launchd, 4);
		set("delegated to none", s, SO_DELEGATED_, &none, 4);
		set("delegated to a negative number", s, SO_DELEGATED_, &negative, 4);
		get("delegated", s, SO_DELEGATED_, 4);
		close(s);
	}
	return 0;
}
