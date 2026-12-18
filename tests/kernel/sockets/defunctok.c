// SO_DEFUNCTOK of a datagram socket of each Internet domain: one the kernel may take by default,
// four bytes and no fewer, turned on by anyone and off only by root (as measured by a user in a
// virtual machine, macOS 27.2; as root it is turned off).
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#define SO_DEFUNCTOK 0x1100
int main(void) {
	int fams[2] = {AF_INET, AF_INET6};
	for (int f = 0; f < 2; f++) {
		int s = socket(fams[f], SOCK_DGRAM, 0);
		int v = -1; socklen_t l = sizeof v;
		int r = getsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &v, &l);
		printf("%d get %d %d %d\n", fams[f], r, v, (int)l);
		short sh = 1;
		r = setsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &sh, sizeof sh);
		printf("short %d %s\n", r, r ? strerror(errno) : "");
		v = 0; r = setsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &v, sizeof v);
		printf("off %d %s\n", r, r ? strerror(errno) : "");
		v = -1; l = sizeof v; getsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &v, &l); printf("now %d\n", v);
		v = 5; r = setsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &v, sizeof v);
		printf("on %d %s\n", r, r ? strerror(errno) : "");
		v = -1; l = sizeof v; getsockopt(s, SOL_SOCKET, SO_DEFUNCTOK, &v, &l); printf("now %d\n", v);
	}
	return 0;
}
