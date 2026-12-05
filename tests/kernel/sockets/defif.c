// The interface that addresses of the newer domain with no route are taken to be on
// (SIOCSDEFIFACE_IN6, SIOCGDEFIFACE_IN6): what a socket of each domain is told of it, by an
// interface's name and of none, and what a user and root may set it to. It prints the same
// natively on a Mac, and as root in a virtual one (defifroot), as under ipswrun.
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
struct ndif { char name[16]; unsigned long index; };
#define SET 0xc0186955ul
#define GET 0xc0186956ul
static int six, four;
static void get(const char *what, int s, const char *name) {
	struct ndif r; memset(&r, 0xaa, sizeof r); memset(r.name, 0, 16); strlcpy(r.name, name, 16);
	errno = 0; int e = ioctl(s, GET, &r);
	if (e < 0) printf("read by %s of '%s': errno %d\n", what, name, errno);
	else printf("read by %s of '%s': %s\n", what, name, r.index == 0 ? "none" : r.index == if_nametoindex("lo0") ? "lo0" : "another");
}
static void set(const char *what, int s, const char *name, unsigned long index, const char *called) {
	struct ndif r; memset(&r, 0, sizeof r); strlcpy(r.name, name, 16); r.index = index;
	errno = 0; int e = ioctl(s, SET, &r);
	printf("set by %s of '%s' to %s: %d (errno %d)\n", what, name, called, e, e < 0 ? errno : 0);
}
int main(void) {
	six = socket(AF_INET6, SOCK_DGRAM, 0); four = socket(AF_INET, SOCK_DGRAM, 0);
	unsigned long lo = if_nametoindex("lo0");
	printf("as %s\n", geteuid() ? "a user" : "root");
	struct ndif was; memset(&was, 0, sizeof was); strlcpy(was.name, "lo0", 16); ioctl(six, GET, &was);
	get("an IPv6 socket", six, "lo0"); get("an IPv6 socket", six, ""); get("an IPv6 socket", six, "nope0");
	get("an IPv4 socket", four, "lo0");
	get("an IPv4 socket", four, "nope0"); set("an IPv4 socket", four, "nope0", lo, "lo0");
	set("an IPv6 socket", six, "nope0", lo, "lo0");
	set("an IPv6 socket", six, "", lo, "lo0");
	set("an IPv4 socket", four, "lo0", lo, "lo0");
	set("an IPv6 socket", six, "lo0", 99999, "an interface there is none of");
	set("an IPv6 socket", six, "lo0", 0x100000000ul + lo, "lo0 with a bit above the first 32");
	get("an IPv6 socket", six, "lo0");
	set("an IPv6 socket", six, "lo0", lo, "lo0"); get("an IPv6 socket", six, "lo0");
	set("an IPv6 socket", six, "lo0", 0, "none"); get("an IPv6 socket", six, "lo0");
	set("an IPv6 socket", six, "lo0", was.index, "what it was"); get("an IPv6 socket", six, "lo0");
	return 0;
}
