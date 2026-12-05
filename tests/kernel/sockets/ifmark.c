// The marks only root may put on an interface, constrained (SIOCSIFCONSTRAINED), marking for
// quality of service (SIOCSQOSMARKINGENABLED), expensive (SIOCSIFEXPENSIVE) and ultra
// constrained (SIOCSIFULTRACONSTRAINED), and what the interface then says of itself; of the
// loopback, by a user. ifmarkroot.c is this as root.
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static const struct mark {
	const char *is;
	unsigned long get, set, flags;
} marks[] = {
	{"constrained", 0xc02069ccUL, 0xc02069cdUL, 0xc02069ceUL},
	{"marking", 0xc02069b7UL, 0xc02069b5UL, 0xc020698eUL},
	{"expensive", 0xc02069a0UL, 0xc02069a1UL, 0xc020698eUL},
	{"ultra constrained", 0xc02069daUL, 0xc02069dbUL, 0xc02069ceUL},
};
static int s;
static void say(const struct mark *m, const char *what, const char *name) {
	struct ifreq r; memset(&r, 0x55, sizeof r); strlcpy(r.ifr_name, name, sizeof r.ifr_name);
	int g = ioctl(s, m->get, &r); int ge = g ? errno : 0; unsigned long long c = *(unsigned long long *)&r.ifr_ifru;
	memset(&r.ifr_ifru, 0, sizeof r.ifr_ifru);
	int x = ioctl(s, m->flags, &r); int xe = x ? errno : 0;
	printf("%s: %s %s %#llx (errno %d), flags %#llx (errno %d)\n", what, name, m->is, c, ge, *(unsigned long long *)&r.ifr_ifru, xe);
}
static void set(const struct mark *m, const char *name, unsigned to) {
	struct ifreq r; memset(&r, 0, sizeof r); strlcpy(r.ifr_name, name, sizeof r.ifr_name);
	*(unsigned *)&r.ifr_ifru = to;
	int k = ioctl(s, m->set, &r);
	printf("set %s %s to %u: %d (errno %d), left %u\n", name, m->is, to, k, k ? errno : 0, *(unsigned *)&r.ifr_ifru);
}
int main(int argc, char **argv) {
	const char *name = argc > 1 ? argv[1] : "lo0";
	int s4 = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	for (int i = 0; i < 4; i++) {
		const struct mark *m = &marks[i];
		s = s4;
		say(m, "at first", name);
		set(m, name, 1); say(m, "then", name);
		set(m, name, 7); say(m, "then", name);
		set(m, name, 0); say(m, "then", name);
		set(m, "nosuch9", 1);
		s = s6; set(m, name, 1); say(m, "by the other domain", name); set(m, name, 0);
	}
	s = s4; // all at once
	for (int i = 0; i < 4; i++) set(&marks[i], name, 1);
	for (int i = 0; i < 4; i++) say(&marks[i], "all", name);
	set(&marks[0], name, 0); set(&marks[1], name, 0);
	for (int i = 0; i < 4; i++) say(&marks[i], "two", name);
	set(&marks[2], name, 0); set(&marks[3], name, 0);
	say(&marks[0], "of none", "nosuch9"); say(&marks[2], "of none", ""); say(&marks[3], "of none", "nosuch9");
	return 0;
}
