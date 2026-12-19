// What the EndpointSecurity extension answers a process that tells it of something its clients
// may subscribe to hear of (libEndpointSecuritySystem's ess_notify_*: an authentication, a
// session's login, lock and logout, ssh's and login's, screen sharing's, a background item's, a
// profile's, su's and sudo's, a right asked for and decided, a change to a user or group, TCC's,
// what XProtect found), where no client has subscribed: 0, whatever it is given.
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int __mac_syscall(const char *policy, int call, void *arg);

int main(void) {
	unsigned char zeros[512] = {0};
	static const int calls[] = {4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 42};
	for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
		int call = calls[i];
		errno = 0;
		int r = __mac_syscall("EndpointSecurity", call, NULL);
		printf("call %d of nothing: %d errno %d\n", call, r, r ? errno : 0);
		errno = 0;
		r = __mac_syscall("EndpointSecurity", call, (void *)8);
		printf("call %d of nowhere: %d errno %d\n", call, r, r ? errno : 0);
		errno = 0;
		r = __mac_syscall("EndpointSecurity", call, zeros);
		printf("call %d of zeros: %d errno %d\n", call, r, r ? errno : 0);
	}
	return 0;
}
