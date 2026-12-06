// What the EndpointSecurity extension answers a process that tells it of who asks for a right
// (call 25) and of what was decided (call 26), as authd does, where no client has subscribed to
// hear of either: 0, whatever it is given. So of call 42, which tccd makes.
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int __mac_syscall(const char *policy, int call, void *arg);

int main(void) {
	unsigned char zeros[512] = {0};
	static const int calls[] = {25, 26, 42};
	for (int i = 0; i < 3; i++) {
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
