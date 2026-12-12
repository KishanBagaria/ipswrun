// Guest only. The iOS launchd plist declares these two IPv4 localhost
// stream listeners. Connect without sending any application data.
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	const int ports[] = {1083, 1080, 1083};
	pid_t daemon = 0;
	for (int i = 0; i < 3; i++) {
		struct sockaddr_in addr = {.sin_len = sizeof(addr), .sin_family = AF_INET,
		                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(ports[i])};
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) return 2;
		if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
			printf("connect %d errno %d\n", ports[i], errno);
			return 3;
		}
		// A queued connection alone only proves that launchd is listening.
		// The same daemon accepts the first two. Allow for launchd's
		// restart throttle before a replacement accepts the third.
		pid_t pid = 1;
		for (int retry = 0; retry < (i == 2 ? 1600 : 200) && pid == 1; retry++) {
			usleep(10000);
			socklen_t size = sizeof(pid);
			if (getsockopt(fd, IPPROTO_TCP, 0x204, &pid, &size)) return 4;
		}
		if (pid <= 1 || pid == getpid() || (i == 1 && pid != daemon) || (i == 2 && pid == daemon)) return 5;
		daemon = pid;
		printf("%sdaemon accepted guest loopback %d\n", i == 2 ? "replacement " : "", ports[i]);
		close(fd);
		if (i == 1 && kill(daemon, SIGKILL)) return 6;
	}
	return 0;
}
