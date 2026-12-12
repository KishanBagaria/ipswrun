// Guest only. The iOS launchd plist declares these two IPv4 localhost
// stream listeners. Connect without sending any application data.
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	const int ports[] = {1083, 1080};
	pid_t daemon = 0;
	for (int i = 0; i < 2; i++) {
		struct sockaddr_in addr = {.sin_len = sizeof(addr), .sin_family = AF_INET,
		                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(ports[i])};
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) return 2;
		if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
			printf("connect %d errno %d\n", ports[i], errno);
			return 3;
		}
		// A queued connection alone only proves that launchd is listening.
		// Wait for the same daemon to accept both connections.
		pid_t pid = 1;
		for (int retry = 0; retry < 200 && pid == 1; retry++) {
			usleep(10000);
			socklen_t size = sizeof(pid);
			if (getsockopt(fd, IPPROTO_TCP, 0x204, &pid, &size)) return 4;
		}
		if (pid <= 1 || pid == getpid() || (daemon && pid != daemon)) return 5;
		daemon = pid;
		printf("daemon accepted guest loopback %d\n", ports[i]);
		close(fd);
	}
	return 0;
}
