// Guest only. Check launchd's reservations without sending traffic or
// starting the service. The same probe runs with and without the job.
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only") || geteuid() || access("/emu/guest", F_OK)) return 1;
	for (int port = 137; port <= 138; port++) {
		for (int i = 0; i < 2; i++) {
			int fd = socket(AF_INET, SOCK_DGRAM, 0);
			if (fd < 0) return 2;
			struct sockaddr_in addr = {.sin_len = sizeof(addr), .sin_family = AF_INET,
			    .sin_addr.s_addr = htonl(i ? INADDR_LOOPBACK : INADDR_ANY), .sin_port = htons(port)};
			errno = 0;
			int r = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
			printf("UDP %d %s bind %d errno %d\n", port, i ? "loopback" : "any", r, errno);
			close(fd);
		}
	}
	return 0;
}
