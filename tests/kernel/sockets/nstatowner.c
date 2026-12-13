// Matrix only. Never subscribe to host traffic. In the isolated guest,
// the only UDP socket is shared by a parent and its child.
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

struct ctl_info { unsigned id; char name[96]; };
struct sockaddr_ctl {
	unsigned char len, family;
	unsigned short system;
	unsigned id, unit, reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)

struct header { uint64_t context; uint32_t kind; uint16_t size, flags; };
struct query { struct header h; uint64_t ref; };

static int success(int fd) {
	struct header h;
	return recv(fd, &h, sizeof h, MSG_DONTWAIT) != sizeof h ||
	    h.context != 77 || h.kind || h.size != sizeof h || h.flags;
}

static int watch_parent(const uint8_t *uuid) {
	int fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	struct ctl_info i = {.name = "com.apple.network.statistics"};
	if (ioctl(fd, CTLIOCGINFO, &i)) return -1;
	struct sockaddr_ctl to = {sizeof to, AF_SYSTEM, 2, i.id};
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return -1;
	struct { struct header h; uint64_t filter, events; unsigned provider, pid; unsigned char uuid[16]; }
	    watch = {.h = {77, 1002, sizeof watch}, .filter = 1ULL << 32, .provider = 4, .pid = getpid()};
	if (uuid) {
		watch.filter |= 1ULL << 34;
		memcpy(watch.uuid, uuid, sizeof watch.uuid);
	}
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch) return -1;
	// SRC_ADDED precedes the success reply even for a nonmatching PID.
	struct { struct header h; uint64_t ref; unsigned provider, reserved; } added;
	if (recv(fd, &added, sizeof added, MSG_DONTWAIT) != sizeof added ||
	    added.h.kind != 10001 || added.ref != 1 || added.provider != 4 || success(fd)) return -1;
	return fd;
}

static int filtered(int fd) {
	struct query q = {{77, 1004, sizeof q, 0}, 1};
	struct { struct header h; unsigned error, pad; struct query echoed; } err;
	if (send(fd, &q, sizeof q, 0) != sizeof q ||
	    recv(fd, &err, sizeof err, MSG_DONTWAIT) != sizeof err || err.h.kind != 1 ||
	    err.h.context != 77 || err.error != ENOENT || memcmp(&q, &err.echoed, sizeof q)) return 1;
	q.ref = UINT64_MAX;
	return send(fd, &q, sizeof q, 0) != sizeof q || success(fd);
}

static int removed(int fd) {
	struct query msg;
	return recv(fd, &msg, sizeof msg, MSG_DONTWAIT) != sizeof msg ||
	    msg.h.kind != 10002 || msg.h.flags != 16 || msg.h.context || msg.ref != 1;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--isolated-guest") || getuid() != 0) return 2;
	int udp = socket(AF_INET, SOCK_DGRAM, 0);
	if (udp < 0) return 1;
	int before = watch_parent(NULL);
	struct query q = {{77, 1004, sizeof q, 0}, 1};
	struct { struct header h; uint64_t ref; unsigned char rest[120]; } report;
	if (before < 0 || send(before, &q, sizeof q, 0) != sizeof q ||
	    recv(before, &report, sizeof report, MSG_DONTWAIT) != sizeof report ||
	    report.h.kind != 10004 || report.h.context != 77 || report.ref != 1) return 1;
	puts("creator sees UDP counts");
	fflush(stdout);

	// soreceive updates last_pid before checking the empty receive queue.
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		char byte;
		_exit(recv(udp, &byte, 1, MSG_DONTWAIT) != -1 || errno != EAGAIN);
	}
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
	int after = watch_parent(NULL);
	if (after < 0 || filtered(before) || filtered(after)) return 1;
	puts("child receive hides counts for both parent watches");
	// The child has the same executable. PID and UUID filters are alternatives.
	const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0);
	const struct load_command *cmd = (const struct load_command *)(mh+1);
	const uint8_t *uuid = NULL;
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		if (cmd->cmd == LC_UUID) uuid = ((const struct uuid_command *)cmd)->uuid;
		cmd = (const struct load_command *)((const uint8_t *)cmd + cmd->cmdsize);
	}
	if (!uuid) return 2;
	int either = watch_parent(uuid);
	if (either < 0 || send(either, &q, sizeof q, 0) != sizeof q ||
	    recv(either, &report, sizeof report, MSG_DONTWAIT) != sizeof report ||
	    report.h.kind != 10004 || report.h.context != 77 || report.ref != 1) return 1;
	puts("child executable UUID matches despite different PID");
	close(either);
	if (close(udp) || removed(before) || removed(after)) return 1;
	puts("both watches receive filtered removal");
	close(before);
	close(after);
	return 0;
}
