// A file can be open only in a queued SCM_RIGHTS message. Send two
// references to one open file, then change and unlink it before recvmsg.
// Pass --prepare and use the printed name on a new --data-base run to
// exercise copy-up between send and receive.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#define PREFIX "/private/var/tmp/heldfile."

int main(int argc, char **argv) {
	char name[] = PREFIX "XXXXXX";
	if (argc == 2 && strcmp(argv[1], "--prepare")) {
		if (strlen(argv[1]) != sizeof name - 1 || strncmp(argv[1], PREFIX, sizeof PREFIX - 1)
		    || strchr(argv[1] + sizeof PREFIX - 1, '/')) return 1;
		strcpy(name, argv[1]);
	} else {
		int fd = mkstemp(name);
		if (fd < 0 || write(fd, "abcd", 4) != 4 || close(fd)) return 2;
		if (argc == 2) {
			puts(name);
			return 0;
		}
	}
	int pair[2], fd = open(name, O_RDONLY);
	if (fd < 0 || lseek(fd, 1, SEEK_SET) != 1 || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 3;
	int control[5] = {CMSG_LEN(8), SOL_SOCKET, SCM_RIGHTS, fd, fd};
	char ch = 'x';
	struct iovec part = {&ch, 1};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
	if (sendmsg(pair[0], &msg, 0) != 1 || close(fd)) return 4;

	int writer = open(name, O_WRONLY);
	struct stat edited;
	const char key[] = "org.example.heldfile";
	if (writer < 0 || pwrite(writer, "BC", 2, 1) != 2 || fsetxattr(writer, key, "x", 1, 0, 0)
	    || fstat(writer, &edited) || unlink(name) || close(writer)) return 5;

	memset(control, 0, sizeof control);
	if (recvmsg(pair[1], &msg, 0) != 1 || msg.msg_controllen != sizeof control ||
	    control[0] != CMSG_LEN(8) || control[1] != SOL_SOCKET || control[2] != SCM_RIGHTS) return 6;
	int a = control[3], b = control[4];
	struct stat received;
	char x, y, attr = '-';
	if (a == b || fstat(a, &received) || read(a, &x, 1) != 1 || read(b, &y, 1) != 1) return 7;
	ssize_t n = fgetxattr(a, key, &attr, 1, 0, 0);
	int error = n == 1 ? 0 : errno;
	printf("same %d links %u data %c%c offset %lld attr %c (%d)\n",
	       received.st_ino == edited.st_ino, received.st_nlink, x, y,
	       (long long)lseek(a, 0, SEEK_CUR), attr, error);
	return close(a) || close(b) || close(pair[0]) || close(pair[1]);
}
