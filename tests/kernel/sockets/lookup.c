// What a program that looks a name up asks before it has an answer, and the answer: the
// sandbox, whether it may do this and that (libinfo asks of process-fork); a socket of the
// local domain told that the kernel may take it from a sleeping process, as libsystem_dnssd
// tells its own; and localhost by getaddrinfo, getnameinfo and gethostbyname. The addresses
// are said in the order of their kinds and not as they were given: which comes first is a
// machine's own history of them. It prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int sandbox_check(pid_t pid, const char *operation, int type, ...);

static void found(const char *name, int family, int flags) {
	struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_family = family, .ai_flags = flags}, *list;
	int e = getaddrinfo(name, "80", &hints, &list);
	printf("%s", name ? name : "no name");
	if (family)
		printf(" of the family %d", family);
	if (e) {
		printf(": %s; ", gai_strerror(e));
		return;
	}
	char four[64] = "", six[64] = "";
	int others = 0;
	for (struct addrinfo *p = list; p; p = p->ai_next) {
		char *into = p->ai_family == AF_INET ? four : p->ai_family == AF_INET6 ? six : NULL;
		if (!into || *into)
			others++;
		else
			getnameinfo(p->ai_addr, p->ai_addrlen, into, 64, NULL, 0, NI_NUMERICHOST);
	}
	printf(": %s%s%s, and %d more; ", four, *four && *six ? " and " : "", six, others);
	freeaddrinfo(list);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	static const char *operations[] = {"process-fork", "process-exec*", "process-exec", "process-info*", "signal", "sysctl-read", "file-read*", "file-read-metadata", "file-write-data", "file-ioctl", "network*", "network-inbound", "network-bind", "network-outbound", "network-outbound*", "mach-lookup", "mach-register", "ipc-posix-shm", "user-preference-read", "system-info", "system-socket", "pseudo-tty", "default", "Process-Fork", "process-fork ", "file", ""};
	printf("the sandbox, asked whether this process may:");
	for (unsigned i = 0; i < sizeof operations / sizeof *operations; i++) {
		errno = 0;
		int r = sandbox_check(getpid(), operations[i], 0);
		printf(" \"%s\" %s;", operations[i], r == 0 ? "yes" : errno == EINVAL ? "is no operation" : strerror(errno));
	}
	printf("\n");

	int s = socket(AF_UNIX, SOCK_STREAM, 0), v = -1, one = 1;
	socklen_t len = sizeof v;
	int r = getsockopt(s, SOL_SOCKET, 0x1100, &v, &len); // SO_DEFUNCTOK
	printf("a socket of the local domain may be taken from a sleeping process at first: %d (%s)", v, r ? strerror(errno) : "said");
	r = setsockopt(s, SOL_SOCKET, 0x1100, &one, sizeof one);
	v = -1, len = sizeof v;
	getsockopt(s, SOL_SOCKET, 0x1100, &v, &len);
	long eight = 1;
	printf("; told so: %s, then %d; told to make no signal in 8 bytes: %s\n", r ? strerror(errno) : "done", v, setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &eight, sizeof eight) ? strerror(errno) : "done");
	close(s);

	printf("found by getaddrinfo: ");
	found("localhost", 0, 0);
	found("localhost", AF_INET, 0);
	found("127.0.0.1", 0, 0);
	found("127.0.0.2", 0, 0);
	found("::1", 0, 0);
	found(NULL, AF_INET, AI_PASSIVE);
	found("0.0.0.0", 0, 0);
	printf("\n");
	struct sockaddr_in at = {.sin_len = sizeof at, .sin_family = AF_INET, .sin_port = htons(80), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	char host[128] = "", service[64] = "";
	int e = getnameinfo((struct sockaddr *)&at, sizeof at, host, sizeof host, service, sizeof service, 0);
	printf("127.0.0.1 at the port 80 is named: %s, %s and %s", e ? gai_strerror(e) : "done", host, service);
	struct hostent *h = gethostbyname("localhost");
	printf("; gethostbyname of localhost: %s\n", h ? inet_ntoa(*(struct in_addr *)h->h_addr) : hstrerror(h_errno));
	return 0;
}
