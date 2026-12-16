// Who may bind a port below 1024: on macOS root alone at one address, and anyone at every address
// of the machine. On macOS 27.3 "::ffff:0.0.0.0" was bound for udp too, which the emulator stops at.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void try(int kind, int domain, const char *at, int port) {
	struct sockaddr_in four = {sizeof four, AF_INET, htons(port)};
	struct sockaddr_in6 six = {sizeof six, AF_INET6, htons(port)};
	inet_pton(domain, at, domain == AF_INET ? (void *)&four.sin_addr : (void *)&six.sin6_addr);
	int s = socket(domain, kind, 0);
	int got = bind(s, domain == AF_INET ? (void *)&four : (void *)&six, domain == AF_INET ? sizeof four : sizeof six);
	printf("%s %s: %s\n", kind == SOCK_STREAM ? "tcp" : "udp", at, got ? strerror(errno) : "bound");
	close(s);
}

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	int kinds[] = {SOCK_STREAM, SOCK_DGRAM};
	for (int i = 0; i < 2; i++) {
		try(kinds[i], AF_INET, "0.0.0.0", 881);
		try(kinds[i], AF_INET, "127.0.0.1", 882);
		try(kinds[i], AF_INET6, "::", 883);
		try(kinds[i], AF_INET6, "::1", 884);
		if (kinds[i] == SOCK_STREAM) try(kinds[i], AF_INET6, "::ffff:0.0.0.0", 885);
		try(kinds[i], AF_INET6, "::ffff:127.0.0.1", 886);
	}
}
