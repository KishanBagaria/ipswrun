// Bind only loopback addresses, asking the kernel for an ephemeral port.
// The family byte and the supplied length are independent inputs.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { v4, v6, mapped, only6, onlyMapped };
static const char *label[] = {"v4", "v6", "mapped", "only v6", "only mapped"};

static int open_tcp(int kind, int option) {
	int s = socket(kind == v4 ? AF_INET : AF_INET6, SOCK_STREAM, 0), yes = 1;
	if (s < 0) exit(1);
	if (kind >= only6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes)) exit(2);
	if (option && setsockopt(s, SOL_SOCKET, option, &yes, sizeof yes)) exit(3);
	return s;
}

static struct sockaddr *address(struct sockaddr_storage *space, int kind, uint16_t port, uint32_t scope) {
	memset(space, 0, sizeof *space);
	if (kind == v4) {
		struct sockaddr_in *a = (void *)space;
		a->sin_family = AF_INET;
		a->sin_port = port;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	} else {
		struct sockaddr_in6 *a = (void *)space;
		a->sin6_family = AF_INET6;
		a->sin6_port = port;
		a->sin6_scope_id = scope;
		const char *ip = kind == mapped || kind == onlyMapped ? "::ffff:127.0.0.1" : "::1";
		if (inet_pton(AF_INET6, ip, &a->sin6_addr) != 1) exit(4);
	}
	return (void *)space;
}

static int attempt(int kind, int family, int size, uint32_t scope) {
	int s = open_tcp(kind, 0);
	struct sockaddr_storage space[2] = {0};
	struct sockaddr *a = address(space, kind, 0, scope);
	a->sa_family = family;
	int r = bind(s, family < 0 ? NULL : a, size) ? errno : 0;
	if (!r) {
		struct sockaddr_storage got;
		socklen_t n = sizeof got;
		if (getsockname(s, (void *)&got, &n)) exit(5);
		if (got.ss_family != (kind == v4 ? AF_INET : AF_INET6) ||
		    !((struct sockaddr_in *)&got)->sin_port) exit(6);
		if (kind != v4 && ((struct sockaddr_in6 *)&got)->sin6_scope_id) exit(7);
		if (kind == v4) {
			if (((struct sockaddr_in *)&got)->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) exit(10);
		} else if (memcmp(&((struct sockaddr_in6 *)&got)->sin6_addr,
		    &((struct sockaddr_in6 *)a)->sin6_addr, sizeof(struct in6_addr))) exit(11);
	}
	close(s);
	return r;
}

// Port zero makes connect fail locally. Record whether validation failed
// before or after TCP assigned an ephemeral source port.
static void destination(int kind, int family, int size, uint32_t scope) {
	int s = open_tcp(kind, 0);
	struct sockaddr_storage space[2] = {0}, got;
	struct sockaddr *a = address(space, kind, 0, scope);
	a->sa_family = family;
	int r = connect(s, family < 0 ? NULL : a, size) ? errno : 0;
	socklen_t n = sizeof got;
	if (getsockname(s, (void *)&got, &n)) exit(13);
	printf(" %d%s", r, ((struct sockaddr_in *)&got)->sin_port ? "+" : "");
	close(s);
}

static void rebind(int kind) {
	int s = open_tcp(kind, 0);
	struct sockaddr_storage space;
	struct sockaddr *a = address(&space, kind, 0, 0);
	socklen_t n = kind == v4 ? 16 : 28;
	if (bind(s, a, n)) exit(12);
	a->sa_family = AF_UNIX;
	printf("%s rebind wrong family %d\n", label[kind], bind(s, a, n) ? errno : 0);
	close(s);
}

static int share(int first, int second, int option1, int option2) {
	int a = open_tcp(first, option1), b = open_tcp(second, option2);
	struct sockaddr_storage space;
	if (bind(a, address(&space, first, 0, 0), first == v4 ? 16 : 28)) exit(8);
	socklen_t size = sizeof space;
	if (getsockname(a, (void *)&space, &size)) exit(9);
	uint16_t port = ((struct sockaddr_in *)&space)->sin_port;
	int r = bind(b, address(&space, second, port, 0), second == v4 ? 16 : 28) ? errno : 0;
	close(a);
	close(b);
	return r;
}

static void show_interface(int s, int level, int name) {
	uint32_t index = UINT32_MAX;
	socklen_t n = sizeof index;
	if (getsockopt(s, level, name, &index, &n)) printf(" e%d", errno);
	else {
		if (n != sizeof index) exit(15);
		printf(" %u", index);
	}
}

static void interfaces(int kind, int type, int bound) {
	int s = socket(kind == v4 ? AF_INET : AF_INET6, type, 0), yes = 1;
	if (s < 0) exit(16);
	if (kind == only6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes)) exit(17);
	struct sockaddr_storage space;
	if (bound && bind(s, address(&space, kind, 0, 0), kind == v4 ? 16 : 28)) exit(18);
	for (int six = 0; six <= 1; six++) {
		int level = six ? IPPROTO_IPV6 : IPPROTO_IP;
		int name = six ? IPV6_BOUND_IF : IP_BOUND_IF;
		printf("%s %s %s ip%d", type == SOCK_STREAM ? "tcp" : "udp", label[kind],
		    bound ? "bound" : "new", six ? 6 : 4);
		show_interface(s, level, name);
		uint32_t indices[][2] = {{1, 0}, {1, 2}, {1, 4}, {UINT32_MAX, 4}, {0, 8}};
		for (unsigned i = 0; i < sizeof indices / sizeof *indices; i++) {
			printf(" set%d", setsockopt(s, level, name, indices[i], indices[i][1]) ? errno : 0);
			show_interface(s, level, name);
		}
		putchar('\n');
	}
	close(s);
}

static void inherited(int kind) {
	int server = open_tcp(kind, 0), client = open_tcp(kind, 0);
	int level = kind == v4 ? IPPROTO_IP : IPPROTO_IPV6;
	int name = kind == v4 ? IP_BOUND_IF : IPV6_BOUND_IF;
	int one = 1;
	if (setsockopt(server, level, name, &one, sizeof one)) exit(19);
	struct sockaddr_storage space;
	struct sockaddr *a = address(&space, kind, 0, 0);
	socklen_t n = kind == v4 ? 16 : 28;
	if (bind(server, a, n) || getsockname(server, a, &n) || listen(server, 1)) exit(20);
	if (connect(client, a, n)) exit(21);
	int accepted = accept(server, NULL, NULL);
	if (accepted < 0) exit(22);
	printf("%s accepted and client", label[kind]);
	show_interface(accepted, level, name);
	show_interface(client, level, name);
	putchar('\n');
	close(accepted);
	close(client);
	close(server);
}

int main(void) {
	for (int k = v4; k <= only6; k++) {
		for (int b = k == mapped; b <= 1; b++) {
			interfaces(k, SOCK_STREAM, b);
			interfaces(k, SOCK_DGRAM, b);
		}
	}
	inherited(v4);
	inherited(v6);
	int sizes[] = {0, 1, 2, 8, 15, 16, 17, 21, 23, 24, 27, 28, 29, 32, 128, 129, 255, 256};
	int families[] = {-1, AF_UNSPEC, AF_INET, AF_INET6, AF_UNIX, 255};
	for (int k = v4; k <= onlyMapped; k++) {
		for (unsigned i = 0; i < sizeof families / sizeof *families; i++) {
			printf("%s family %d", label[k], families[i]);
			for (unsigned j = 0; j < sizeof sizes / sizeof *sizes; j++)
				printf(" %d", attempt(k, families[i], sizes[j], 0));
			printf("\n%s connect family %d", label[k], families[i]);
			for (unsigned j = 0; j < sizeof sizes / sizeof *sizes; j++)
				destination(k, families[i], sizes[j], 0);
			putchar('\n');
		}
		if (k != v4) printf("%s scopes 1 and invalid %d %d\n", label[k],
		    attempt(k, AF_INET6, 28, 1), attempt(k, AF_INET6, 28, UINT32_MAX));
		if (k != v4) {
			printf("%s connect scopes", label[k]);
			destination(k, AF_INET6, 28, 1);
			destination(k, AF_INET6, 28, UINT32_MAX);
			putchar('\n');
		}
		if (k != onlyMapped) rebind(k);
	}
	int options[] = {0, SO_REUSEADDR, SO_REUSEPORT};
	for (int a = v4; a <= only6; a++) {
		for (int b = v4; b <= only6; b++) {
			printf("%s then %s", label[a], label[b]);
			for (int i = 0; i < 3; i++)
				for (int j = 0; j < 3; j++) printf(" %d", share(a, b, options[i], options[j]));
			putchar('\n');
		}
	}
	return 0;
}
