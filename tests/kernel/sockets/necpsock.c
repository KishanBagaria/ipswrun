// The NECP client a socket is given to (SO_NECP_CLIENTUUID, 0x1111) and the one it listens for
// (SO_NECP_LISTENUUID, 0x1120): asked and told of UDP's and TCP's sockets with no client, with
// one that is no client of the process, and with a client the process made. It prints the
// same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int necp_open(int flags);
int necp_client_action(int fd, uint32_t action, unsigned char *id, size_t id_len, uint8_t *buffer, size_t buffer_len);
static unsigned char client[16];
static void get(int s, int o) {
	unsigned char b[32]; socklen_t l = sizeof b; memset(b, 0xaa, sizeof b);
	int r = getsockopt(s, SOL_SOCKET, o, b, &l);
	if (r) printf(" asked: E%d;", errno); else printf(" asked: %u bytes, %s;", l, l == 16 && !memcmp(b, client, 16) && client[0] ? "the client's" : l == 16 && !memcmp(b, (char[16]){0}, 16) ? "nothing" : "another's");
}
static void set(int s, int o, const void *v, socklen_t l, const char *what) { int r = setsockopt(s, SOL_SOCKET, o, v, l); printf(" told %s: ", what); if (r) printf("E%d;", errno); else printf("0;"); }
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	unsigned char none[16] = {0}, unknown[17]; memset(unknown, 0x5a, sizeof unknown);
	static const struct { int family, type; const char *name; } kinds[] = {{AF_INET, SOCK_DGRAM, "UDP of the older domain"}, {AF_INET6, SOCK_DGRAM, "UDP of the newer"}, {AF_INET, SOCK_STREAM, "TCP of the older"}, {AF_INET6, SOCK_STREAM, "TCP of the newer"}};
	for (int made = 0; made < 2; made++) {
		if (made) {
			int nf = necp_open(0); uint8_t p[5 + sizeof(struct sockaddr_in)]; struct sockaddr_in a = {sizeof a, AF_INET, htons(9), {htonl(INADDR_LOOPBACK)}}; uint32_t n = sizeof a;
			p[0] = 13; memcpy(p + 1, &n, 4); memcpy(p + 5, &a, sizeof a); // NECP_CLIENT_PARAMETER_REMOTE_ADDRESS
			int r = necp_client_action(nf, 1, client, 16, p, sizeof p); // NECP_CLIENT_ACTION_ADD
			printf("a client is made: %s, %s\n", nf < 0 ? "no descriptor" : "a descriptor", r ? "refused" : "added");
		}
		for (int k = 0; k < 4; k++) for (int o = 0x1111; o <= 0x1120; o += 0x1120 - 0x1111) {
			int s = socket(kinds[k].family, kinds[k].type, 0);
			printf("%s, %#x, %s:", kinds[k].name, o, made ? "with a client" : "with none"); get(s, o);
			if (!made) { set(s, o, unknown, 4, "4 bytes"); set(s, o, unknown, 17, "17 bytes"); set(s, o, none, 16, "nothing"); get(s, o); set(s, o, unknown, 16, "an unknown"); get(s, o); }
			else { set(s, o, client, 16, "the client"); get(s, o); set(s, o, client, 16, "it again"); get(s, o); set(s, o, unknown, 16, "an unknown"); get(s, o); set(s, o, client, 16, "the client"); set(s, o, none, 16, "nothing"); get(s, o);
				int t = socket(kinds[k].family, kinds[k].type, 0); set(t, o, client, 16, "the client, a second socket"); get(t, o); close(t); }
			printf("\n"); close(s);
		}
	}
	return 0;
}
