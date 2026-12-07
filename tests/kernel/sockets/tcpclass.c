// The class of service a socket of the Internet's streams (TCP) keeps for what it carries
// (SO_TRAFFIC_CLASS), as apsd sets it before it connects to Apple's push service: what each number
// becomes, of a fresh socket of each domain, and that a listening, a connected, an accepted and
// one ended both ways say and take what they do. It prints the same natively on a Mac as under
// ipswrun.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#define SO_TRAFFIC_CLASS 0x1086
static void show(int s, const char *what) {
  int v = -1; socklen_t l = sizeof v;
  int r = getsockopt(s, SOL_SOCKET, SO_TRAFFIC_CLASS, &v, &l);
  printf("%s: get %d (%d) len %u\n", what, r ? -errno : 0, v, l);
}
static void set(int s, int v, socklen_t l) {
  long long b = v; int r = setsockopt(s, SOL_SOCKET, SO_TRAFFIC_CLASS, &b, l);
  printf(" set %d len %u: %d\n", v, l, r ? -errno : 0);
}
int main(void) {
  for (int six = 0; six < 2; six++) {
    int s = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    printf("tcp%s\n", six ? "6" : "4");
    show(s, "fresh");
    set(s, 1, 4); show(s, "after 1");
    set(s, 2, 8); show(s, "after 2 len 8");
    set(s, 3, 4); show(s, "after 3");
    set(s, 50, 4); set(s, 0, 2); set(s, 900, 4); show(s, "after 900"); set(s, 1000, 4); set(s, -1, 4);
    set(s, 0, 4); show(s, "after 0");
    close(s);
  }
  int l = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
  bind(l, (void *)&a, sizeof a); listen(l, 1); socklen_t al = sizeof a; getsockname(l, (void *)&a, &al);
  int c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (void *)&a, sizeof a);
  set(l, 700, 4); show(l, "listening after 700");
  set(c, 300, 4); show(c, "connected after 300");
  int acc = accept(l, 0, 0); show(acc, "accepted");
  shutdown(c, SHUT_RDWR); set(c, 400, 4); show(c, "shut");
}
