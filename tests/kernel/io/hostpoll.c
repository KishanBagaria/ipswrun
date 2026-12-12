// Run with a pipe at stdin and a writer that sends data before closing,
// or with /dev/null under matrix.sh. Polling never consumes the bytes.
#include <poll.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static int ask(short events, int timeout) {
	struct pollfd p = {0, events, 0};
	int n = poll(&p, 1, timeout);
	printf("poll %#x returned %d flags %#x\n", events, n, p.revents);
	return p.revents;
}

int main(void) {
	struct stat st;
	if (fstat(0, &st)) return 1;
	if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) {
		puts("ready");
		fflush(stdout);
	}
	if (ask(POLLHUP, 250) & POLLNVAL) return 0;
	int readable = ask(POLLIN, 0);
	ask(POLLHUP, 0);
	if (!(readable & (POLLIN | POLLHUP))) return 0;
	char b[4] = {0};
	ssize_t n = read(0, b, 3);
	printf("read %zd %.3s\n", n, b);
	return 0;
}
