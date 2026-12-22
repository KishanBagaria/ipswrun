// Reads of a standard input that is a pipe with nothing in it and a writer that has it open: the
// thread that reads waits, and the others, and other processes, go on. tests/feed.sh runs it, and
// writes to the pipe what a "feed" line asks for, or closes it. It prints the same natively on a
// Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern ssize_t read_nocancel(int, void *, size_t) __asm("_read$NOCANCEL");
extern ssize_t readv_nocancel(int, const struct iovec *, int) __asm("_readv$NOCANCEL");

enum { READ, READV, READ_NOCANCEL, READV_NOCANCEL };

struct reader {
	int how, fd;
	size_t size;
	void *to; // instead of data
	ssize_t result;
	int error;
	char data[16];
	pthread_t thread;
};

static volatile int done, handled;

static void *reads(void *arg) {
	struct reader *r = arg;
	char *to = r->to ? r->to : r->data;
	struct iovec pieces[2] = {{to, 2}, {to + 8, r->size - 2}};
	switch (r->how) {
	case READ: r->result = read(r->fd, to, r->size); break;
	case READV: r->result = readv(r->fd, pieces, 2); break;
	case READ_NOCANCEL: r->result = read_nocancel(r->fd, to, r->size); break;
	case READV_NOCANCEL: r->result = readv_nocancel(r->fd, pieces, 2); break;
	}
	r->error = r->result < 0 ? errno : 0;
	__sync_fetch_and_add(&done, 1);
	return NULL;
}

static void start(struct reader *r) { pthread_create(&r->thread, NULL, reads, r); }

static void tell(const char *what, struct reader *r) {
	pthread_join(r->thread, NULL);
	printf("%s: %zd, error %d, \"%.8s\" \"%.8s\"\n", what, r->result, r->error, r->data, r->data + 8);
}

// ticks has this thread go on for a while, and says whether any read has ended meanwhile.
static void ticks(void) {
	int before = done;
	for (int i = 0; i < 3; i++)
		usleep(50000);
	printf("3 ticks, reads ended meanwhile: %d\n", done - before);
}

static void handler(int sig) { handled++; }

static void handle(int flags) {
	struct sigaction act = {.sa_handler = handler, .sa_flags = flags};
	sigaction(SIGUSR1, &act, NULL);
}

int main(void) {
	char buf[16] = "";
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(60);

	ssize_t none = read(0, buf, 0);
	printf("none of nothing: %zd\n", none);
	fcntl(0, F_SETFL, O_NONBLOCK);
	ssize_t n = read(0, buf, 4);
	int error = errno;
	none = read(0, buf, 0);
	printf("no waiting: %zd, again: %d; none: %zd\n", n, error == EAGAIN, none);
	fcntl(0, F_SETFL, 0);

	const char *names[] = {"read", "readv", "read$NOCANCEL", "readv$NOCANCEL"};
	for (int how = READ; how <= READV_NOCANCEL; how++) {
		struct reader r = {.how = how, .size = 8};
		start(&r);
		ticks();
		puts("feed hello");
		tell(names[how], &r);
	}

	struct reader again = {.fd = dup(0), .size = 8};
	start(&again);
	ticks();
	puts("feed abc");
	tell("a duplicate", &again);
	close(again.fd);

	// A child reads, and its parent goes on.
	pid_t child = fork();
	if (child == 0) {
		n = read(0, buf, sizeof buf);
		_exit(n == 5 && !memcmp(buf, "child", 5) ? 7 : 1);
	}
	ticks();
	puts("feed child");
	int status = 0;
	waitpid(child, &status, 0);
	printf("the child: %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);

	// Two wait: what comes for one leaves the other waiting.
	struct reader two[2] = {{.size = 4}, {.size = 4}};
	start(&two[0]);
	start(&two[1]);
	ticks();
	puts("feed wxyz");
	while (done < 6)
		usleep(1000);
	ticks();
	puts("feed wxyz");
	for (int i = 0; i < 2; i++)
		tell("one of two", &two[i]);

	// A signal ends the wait, or has it begin again.
	handle(0);
	struct reader r = {.size = 8};
	start(&r);
	ticks();
	pthread_kill(r.thread, SIGUSR1);
	tell("interrupted", &r);
	handle(SA_RESTART);
	struct reader restarted = {.size = 8};
	start(&restarted);
	ticks();
	pthread_kill(restarted.thread, SIGUSR1);
	ticks();
	printf("handled: %d\n", handled);
	puts("feed later");
	tell("restarted", &restarted);
	struct reader cancelled = {.size = 8};
	start(&cancelled);
	ticks();
	pthread_cancel(cancelled.thread);
	void *how = NULL;
	pthread_join(cancelled.thread, &how);
	printf("cancelled: %d\n", how == PTHREAD_CANCELED);

	// What cannot be given to the one that waited is still there for the next.
	struct reader bad = {.size = 8, .to = mmap(NULL, 16384, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0)};
	start(&bad);
	ticks();
	puts("feed kept");
	tell("nowhere to put it", &bad);
	n = read(0, buf, sizeof buf);
	printf("then: %zd \"%.4s\"\n", n, buf);

	// One reads and one selects: both are told of the end.
	struct reader last[2] = {{.size = 8}, {.size = 8}};
	start(&last[0]);
	start(&last[1]);
	ticks();
	puts("feed");
	fd_set in;
	FD_ZERO(&in);
	FD_SET(0, &in);
	n = select(1, &in, NULL, NULL, NULL);
	printf("select: %zd\n", n);
	for (int i = 0; i < 2; i++)
		tell("at the end", &last[i]);
	return 0;
}
