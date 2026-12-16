// A process that ends itself with a reason (abort_with_payload), as dyld does when a program needs
// a symbol it cannot find, and libsystem when it has seen a crash: how it ends, whether a handler of
// SIGABRT it has runs (and what follows when it returns), and whether blocking or ignoring
// SIGABRT, or making the call from a thread that is not its first, changes that; and that its
// parent and the rest go on. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern void abort_with_payload(uint32_t reason_namespace, uint64_t reason_code, void *payload, uint32_t payload_size,
                               const char *reason_string, uint64_t reason_flags);

#define NAMESPACE 5 // OS_REASON_TEST

static int told[2]; // what a handler of the child's says, if one runs

static void handler(int sig) {
	char byte = 'h';
	write(told[1], &byte, 1);
	_exit(40);
}

static void returns(int sig) {
	char byte = 'h';
	write(told[1], &byte, 1);
}

static void *aborts(void *unused) {
	abort_with_payload(NAMESPACE, 7, NULL, 0, "for a test", 0);
	return NULL;
}

static void child(const char *how) {
	if (!strcmp(how, "handled")) {
		signal(SIGABRT, handler);
	} else if (!strcmp(how, "handled by one that returns")) {
		signal(SIGABRT, returns);
	} else if (!strcmp(how, "blocked")) {
		sigset_t set;
		sigemptyset(&set);
		sigaddset(&set, SIGABRT);
		sigprocmask(SIG_BLOCK, &set, NULL);
	} else if (!strcmp(how, "ignored")) {
		signal(SIGABRT, SIG_IGN);
	} else if (!strcmp(how, "from a thread")) {
		pthread_t t;
		pthread_create(&t, NULL, aborts, NULL);
		sleep(5);
		_exit(50);
	}
	abort_with_payload(NAMESPACE, 7, NULL, 0, "for a test", 0);
	_exit(30);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	const char *hows[] = {"plain", "handled", "handled by one that returns", "blocked", "ignored", "from a thread"};
	for (size_t i = 0; i < sizeof hows / sizeof hows[0]; i++) {
		pipe(told);
		fcntl(told[0], F_SETFL, O_NONBLOCK);
		pid_t pid = fork();
		if (pid == 0) {
			close(told[0]);
			child(hows[i]);
		}
		close(told[1]);
		int status = 0;
		waitpid(pid, &status, 0);
		char byte;
		int handled = read(told[0], &byte, 1) == 1;
		close(told[0]);
		printf("%s: ", hows[i]);
		if (WIFSIGNALED(status)) {
			printf("ended by signal %d, core %d", WTERMSIG(status), WCOREDUMP(status) ? 1 : 0);
		} else if (WIFEXITED(status)) {
			printf("exited %d", WEXITSTATUS(status));
		} else {
			printf("ended otherwise");
		}
		printf("; a handler ran: %s\n", handled ? "yes" : "no");
	}
	printf("the parent goes on\n");
	return 0;
}
