// Threads that wait in kevent on a timer that falls due as they start to wait, over and over: each
// call adds a one-shot timer of a microsecond and asks for one event, and gets that one event. Run on
// several processors (--cpus), where the kernel can find the timer due while the thread that
// just started to wait is still on its processor. It prints the same natively on a Mac as under
// ipswrun, with one processor or several.
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/event.h>
#include <unistd.h>

enum { threads = 4, rounds = 5000 };
static atomic_int wrong, missing;

static void *wait_due(void *arg) {
	long me = (long)arg;
	int kq = kqueue();
	for (int i = 0; i < rounds; i++) {
		struct kevent change, event = {0};
		EV_SET(&change, me, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_USECONDS, 1, 0);
		int n = kevent(kq, &change, 1, &event, 1, NULL);
		if (n != 1)
			atomic_fetch_add(&missing, 1);
		else if (event.filter != EVFILT_TIMER || (long)event.ident != me)
			atomic_fetch_add(&wrong, 1);
	}
	close(kq);
	return NULL;
}

int main(void) {
	pthread_t t[threads];
	for (long i = 0; i < threads; i++)
		pthread_create(&t[i], NULL, wait_due, (void *)i);
	for (int i = 0; i < threads; i++)
		pthread_join(t[i], NULL);
	printf("%d threads, %d waits each on a due timer: %d without the event, %d with another\n",
		threads, rounds, atomic_load(&missing), atomic_load(&wrong));
	return 0;
}
