// Save a snapshot with this agent waiting, then restore it with
// --mount /Volumes/Probe=DIR. Read the result in the newly mounted DIR.
#include <stdio.h>
#include <sys/event.h>
#include <sys/mount.h>

int main(void) {
	int q = kqueue();
	struct kevent change, event;
	EV_SET(&change, 7, EVFILT_FS, EV_ADD, VQ_MOUNT, 123, NULL);
	if (kevent(q, &change, 1, &event, 1, NULL) != 1) return 1;
	FILE *out = fopen("/Volumes/Probe/result", "w");
	if (!out) return 2;
	fprintf(out, "ident=%lu flags=%x fflags=%x data=%ld\n",
	        (unsigned long)event.ident, event.flags, event.fflags, (long)event.data);
	return fclose(out) != 0;
}
