// XNU attaches a filter to either end of an anonymous pipe. The wrong
// direction only reports EOF, even with buffered data or NOTE_LOWAT.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

static void watch(int kq, int fd, int filter, unsigned flags, int low) {
	struct kevent c;
	EV_SET(&c, fd, filter, flags, low ? NOTE_LOWAT : 0, low, NULL);
	if (kevent(kq,&c,1,NULL,0,NULL) != 0) exit(2);
}

static void events(int kq) {
	struct timespec now = {0};
	struct kevent e;
	int n = kevent(kq,NULL,0,&e,1,&now);
	if (n < 0) printf(" error %d",errno);
	else if (!n) printf(" -");
	else printf(" [%d %x %x %ld]",e.filter,e.flags,e.fflags,e.data);
}

static void wrong(int end, unsigned flags) {
	int p[2], kq = kqueue();
	if (kq < 0 || pipe(p)) exit(1);
	int fd = p[end], peer = p[!end], held = dup(peer);
	int filter = end ? EVFILT_READ : EVFILT_WRITE;
	printf("wrong %d flags %x",filter,flags);
	watch(kq,fd,filter,EV_ADD|flags,0);
	events(kq);
	if (held < 0 || write(p[1],"abc",3) != 3) exit(3);
	events(kq);
	watch(kq,fd,filter,EV_ADD|flags,12345);
	close(peer);
	events(kq);
	close(held);
	events(kq);
	events(kq);
	if (!end) {
		char byte;
		if (read(fd,&byte,1) != 1) exit(4);
		events(kq);
	}
	watch(kq,fd,filter,EV_ADD|flags,12345);
	events(kq);
	close(fd);
	events(kq);
	puts("");
	close(kq);
}

static void water(int low) {
	int p[2], r = kqueue(), w = kqueue();
	if (r < 0 || w < 0 || pipe(p)) exit(5);
	static char data[16384];
	printf("low %d",low);
	watch(w,p[1],EVFILT_WRITE,EV_ADD,low);
	watch(r,p[0],EVFILT_READ,EV_ADD,low);
	events(w);
	if (write(p[1],data,1) != 1) exit(6);
	events(w); events(r);
	if (write(p[1],data,sizeof data-1) != sizeof data-1) exit(7);
	events(w); events(r);
	if (read(p[0],data,sizeof data) != sizeof data) exit(8);
	events(w);
	close(p[0]);
	events(w);
	puts("");
	close(p[1]); close(r); close(w);
}

static void capacity(int first) {
	int p[2], kq = kqueue();
	static char data[16384];
	if (kq < 0 || pipe(p)) exit(9);
	printf("split %d",first);
	watch(kq,p[1],EVFILT_WRITE,EV_ADD,0);
	if (first && write(p[1],data,first) != first) exit(10);
	if (write(p[1],data,sizeof data-first) != sizeof data-first) exit(11);
	events(kq);
	if (read(p[0],data,sizeof data) != sizeof data) exit(12);
	events(kq);
	puts("");
	close(p[0]); close(p[1]); close(kq);
}

static void extensions(int flags) {
	int p[2], q = kqueue();
	if (q < 0 || pipe(p)) exit(13);
	struct kevent64_s k, event;
	EV_SET64(&k,p[1],EVFILT_WRITE,EV_ADD|flags,0,0,0,1,45);
	if (kevent64(q,&k,1,NULL,0,0,NULL)) exit(14);
	for (int i=0; i<2; i++) {
		if (i) {
			EV_SET64(&k,p[1],EVFILT_WRITE,EV_ENABLE,0,0,0,93,94);
			if (kevent64(q,&k,1,NULL,0,0,NULL)) exit(15);
		}
		int n = kevent64(q,NULL,0,&event,1,0,&(struct timespec){0});
		printf("ext %x %d %d %llu %llu\n",flags,i,n,n==1 ? event.ext[0] : 0,n==1 ? event.ext[1] : 0);
	}
	close(q); close(p[0]); close(p[1]);
}

int main(void) {
	extensions(0);
	extensions(EV_CLEAR);
	for (int i=0; i<2; i++) {
		wrong(i,0);
		wrong(i,EV_CLEAR);
		wrong(i,EV_ONESHOT);
	}
	water(1); water(16384); water(16385); water(65537);
	capacity(0); capacity(8191); capacity(8192); capacity(8193);
	return 0;
}
