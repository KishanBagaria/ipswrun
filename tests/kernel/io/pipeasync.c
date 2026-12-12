// XNU sys_pipe.c pipeselwakeup notifies an endpoint's SIGIO owner.
// This probe assigns only its own PID and never signals a process group.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile sig_atomic_t count, code, sender, uid, status;

static void caught(int sig, siginfo_t *si, void *ctx) {
	count++;
	code = si->si_code;
	sender = si->si_pid;
	uid = si->si_uid;
	status = si->si_status;
}

static int result(long value) { return value < 0 ? -errno : (int)value; }
static void calls(const char *label, long r) {
	int n = count;
	count = 0;
	printf("%s %d io %d",label,result(r),n);
	if (n) printf(" code %d pid %s uid %s status %d",code,sender == 0 ? "zero" : sender == getpid() ? "self" : "other",
	              uid == 0 ? "zero" : uid == getuid() ? "self" : "other",status);
	puts("");
}

static void owner(int fd) {
	int a = 1234, b = 1234;
	errno = 0;
	int f = fcntl(fd,F_GETOWN), err = errno;
	int fio = result(ioctl(fd,FIOGETOWN,&a));
	int tty = result(ioctl(fd,TIOCGPGRP,&b));
	printf("get %d errno %d fio %d/%d tty %d/%d\n",f == -getpid() ? -1 : f,err,
	       fio,a == -getpid() ? -1 : a,tty,b == getpid() ? 1 : b);
}

static void raw(int fd) {
	register long x0 asm("x0") = fd, x1 asm("x1") = F_GETOWN, x2 asm("x2") = 0, x16 asm("x16") = 92;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1) : "r"(x2), "r"(x16) : "cc", "memory");
	printf("raw signed %d low %d carry %u\n", x0 == -getpid(), (int)x0 == -getpid(), carry);
}

static void check(int side) {
	int p[2], on=1, off=0, me=getpid();
	char data[8];
	if (pipe(p)) exit(1);
	int fd=p[side], dupfd=dup(fd);
	if (dupfd<0) exit(2);
	printf("side %d\n",side);
	owner(fd);
	calls("asynchronous",fcntl(fd,F_SETFL,O_ASYNC|O_NONBLOCK));
	calls("no owner",write(p[1],"a",1));
	calls("owner",fcntl(dupfd,F_SETOWN,me));
	owner(fd);
	owner(p[!side]);
	raw(fd);
	printf("flags %x %x\n",fcntl(fd,F_GETFL)&(O_ASYNC|O_NONBLOCK),fcntl(dupfd,F_GETFL)&(O_ASYNC|O_NONBLOCK));
	calls("write",write(p[1],"bc",2));
	calls("write zero",write(p[1],"",0));
	calls("read",read(p[0],data,1));
	calls("read zero",read(p[0],data,0));
	calls("drain",read(p[0],data,2));
	if (fcntl(p[0],F_SETFL,fcntl(p[0],F_GETFL)|O_NONBLOCK)) exit(3);
	calls("empty read",read(p[0],data,1));
	calls("disable",ioctl(dupfd,FIOASYNC,&off));
	printf("disabled %d\n",!!(fcntl(fd,F_GETFL)&O_ASYNC));
	calls("disabled write",write(p[1],"d",1));
	calls("disabled read",read(p[0],data,1));
	calls("reset",fcntl(fd,F_SETOWN,0));
	owner(fd);
	calls("ioctl owner",ioctl(dupfd,FIOSETOWN,&me));
	owner(fd);
	calls("tty owner",ioctl(fd,TIOCSPGRP,&me));
	calls("enable",ioctl(fd,FIOASYNC,&on));
	printf("enabled %d\n",!!(fcntl(dupfd,F_GETFL)&O_ASYNC));
	calls("close dup",close(dupfd));
	calls("enabled write",write(p[1],"e",1));
	calls("enabled read",read(p[0],data,1));
	calls("close peer",close(p[!side]));
	calls("close self",close(fd));
}

static void full(void) {
	static char buf[65536];
	int p[2];
	if (pipe(p)) exit(5);
	for (int i=0; i<2; i++) {
		if (fcntl(p[i],F_SETOWN,getpid()) || fcntl(p[i],F_SETFL,O_ASYNC|O_NONBLOCK)) exit(6);
	}
	calls("empty write zero",write(p[1],buf,0));
	calls("fill",write(p[1],buf,sizeof buf));
	calls("full write",write(p[1],buf,1));
	calls("full read zero",read(p[0],buf,0));
	calls("partial drain",read(p[0],buf,1));
	calls("no room",write(p[1],buf,2));
	calls("disable reader",fcntl(p[0],F_SETFL,0));
	calls("last byte",write(p[1],buf,1));
	calls("reader closed",close(p[0]));
	calls("writer closed",close(p[1]));
}

// sys_generic.c copies in IOC_IN before changing the fileglob. FIOGETOWN
// has its own switch branch that does not do the usual IOC_OUT copyout.
static void badpointers(void) {
	int p[2];
	size_t page = getpagesize();
	char *mem = mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
	if (mem == MAP_FAILED || mprotect(mem+page,page,PROT_NONE) || pipe(p)) exit(7);
	if (fcntl(p[0],F_SETOWN,getpid()) || fcntl(p[0],F_SETFL,O_ASYNC|O_NONBLOCK)) exit(8);
	void *bad[] = {NULL, mem+page, mem+page-2};
	unsigned long commands[] = {FIOASYNC,TIOCSPGRP,FIOSETOWN,TIOCGPGRP,FIOGETOWN};
	for (int i=0; i<3; i++) {
		printf("bad %d",i);
		for (int j=0; j<5; j++) {
			int rc = result(ioctl(p[0],commands[j],bad[i]));
			int owner = fcntl(p[0],F_GETOWN);
			int flags = fcntl(p[0],F_GETFL);
			printf(" %d/%d",rc,owner == -getpid() && (flags&(O_ASYNC|O_NONBLOCK)) == (O_ASYNC|O_NONBLOCK));
		}
		puts("");
	}
	calls("after faults",write(p[1],"x",1));
	if (fcntl(p[0],F_SETFL,0)) exit(9);
	close(p[0]); close(p[1]); munmap(mem,2*page);
}

int main(void) {
	struct sigaction action = {.sa_sigaction=caught, .sa_flags=SA_SIGINFO|SA_RESTART};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGIO,&action,NULL)) return 4;
	check(0);
	check(1);
	full();
	badpointers();
	return 0;
}
