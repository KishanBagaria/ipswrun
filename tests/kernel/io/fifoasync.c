// A FIFO sends its ioctls to the sockets shared by all opens of each
// end (XNU fifo_vnops.c). Direct SIGIO only to this private process group.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t count;
static char path[512];

static void caught(int sig) { count++; }
static int result(int r) { return r < 0 ? -errno : r; }
static void report(const char *what, int r) {
	int n = count;
	count = 0;
	printf("%s %d io %d\n", what, result(r), n);
}

static int opened(int flags) {
	int fd = open(path, flags | O_NONBLOCK);
	if (fd < 0) exit(2);
	return fd;
}

static int owner(int fd) {
	int v = 123;
	if (ioctl(fd, SIOCGPGRP, &v)) return -errno;
	return v == getpid() ? 1 : v == -getpid() ? -1 : v;
}

static void owners(int fd) {
	int v = getpid(), bad = 0x7fffffff, val = 123;
	report("get", fcntl(fd, F_GETOWN));
	report("set pid", fcntl(fd, F_SETOWN, v));
	report("set group", fcntl(fd, F_SETOWN, -v));
	report("set missing", fcntl(fd, F_SETOWN, bad));
	report("fio set pid", ioctl(fd, FIOSETOWN, &v));
	report("fio set missing", ioctl(fd, FIOSETOWN, &bad));
	report("fio get", ioctl(fd, FIOGETOWN, &val));
	report("tty set", ioctl(fd, TIOCSPGRP, &v));
	report("tty get", ioctl(fd, TIOCGPGRP, &val));
	printf("value %d owner %d\n", val, owner(fd));
	report("bad input", ioctl(fd, FIOASYNC, NULL));
	report("bad owner", ioctl(fd, FIOSETOWN, NULL));
	report("bad tty", ioctl(fd, TIOCSPGRP, NULL));
	report("bad output", ioctl(fd, SIOCGPGRP, NULL));
}

static void check(int side) {
	int r = opened(O_RDONLY), w = opened(O_WRONLY);
	int f = side == 0 ? r : w, me = getpid(), off = 0, on = 1;
	int second = opened(side == 0 ? O_RDONLY : O_WRONLY);
	char buf[4];
	printf("side %d\n",side);
	report("owner", ioctl(f, SIOCSPGRP, &me));
	report("async", fcntl(f,F_SETFL,O_ASYNC|O_NONBLOCK));
	printf("flags %x %x owners %d %d %d\n",fcntl(f,F_GETFL),fcntl(second,F_GETFL),owner(r),owner(w),owner(second));
	report("empty zero write",write(w,"",0));
	report("empty read",read(r,buf,1));
	report("write",write(w,"a",1));
	report("write more",write(w,"b",1));
	report("zero write",write(w,"",0));
	report("zero read",read(r,buf,0));
	report("read",read(r,buf,1));
	report("drain",read(r,buf,1));
	report("disable",ioctl(second,FIOASYNC,&off));
	printf("disabled flags %x %x\n",fcntl(f,F_GETFL),fcntl(second,F_GETFL));
	report("off write",write(w,"c",1));
	report("off read",read(r,buf,1));
	report("enable",ioctl(second,FIOASYNC,&on));
	printf("enabled flags %x %x\n",fcntl(f,F_GETFL),fcntl(second,F_GETFL));
	report("second close",close(second));
	report("on write",write(w,"c",1));
	report("on read",read(r,buf,1));
	report("close peer",close(side == 0 ? w : r));
	int peer = opened(side == 0 ? O_WRONLY : O_RDONLY);
	report("reopen",peer >= 0);
	report("close self",close(f));
	report("close remaining",close(peer));
}

int main(void) {
	if (getpgrp() != getpid() && setpgid(0,0)) return 1;
	if (getpgrp() != getpid() || signal(SIGIO,caught)==SIG_ERR) return 1;
	const char *tmp = getenv("TMPDIR");
	snprintf(path,sizeof path,"%s/fifoasync.%d",tmp ? tmp : "/tmp",getpid());
	if (mkfifo(path,0600)) return 1;
	int both = opened(O_RDWR|O_ASYNC);
	printf("opened %x\n",fcntl(both,F_GETFL));
	owners(both);
	int r = opened(O_RDONLY), w = opened(O_WRONLY), group = -getpgrp(), me = getpid();
	char byte;
	report("both owner",ioctl(both,SIOCSPGRP,&group));
	printf("both owners %d %d %d\n",owner(r),owner(w),owner(both));
	report("at open write",write(w,"x",1));
	report("at open read",read(r,&byte,1));
	report("both enable",fcntl(both,F_SETFL,O_ASYNC));
	report("both write",write(w,"x",1));
	report("both read",read(r,&byte,1));
	report("reader owner",ioctl(r,SIOCSPGRP,&me));
	printf("split owners %d %d %d\n",owner(r),owner(w),owner(both));
	report("close r",close(r));
	report("close w",close(w));
	report("close both",close(both));
	check(0);
	check(1);
	return unlink(path);
}
