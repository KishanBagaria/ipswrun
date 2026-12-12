// proc_pidfileportinfo uses the open file behind a send right even
// after close. Descriptor-local close flags do not follow that right.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern int fileport_makeport(int, mach_port_t *);
extern int __proc_info(int, int, int, uint64_t, void *, int);

struct record {
	uint32_t flags, status;
	int64_t offset;
	uint32_t type, guard;
	char rest[1176];
	uint64_t sentinel;
};
static int query(int pid, int flavor, mach_port_t name, void *out, int size) {
	int n = __proc_info(6, pid, flavor, name, out, size);
	return n < 0 ? -errno : n;
}
static void check(int fd, int flavor, int size) {
	mach_port_t port;
	struct record a, b;
	memset(&a, 0xff, sizeof a);
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fileport_makeport(fd, &port)) exit(1);
	int pid = getpid();
	if (query(pid, flavor, port, &a, sizeof a) != size || ((char *)&a)[size] != -1) exit(2);
	printf("type %u flags %x status %x offset %lld guard %x\n", a.type,a.flags,a.status,a.offset,a.guard);
	printf("short %d fault %d missing %d bad name %d other right %d\n",
	    query(pid, flavor, port, &b, size-1), query(pid, flavor, port, NULL, size),
	    query(INT32_MAX, flavor, port, &b, size), query(pid, flavor, 0, &b, size),
	    query(pid, flavor, mach_task_self(), &b, size));
	printf("types %d %d %d %d\n", query(pid,1,port,&b,sizeof b),
	    query(pid,flavor==2?6:2,port,&b,sizeof b),query(pid,3,port,&b,sizeof b),query(pid,5,port,&b,sizeof b));
	if (__proc_info(3,pid,3,fd,&b,792) != -1 || errno != ENOTSOCK) exit(7);
	if (close(fd) || query(pid, flavor, port, &b, sizeof b) != size) exit(3);
	printf("after close status %x same %d\n", b.status, b.offset==a.offset && b.type==a.type &&
	    (flavor==2 ? !strcmp(a.rest+152,b.rest+152) : !memcmp(a.rest+136,b.rest+136,16)));
	if (mach_port_deallocate(mach_task_self(),port)) exit(4);
	printf("gone %d\n", query(pid,flavor,port,&b,sizeof b));
}
int main(void) {
	int fds[2];
	if (pipe(fds)) return 5;
	check(fds[0],6,184);
	close(fds[1]);
	char path[1024];
	snprintf(path,sizeof path,"%s/portinfo.XXXXXX",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp");
	int fd=mkstemp(path);
	if (fd<0 || write(fd,"xyz",3)!=3) return 6;
	check(fd,2,1200);
	return unlink(path);
}
