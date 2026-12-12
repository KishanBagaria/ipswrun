// PROC_PIDFDPSEMINFO reports open file descriptions plus the name's
// reference. Duplicating an FD and changing the count are independent.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int __proc_info(int, int, int, uint64_t, void *, int);
static char name[31];
struct record {
	uint32_t flags, status;
	int64_t off;
	uint32_t type, guard;
	uint32_t dev;
	uint16_t mode, links;
	uint64_t ino;
	uint32_t uid, gid;
	int64_t times[8], size;
	char rest[40], name[1024];
};
_Static_assert(sizeof(struct record)==1184,"psem_fdinfo");
static int query(int fd,void *b,int len) {
	int n=__proc_info(3,getpid(),4,fd,b,len);
	return n<0?-errno:n;
}
static void show(int fd) {
	struct record r={0};
	int n=query(fd,&r,sizeof r);
	printf("%d flags %x status %x type %u mode %o owner %d refs %lld name %d\n",n,r.flags,r.status,r.type,
	    r.mode,r.uid==geteuid() && r.gid==getegid(),r.size,!strcmp(r.name,name));
}
int main(void) {
	snprintf(name,sizeof name,"/ipswsem.%d",getpid());
	int a=syscall(268,name,O_CREAT|O_EXCL,0600,5);
	if(a<0)return 1;
	show(a);
	int b=syscall(268,name,O_RDWR|O_NONBLOCK,0,0);
	if(b>=0)show(b);
	if(sem_unlink(name))return 2;
	show(a);
	if(b<0)return 3;
	int c=dup(a);
	show(a);
	if(c<0)return 4;
	close(c);
	close(b);
	show(a);
	struct record r;
	printf("short %d fault %d wrong %d\n",query(a,&r,sizeof r-1),query(a,0,sizeof r),query(1,&r,sizeof r));
	close(a);
	printf("closed %d\n",query(a,&r,sizeof r));
	return 0;
}
