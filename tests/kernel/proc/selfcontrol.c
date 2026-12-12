// Inspect the policy bits via both proc_pidinfo records. Delay idle sleep
// is enabled by XNU's arm64.MacOSX configuration only.
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
extern int __proc_info(int, int, int, uint64_t, void *, int);
extern int posix_spawnattr_setpcontrol_np(posix_spawnattr_t *, int);
extern char **environ;

static void show(const char *label) {
	uint32_t full[34]={0},shorter[16]={0};
	__proc_info(2,getpid(),3,0,full,sizeof full);
	__proc_info(2,getpid(),13,0,shorter,sizeof shorter);
	int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_PID,getpid()};
	uint32_t raw[256]={0};
	size_t size=sizeof raw;
	sysctl(mib,4,raw,&size,NULL,0);
	printf("%s full %x short %x delay %d\n",label,full[0]&0x40600,shorter[8]&0x40600,!!(raw[8]&0x40000));
}
static void request(int flavor,uint64_t arg) {
	int r=__proc_info(5,getpid(),flavor,arg,NULL,0);
	printf("flavor %d arg %llx result %d",flavor,arg,r<0?-errno:r);
	show("");
}
static int check(pid_t pid) {
	int status=0;
	return pid<0 || waitpid(pid,&status,0)!=pid || status;
}
int main(int argc,char **argv) {
	setvbuf(stdout,NULL,_IONBF,0);
	if(argc>1){show(argv[1]);return 0;}
	request(0,0);
	for(int i=0;i<=4;i++)request(1,i);
	request(1,0x100000001ULL);
	request(4,1);
	pid_t pid=fork();
	if(!pid){
		show("fork");
		request(1,2);
		execl(argv[0],argv[0],"exec",NULL);
		_exit(1);
	}
	if(check(pid))return 2;
	posix_spawnattr_t attr;
	char *args[]={argv[0],"spawn",NULL};
	if(posix_spawnattr_init(&attr)||posix_spawnattr_setpcontrol_np(&attr,3)||
	    posix_spawn(&pid,argv[0],NULL,&attr,args,environ)||check(pid))return 3;
	posix_spawnattr_destroy(&attr);
	request(1,0);
	request(4,0);
	request(5,0);
	request(99,0);
	return 0;
}
