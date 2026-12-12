// Compare available memory with the task footprint as anonymous pages
// enter and leave the task. Ordinary macOS processes have no jetsam limit.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t __memorystatus_available_memory(void);
extern int __proc_info(int,int,int,uint64_t,void*,int);
extern int proc_pid_rusage(int,int,rusage_info_t *);

static uint64_t sample(const char *when) {
	struct rusage_info_v4 ru={0};
	if (proc_pid_rusage(getpid(),4,(rusage_info_t *)&ru)) exit(2);
	uint64_t room=__memorystatus_available_memory();
	printf("%s available %d",when,room!=0);
	if(room) printf(" limit %llu MiB aligned %d",(room+ru.ri_phys_footprint)>>20,
	    ((room+ru.ri_phys_footprint)&0xfffff)==0);
	puts("");
	return room;
}
int main(void) {
	size_t len=4*1024*1024;
	volatile char *p=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_ANON|MAP_PRIVATE,-1,0);
	if(p==MAP_FAILED)return 1;
	uint64_t before = sample("before");
	for(size_t i=0;i<len;i+=getpagesize())p[i]=1;
	uint64_t resident = sample("resident");
	if(munmap((void*)p,len))return 3;
	uint64_t released = sample("released");
	if (before && (resident >= before || released <= resident)) return 5;
	if(__proc_info(8,getpid(),1,1,NULL,0))return 4;
	if (sample("tracked")) return 6;
	return 0;
}
