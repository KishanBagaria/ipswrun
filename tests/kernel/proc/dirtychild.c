// Observe dirty control, shutdown and termination only in our own children.
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __proc_info(int,int,int,uint64_t,void *,int);

static int dirty(int pid,int flavor,int arg) {
	int r=__proc_info(8,pid,flavor,arg,NULL,0);
	return r<0?-errno:r;
}
static int terminate(int pid) {
	int r=__proc_info(7,pid,0,0,NULL,0);
	return r<0?-errno:r;
}
static void run(int mode) {
	int go[2],ready[2];
	if(pipe(go)||pipe(ready))exit(1);
	int pid=fork();
	if(pid<0)exit(2);
	if(pid==0){
		close(go[1]);close(ready[0]);
		int me=getpid();
		if(mode==2||mode==4||mode==5||mode==6){
			if(dirty(me,1,1)||dirty(me,2,1))_exit(20);
		}
		if(mode==5)signal(SIGTERM,SIG_IGN);
		if(write(ready[1],"r",1)!=1)_exit(21);
		char x;
		if(read(go[0],&x,1)!=1)_exit(22);
		if(mode==5 && (dirty(me,1,1)!=-EBUSY || dirty(me,2,1)!=-EBUSY))_exit(23);
		if(mode==2||mode==4||mode==5)dirty(me,2,0);
		_exit(0);
	}
	close(go[0]);close(ready[1]);
	char x;
	if(read(ready[0],&x,1)!=1)exit(3);
	close(ready[0]);
	printf("case %d initial %d",mode,dirty(pid,3,0));
	if(mode==0){
		printf(" early %d",dirty(pid,2,1));
		printf(" track %d",dirty(pid,1,11));
		printf(" get %d",dirty(pid,3,0));
		printf(" clear %d",dirty(pid,4,8));
		printf(" after %d",dirty(pid,3,0));
	}
	if(mode==1||mode==2){
		printf(" track %d",dirty(pid,1,1));
		printf(" set %d",dirty(pid,2,1));
		printf(" get %d",dirty(pid,3,0));
		printf(" repeat %d",dirty(pid,2,1));
		printf(" clean %d",dirty(pid,2,0));
	}
	if(mode==3||mode==4)printf(" shutdown %d",dirty(pid,1,0x21));
	if(mode==5||mode==7||mode==8){
		if(mode==7)dirty(pid,1,1);
		printf(" terminate %d",terminate(pid));
	}
	if(mode!=1&&mode!=3&&mode!=7&&mode!=8)write(go[1],"g",1);
	siginfo_t si;
	if(waitid(P_PID,pid,&si,WEXITED|WNOWAIT))exit(4);
	printf(" zombie %d track %d",dirty(pid,3,0),dirty(pid,1,1));
	int status=0;
	if(waitpid(pid,&status,0)!=pid)exit(5);
	printf(" status %d reaped %d\n",status,dirty(pid,3,0));
	close(go[1]);
}
int main(void){
	setvbuf(stdout,NULL,_IONBF,0);
	printf("self %d zero %d missing %d unknown %d extra %d\n",terminate(getpid()),terminate(0),terminate(INT32_MAX),
	    dirty(getpid(),99,0),dirty(getpid(),1,0x40));
	for(int i=0;i<9;i++)run(i);
	return 0;
}
