// Unprivileged controller. Exercise all get/set option shapes without
// installing providers or asking for access to another controller.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int ctl;
static uint32_t buf[80];
static int option(int fd, int op, void *arg, uint32_t len) {
	int rc = op==1 || op==2 || op==20 || op==30 || op==99
	    ? syscall(508, fd, op, arg, &len) : syscall(509, fd, op, arg, len);
	return rc < 0 ? errno : 0;
}
static void check(int op, int n) {
	memset(buf, 0, sizeof buf);
	printf("opt %d: null %d short %d bad %d zero %d", op, option(ctl,op,NULL,n),
	       option(ctl,op,buf,n-1),option(ctl,op,(void *)1,n),option(ctl,op,buf,n));
	buf[0] = 1;
	printf(" unknown %d\n", option(ctl,op,buf,n));
}
static int bindtest(unsigned flags, int pid, void *key, unsigned len) {
	memset(buf, 0, sizeof buf);
	buf[0]=1;
	buf[5]=flags;
	memcpy(&buf[10], &key, sizeof key);
	buf[12]=len;
	buf[13]=pid;
	return option(ctl,21,buf,56);
}
int main(void) {
	uint64_t init[2]={1,0};
	ctl=syscall(503,init,sizeof init);
	if (ctl < 0) return 1;
	printf("missing %d/%d other %d/%d shared %d\n",option(-2,1,NULL,0),option(-2,21,NULL,0),
	       option(1,1,NULL,0),option(1,21,NULL,0),option(-1,22,NULL,0));
	syscall(508,ctl,1,buf,NULL);
	printf("null length %d",errno);
	syscall(508,ctl,99,buf,(void *)1);
	printf(" bad length %d",errno);
	syscall(508,ctl,99,NULL,(void *)1);
	printf(" skipped %d\n",errno);
	check(1,16); check(2,256); check(20,32); check(30,32);
	check(21,56); check(22,18); check(40,32); check(99,32); check(100,32);
	printf("pid: kernel %d missing %d self %d\n",bindtest(1,0,NULL,0),bindtest(1,-1,NULL,0),bindtest(1,getpid(),NULL,0));
	printf("key: null %d bad %d long %d valid %d\n",bindtest(4,0,NULL,1),bindtest(4,0,(void *)1,1),
	       bindtest(4,0,(void *)1,1025),bindtest(4,0,buf,1));
	return 0;
}
