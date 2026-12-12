// bsdthread_ctl validation, cluster requests and workqueue signal policy.
// __pthread_kill with signal zero only queries the caller's own thread.
#include <dispatch/dispatch.h>
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int ctl(int cmd, uint64_t a, uint64_t b, uint64_t c) {
	int r = syscall(SYS_bsdthread_ctl,cmd,a,b,c);
	return r < 0 ? -errno : r;
}

static int allowed(void) {
	int r = syscall(SYS___pthread_kill,pthread_mach_thread_np(pthread_self()),0);
	return r < 0 ? -errno : r;
}

static void priority(int result) {
	integer_t info[5] = {0};
	mach_msg_type_number_t n = POLICY_TIMESHARE_INFO_COUNT;
	int kr = thread_info(pthread_mach_thread_np(pthread_self()),THREAD_SCHED_TIMESHARE_INFO,info,&n);
	struct thread_extended_info more = {0};
	n = THREAD_EXTENDED_INFO_COUNT;
	thread_info(pthread_mach_thread_np(pthread_self()),THREAD_EXTENDED_INFO,(thread_info_t)&more,&n);
	printf(" %d/%d/%d/%d/%d/%d",result,kr,info[1],info[2],more.pth_priority,more.pth_curpri);
}

static void policy(const char *label, int r) {
	unsigned port = pthread_mach_thread_np(pthread_self());
	int data[2] = {-1,-1};
	mach_msg_type_number_t n=2;
	boolean_t usual=0;
	int kr = thread_policy_get(port,9,data,&n,&usual);
	struct thread_basic_info basic={0};
	mach_msg_type_number_t count=THREAD_BASIC_INFO_COUNT;
	thread_info(port,THREAD_BASIC_INFO,(thread_info_t)&basic,&count);
	printf("%s %d %d/%d/%d/%d policy%d\n",label,r,kr,n,data[0],data[1],basic.policy);
}

static void *regular(void *unused) {
	policy("pthread",0);
	policy("qos",ctl(0x100,0x4f5,0,1));
	policy("fixed",ctl(0x100,0,0,4));
	policy("timeshare",ctl(0x100,0,0,8));
	policy("clear",ctl(0x100,0,0,2));
	int importance = 1;
	policy("precedence",thread_policy_set(pthread_mach_thread_np(pthread_self()),THREAD_PRECEDENCE_POLICY,&importance,1));
	policy("after",ctl(0x100,0x4ff,0,1));
	return NULL;
}

static void worker(void *done) {
	policy("worker",0);
	int qos[2] = {3,0};
	policy("worker-direct",thread_policy_set(pthread_mach_thread_np(pthread_self()),9,qos,2));
	policy("worker-fixed",ctl(0x100,0,0,4));
	unsigned port = pthread_mach_thread_np(pthread_self());
	printf("dispatch");
	priority(ctl(0x200,0,0,0));
	for (int i=1; i<=6; i++) priority(ctl(0x400,port,128<<i,0));
	priority(ctl(0x400,port,0x100,0));
	priority(ctl(0x200,0,0,0));
	printf("\n");
	sigset_t mask = 0;
	pthread_sigmask(SIG_SETMASK,NULL,&mask);
	printf("worker mask %x initial %d",mask,allowed());
	for (int i=1; i>=0; i--) {
		int r = ctl(0x1000,i,0,0);
		printf(" toggle%d %d %d",i,r,allowed());
	}
	printf("\n");
	for (int sig=1; sig<=32; sig++) {
		int r = ctl(0x4000,1u<<(sig-1),0,0);
		printf(" %d",r);
	}
	printf(" allowed %d\n",allowed());
	dispatch_semaphore_signal(done);
}

int main(void) {
	unsigned port = pthread_mach_thread_np(pthread_self());
	policy("main",0);
	int data[2] = {-1,-1};
	mach_msg_type_number_t n=2;
	boolean_t usual=1;
	int kr = thread_policy_get(port,9,data,&n,&usual);
	printf("usual %d %d/%d/%d/%d\n",kr,n,usual,data[0],data[1]);
	n=1;
	printf("short %d set %d\n",thread_policy_get(port,9,data,&n,&usual),thread_policy_set(port,9,data,2));
	printf("self %d %d %d %d %d %d\n",ctl(0x100,0,0,1),ctl(0x100,0x800,0,1),
	       ctl(0x100,0x8ef,0,1),ctl(0x100,0,port,2),ctl(0x100,0,port,3),ctl(0x100,0,0,16));
	pthread_t thread;
	if (pthread_create(&thread,NULL,regular,NULL) || pthread_join(thread,NULL)) return 3;
	int cmds[] = {0x10,0x20,0x401,0x402,0x1000};
	for (unsigned i=0; i<sizeof cmds/sizeof *cmds; i++) {
		int cmd = cmds[i];
		printf("cmd%x %d %d %d %d\n",cmd,ctl(cmd,0,0,0),ctl(cmd,port,0,0),
		       ctl(cmd,port,1,0),ctl(cmd,port,0,1));
	}
	for (int flags=0; flags<=9; flags++) {
		printf("parallel%d",flags);
		for (int qos=0; qos<=8; qos++) {
			int r = ctl(0x800,qos,flags,0);
			// Count depends on topology. A cluster count cannot exceed
			// the number of available CPUs of the same class.
			if (r > 0 && (flags & 4)) r = r <= ctl(0x800,qos,flags & ~4,0) ? 1 : -1;
			else if (r > 0) r = 1;
			printf(" %d",r);
		}
		printf("\n");
	}
	printf("other %d %d %d %d %d\n",ctl(0x800,4,0,1),ctl(0x800,4,1ULL<<32,0),
	       ctl(0x800,-1,4,0),ctl(0x800,0x104,0,0)==ctl(0x800,4,0,0),ctl(0x800,4,4,1));
	printf("invalid %d %d %d %d %d\n",ctl(0x80,port,0,1),ctl(0x2000,0,0,0),
	       ctl(0x2000,3,0,0),ctl(0x800,0x100,2,0)==ctl(0x800,0,2,0),ctl(0x800,0xff,0,0));
	uint64_t indexes[] = {0,0,0,0,0,999,0,0};
	int ops[] = {2,1,1,2,2,1,2,2};
	printf("apply");
	for (int i=0; i<8; i++) printf(" %d",ctl(0x2000,ops[i],indexes[i],0));
	printf("\n");
	printf("override %d %d %d %d %d %d\n",ctl(0x200,0,0,0),ctl(0x400,port,0,0),
	       ctl(0x400,port,0x800,0),ctl(0x400,0,0x800,0),ctl(0x40,0,0,0),ctl(0x40,0,0x800,0));
	printf("explicit");
	priority(ctl(0x80,port,77,0));
	for (int i=1; i<=6; i++) priority(ctl(0x40,port,128<<i,i));
	for (int i=6; i>=1; i--) priority(ctl(0x80,port,i,0));
	printf("\n");
	printf("main %d %d %d\n",ctl(0x1000,0,0,0),allowed(),ctl(0x4000,0,1,1));
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_async_f(dispatch_get_global_queue(0,0),done,worker);
	return dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)) != 0;
}
