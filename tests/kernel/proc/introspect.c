// Task/thread and process introspection: task_threads (3402), thread_info flavor 4
// (THREAD_IDENTIFIER_INFO), sysctl kern.procargs (38), and kern.proc filters
// KERN_PROC_SESSION (3) and KERN_PROC_TTY (4). Prints the same natively on macOS 27.2.1
// as under ipswrun (macOS and iOS).
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <util.h>

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int worker_ready = 0;
static int worker_done = 0;
static mach_port_t worker_port = MACH_PORT_NULL;
static uint64_t worker_tid = 0;
static uintptr_t worker_self = 0;

static void *worker_fn(void *arg) {
	(void)arg;
	worker_port = mach_thread_self();
	pthread_threadid_np(NULL, &worker_tid);
	worker_self = (uintptr_t)pthread_self();
	pthread_mutex_lock(&mu);
	worker_ready = 1;
	pthread_cond_signal(&cv);
	while (!worker_done)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);
	return NULL;
}

int main(int argc, char **argv) {
	(void)argc;
	setvbuf(stdout, NULL, _IOLBF, 0);

	// 1. task_threads + THREAD_IDENTIFIER_INFO (flavor 4).
	mach_port_t main_port = mach_thread_self();
	uint64_t main_tid = 0;
	pthread_threadid_np(NULL, &main_tid);
	uintptr_t main_self = (uintptr_t)pthread_self();

	pthread_t wt;
	if (pthread_create(&wt, NULL, worker_fn, NULL) != 0)
		return 1;
	pthread_mutex_lock(&mu);
	while (!worker_ready)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);

	thread_act_array_t list = NULL;
	mach_msg_type_number_t count = 0;
	kern_return_t kr = task_threads(mach_task_self(), &list, &count);
	int saw_main = 0, saw_worker = 0;
	int main_ok = 0, worker_ok = 0;
	int short_kr = -1;
	if (kr == KERN_SUCCESS) {
		for (mach_msg_type_number_t i = 0; i < count; i++) {
			thread_identifier_info_data_t info;
			mach_msg_type_number_t icnt = THREAD_IDENTIFIER_INFO_COUNT;
			kern_return_t ikr = thread_info(list[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&info, &icnt);
			if (i == 0) {
				mach_msg_type_number_t scnt = THREAD_IDENTIFIER_INFO_COUNT - 1;
				short_kr = thread_info(list[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&info, &scnt);
			}
			if (list[i] == main_port) {
				saw_main = 1;
				if (ikr == KERN_SUCCESS && icnt == THREAD_IDENTIFIER_INFO_COUNT &&
				    info.thread_id == main_tid &&
				    info.thread_handle > main_self && info.thread_handle - main_self < 0x1000 &&
				    info.dispatch_qaddr > info.thread_handle && info.dispatch_qaddr - info.thread_handle < 0x400)
					main_ok = 1;
			}
			if (list[i] == worker_port) {
				saw_worker = 1;
				if (ikr == KERN_SUCCESS && icnt == THREAD_IDENTIFIER_INFO_COUNT &&
				    info.thread_id == worker_tid &&
				    info.thread_handle > worker_self && info.thread_handle - worker_self < 0x1000 &&
				    info.dispatch_qaddr > info.thread_handle && info.dispatch_qaddr - info.thread_handle < 0x400)
					worker_ok = 1;
			}
			mach_port_deallocate(mach_task_self(), list[i]);
		}
		vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_act_t));
	}
	printf("task_threads: kr=%d count>=2=%d saw_main=%d saw_worker=%d\n", kr, count >= 2, saw_main, saw_worker);
	printf("thread_ident: main_ok=%d worker_ok=%d short_kr=%d\n", main_ok, worker_ok, short_kr);

	pthread_mutex_lock(&mu);
	worker_done = 1;
	pthread_cond_signal(&cv);
	pthread_mutex_unlock(&mu);
	pthread_join(wt, NULL);
	mach_port_deallocate(mach_task_self(), main_port);
	mach_port_deallocate(mach_task_self(), worker_port);

	// 2. kern.procargs (38) compared against kern.procargs2 (49).
	static char b1[65536], b2[65536];
	int m1[3] = {CTL_KERN, KERN_PROCARGS, getpid()};
	int m2[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
	size_t n1 = 0, n2 = 0;
	int r1q = sysctl(m1, 3, NULL, &n1, NULL, 0);
	n1 = sizeof b1;
	int r1 = sysctl(m1, 3, b1, &n1, NULL, 0);
	n2 = sizeof b2;
	int r2 = sysctl(m2, 3, b2, &n2, NULL, 0);
	int prefix_match = (r1 == 0 && r2 == 0 && n2 > 4 && n1 >= n2 - 4 && memcmp(b1, b2 + 4, n2 - 4) == 0);
	size_t n0 = 0;
	errno = 0;
	int r0 = sysctl(m1, 3, b1, &n0, NULL, 0);
	int e0 = errno;
	char tiny[4] = {1, 2, 3, 4};
	size_t nt = 4;
	errno = 0;
	int rt = sysctl(m1, 3, tiny, &nt, NULL, 0);
	int tiny_zero = (rt == 0 && nt == 4 && tiny[0] == 0 && tiny[1] == 0 && tiny[2] == 0 && tiny[3] == 0);
	int m1_init[3] = {CTL_KERN, KERN_PROCARGS, 1};
	size_t ni = sizeof b1;
	errno = 0;
	int ri = sysctl(m1_init, 3, b1, &ni, NULL, 0);
	int ei = errno;
	printf("procargs: q=%d full=%d path_abs=%d match_p2=%d room0=%d/%d tiny4=%d pid1=%d/%d\n",
	       r1q, r1, b1[0] == '/', prefix_match, r0, e0, tiny_zero, ri, ei);

	// 3. kern.proc KERN_PROC_SESSION (3) and KERN_PROC_TTY (4).
	int ms[4] = {CTL_KERN, KERN_PROC, KERN_PROC_SESSION, getpid()};
	struct kinfo_proc kp[16];
	size_t klen = sizeof kp;
	errno = 0;
	int rs = sysctl(ms, 4, kp, &klen, NULL, 0);
	int es = errno;
	printf("proc_session: r=%d errno=%d\n", rs, es);

	int mt_short[3] = {CTL_KERN, KERN_PROC, KERN_PROC_TTY};
	klen = sizeof kp;
	errno = 0;
	int rt_short = sysctl(mt_short, 3, kp, &klen, NULL, 0);
	int et_short = errno;

	int mt_nodev[4] = {CTL_KERN, KERN_PROC, KERN_PROC_TTY, -1};
	klen = sizeof kp;
	errno = 0;
	int rt_nodev = sysctl(mt_nodev, 4, kp, &klen, NULL, 0);
	size_t nodev_cnt = klen / sizeof kp[0];

	int master = -1;
	pid_t child = forkpty(&master, NULL, NULL, NULL);
	if (child == 0) {
		for (;;)
			pause();
	}
	usleep(100000);
	int mp[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, child};
	struct kinfo_proc ckp;
	size_t clen = sizeof ckp;
	int rc = sysctl(mp, 4, &ckp, &clen, NULL, 0);
	int child_tdev = (rc == 0 && clen == sizeof ckp) ? ckp.kp_eproc.e_tdev : -1;
	int mt_child[4] = {CTL_KERN, KERN_PROC, KERN_PROC_TTY, child_tdev};
	klen = sizeof kp;
	int rt_child = sysctl(mt_child, 4, kp, &klen, NULL, 0);
	int found_child = 0;
	if (rt_child == 0) {
		for (size_t i = 0; i < klen / sizeof kp[0]; i++)
			if (kp[i].kp_proc.p_pid == child)
				found_child = 1;
	}
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	close(master);
	printf("proc_tty: short=%d/%d nodev=%d/%zu child_has_tty=%d found_child=%d\n",
	       rt_short, et_short, rt_nodev, nodev_cnt, child_tdev != -1, found_child);
	(void)argv;
	return 0;
}
