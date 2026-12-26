// Which waits transfer usage to a parent, including a grandchild's usage?
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern int proc_pid_rusage(int, int, rusage_info_t *);
#define check(expr) do { if (!(expr)) { fprintf(stderr, "failed %s\n", #expr); exit(1); } } while (0)

static struct rusage_info_v1 info(pid_t pid) {
	struct rusage_info_v1 ri;
	check(!proc_pid_rusage(pid, RUSAGE_INFO_V1, (rusage_info_t *)&ri));
	return ri;
}

static struct rusage children(void) {
	struct rusage u;
	check(!getrusage(RUSAGE_CHILDREN, &u));
	return u;
}

static void handle(int sig) {}

static pid_t start(int nested) {
	pid_t child = fork();
	check(child >= 0);
	if (child == 0) {
		if (nested) {
			int status;
			pid_t grandchild = start(0);
			check(waitpid(grandchild, &status, 0) == grandchild && status == 0);
		}
		kill(getpid(), SIGUSR1);
		usleep(20000);
		_exit(0);
	}
	return child;
}

int main(void) {
	check(signal(SIGUSR1, handle) != SIG_ERR);
	struct rusage_info_v1 initial = info(getpid());
	check(initial.ri_proc_start_abstime && !initial.ri_proc_exit_abstime);
	pid_t child = start(1);
	siginfo_t si;
	check(!waitid(P_PID, child, &si, WEXITED | WNOWAIT));
	struct rusage_info_v1 z = info(child);
	check(z.ri_proc_exit_abstime > z.ri_proc_start_abstime && !z.ri_phys_footprint && z.ri_resident_size);
	check(z.ri_child_user_time && z.ri_child_system_time && z.ri_child_elapsed_abstime);
	check(info(getpid()).ri_child_elapsed_abstime == initial.ri_child_elapsed_abstime);
	check(wait4(child, NULL, 0, (struct rusage *)1) == -1 && errno == EFAULT);
	check(info(getpid()).ri_child_elapsed_abstime == initial.ri_child_elapsed_abstime);
	check(info(child).ri_proc_exit_abstime == z.ri_proc_exit_abstime);
	printf("zombie: frozen exit time, resident, zero footprint, WNOWAIT and EFAULT leave it collectible\n");

	struct rusage one;
	int status;
	check(wait4(child, &status, 0, &one) == child && status == 0);
	struct rusage all = children();
	check(one.ru_nsignals == 2 && all.ru_nsignals == 2);
	check(one.ru_nvcsw == all.ru_nvcsw && one.ru_nivcsw == all.ru_nivcsw);
	struct rusage_info_v1 parent = info(getpid());
#define rolled(child_field, field) check(parent.child_field - initial.child_field == z.field + z.child_field)
	rolled(ri_child_user_time, ri_user_time);
	rolled(ri_child_system_time, ri_system_time);
	rolled(ri_child_interrupt_wkups, ri_interrupt_wkups);
	rolled(ri_child_pkg_idle_wkups, ri_pkg_idle_wkups);
	rolled(ri_child_pageins, ri_pageins);
	check(parent.ri_child_elapsed_abstime - initial.ri_child_elapsed_abstime ==
	      z.ri_proc_exit_abstime - z.ri_proc_start_abstime + z.ri_child_elapsed_abstime);
	printf("wait4: child and grandchild signals, switches, CPU, elapsed time, wakeups and pageins\n");

	for (int i = 0; i < 2; ++i) {
		struct sigaction act = {.sa_handler = i ? SIG_DFL : SIG_IGN, .sa_flags = i ? SA_NOCLDWAIT : 0};
		check(!sigaction(SIGCHLD, &act, NULL));
		check(!sigaction(SIGCHLD, NULL, &act) && (act.sa_flags & SA_NOCLDWAIT));
		child = start(0);
		check(waitpid(child, NULL, 0) == -1 && errno == ECHILD);
		struct rusage_info_v1 after = info(getpid());
		check(after.ri_child_elapsed_abstime > parent.ri_child_elapsed_abstime);
		check(children().ru_nsignals == all.ru_nsignals);
		parent = after;
	}
	printf("SIG_IGN and SA_NOCLDWAIT: ECHILD, counted only in proc_pid_rusage\n");
}
