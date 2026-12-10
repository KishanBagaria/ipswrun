// launchd keeps a job alive by what paths are there (KeepAlive with PathState): cron is the
// job of /etc/crontab. It is not there until the file is, it is started when the file is made,
// and it is not started twice. Killed while the file is there it is started again, ten seconds
// after its last start; killed once the file is gone it is not. Run as root, with launchd told
// of the job (--on-demand com.vix.cron).
#include <fcntl.h>
#include <libproc.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static pid_t cron;

static int crons(void) {
	static pid_t pids[4096];
	int n = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof pids) / (int)sizeof(pid_t), found = 0;
	for (int i = 0; i < n; i++) {
		char name[64] = "";
		if (pids[i] > 0 && proc_name(pids[i], name, sizeof name) > 0 && strcmp(name, "cron") == 0) found++, cron = pids[i];
	}
	return found;
}

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int waited(int want) {
	for (int i = 0; i < 100 && crons() != want; i++) usleep(100000);
	return crons();
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (unlink("/etc/crontab") != 0 && access("/etc/crontab", F_OK) == 0) {
		perror("unlink /etc/crontab");
		return 1;
	}
	sleep(1);
	printf("without /etc/crontab: %d cron\n", crons());
	int fd = open("/etc/crontab", O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0) {
		perror("open /etc/crontab");
		return 1;
	}
	close(fd);
	printf("with /etc/crontab made: %d cron\n", waited(1));
	double started = now();
	fd = open("/etc/crontab.other", O_WRONLY | O_CREAT, 0644);
	close(fd);
	sleep(1);
	printf("with another file made: %d cron\n", crons());
	unlink("/etc/crontab.other");
	kill(cron, SIGKILL);
	printf("killed: %d cron\n", waited(0));
	sleep(2);
	printf("two seconds later: %d cron\n", crons());
	for (int i = 0; i < 200 && crons() != 1; i++) usleep(100000);
	double after = now() - started;
	printf("started again: %d cron, %s\n", crons(), after > 9.5 && after < 11.5 ? "ten seconds after its first start" : "at another time");
	unlink("/etc/crontab");
	kill(cron, SIGKILL);
	printf("killed with /etc/crontab gone: %d cron\n", waited(0));
	sleep(12);
	printf("twelve seconds later: %d cron\n", crons());
	return 0;
}
