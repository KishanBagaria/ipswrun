// Which mach-register rule governs bootstrap_check_in of an unclaimed name?
// Each child applies its own profile and keeps any receive rights until exit.
#include <mach/mach.h>
#include <sandbox.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void check(const char *name) {
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_check_in(bootstrap_port, name, &port);
	printf(" %d port %d", kr, MACH_PORT_VALID(port));
}

static int probe(const char *label, const char *filter, const char *match) {
	pid_t pid = fork();
	if (pid < 0) return 1;
	if (pid == 0) {
		char name[128], other[128], profile[512], *error = NULL;
		snprintf(name, sizeof name, "info.ipswrun.register.%d.match", getpid());
		snprintf(other, sizeof other, "info.ipswrun.register.%d.other", getpid());
		if (filter)
			snprintf(profile, sizeof profile, "(version 1)(allow default)(deny mach-register)"
			         "(allow mach-register (%s \"info.ipswrun.register.%d.%s\"))", filter, getpid(), match);
		else
			snprintf(profile, sizeof profile, "(version 1)(allow default)%s", match);
		if (sandbox_init(profile, 0, &error)) {
			fprintf(stderr, "%s: %s\n", label, error ? error : "sandbox_init failed");
			_exit(1);
		}
		printf("%s:", label);
		check(name);
		check(other);
		printf("\n");
		fflush(stdout);
		_exit(0);
	}
	int status;
	return waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

int main(void) {
	return probe("allow", NULL, "") || probe("deny", NULL, "(deny mach-register)") ||
	       probe("global", "global-name", "match") || probe("local", "local-name", "match") ||
	       probe("global prefix", "global-name-prefix", "mat") || probe("local prefix", "local-name-prefix", "mat");
}
