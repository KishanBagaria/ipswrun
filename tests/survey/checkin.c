// Survey a login session's bootstrap_check_in replies for plist names.
// Drop each receive right before proceeding to the next name.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

int main(int argc, char **argv) {
	FILE *input = argc == 2 ? fopen(argv[1], "r") : NULL;
	if (!input) return 1;
	char name[BOOTSTRAP_MAX_NAME_LEN + 2];
	while (fgets(name, sizeof name, input)) {
		char *end = strchr(name, '\n');
		if (!end || end == name) return 2;
		*end = 0;
		mach_port_t port = MACH_PORT_NULL;
		int kr = bootstrap_check_in(bootstrap_port, name, &port);
		mach_port_t again = MACH_PORT_NULL;
		int second = bootstrap_check_in(bootstrap_port, name, &again);
		printf("%s\t%d\t%d\n", name, kr, second);
		if (!second && mach_port_mod_refs(mach_task_self(), again, MACH_PORT_RIGHT_RECEIVE, -1)) return 3;
		if (!kr && mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1)) return 3;
	}
	return ferror(input) ? 4 : 0;
}
