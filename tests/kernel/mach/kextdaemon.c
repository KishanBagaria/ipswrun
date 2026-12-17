// Run as root. The requests of kext_request that only the kernel's extension manager is
// entitled to make, which the kernel's own OSKext::handleRequest answers: refused to a program
// without the entitlement (as root) and to one that is not root, with what the kernel logged as
// it refused, where log flags ask for it.
#include <mach/mach.h>
#include <mach/host_priv.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void ask(const char *predicate, uint32_t flags) {
	char request[256];
	snprintf(request, sizeof request, "<dict><key>Kext Request Predicate</key><string>%s</string></dict>", predicate);
	vm_offset_t response = 0, log = 0;
	mach_msg_type_number_t responseLength = 0, logLength = 0;
	kern_return_t result = 0;
	kern_return_t kr = kext_request(mach_host_self(), flags, (vm_offset_t)request, (mach_msg_type_number_t)strlen(request) + 1,
	    &response, &responseLength, &log, &logLength, &result);
	printf("%s %#x: %#x %#x response %u%s log %.*s\n", predicate, flags, kr, result, responseLength, response ? "" : " (none)",
	    logLength ? (int)logLength - 1 : 0, log ? (char *)log : "");
	if (response) vm_deallocate(mach_task_self(), response, responseLength);
	if (log) vm_deallocate(mach_task_self(), log, logLength);
}

static void askAll(void) {
	ask("DaemonReady", 0);
	ask("DaemonReady", 0xff2);
	ask("Get Kernel Requests", 0xff2);
	ask("loadfilesetkc", 0xff2);
}

int main(void) {
	printf("uid %d\n", getuid());
	askAll();
	if (setuid(501) != 0) {
		perror("setuid");
		return 1;
	}
	printf("uid %d\n", getuid());
	askAll();
	return 0;
}
