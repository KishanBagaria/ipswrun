// launch_msg, by which a daemon checked in with launchd before XPC and some still do: a process
// that launchd did not start is refused, whatever it asks by it. (What a daemon is answered was
// measured of daemons loaded into a virtual machine's launchd, and is in emulator/launchd.go.)
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <launch.h>
#include <stdio.h>
#include <string.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void asked(const char *request) {
	launch_data_t question = launch_data_new_string(request);
	errno = 0;
	launch_data_t answer = launch_msg(question);
	printf("launch_msg \"%s\": ", request);
	if (!answer)
		printf("no answer (%s)\n", strerror(errno));
	else if (launch_data_get_type(answer) == LAUNCH_DATA_ERRNO)
		printf("answered that it is not to be: %s\n", strerror(launch_data_get_errno(answer)));
	else
		printf("answered with something of the type %d\n", launch_data_get_type(answer));
	if (answer) launch_data_free(answer);
	launch_data_free(question);
}

// askedOf asks for a job by its label (GetJob), which mdmclient asks of its own.
static void askedOf(const char *label) {
	launch_data_t question = launch_data_alloc(LAUNCH_DATA_DICTIONARY);
	launch_data_dict_insert(question, launch_data_new_string(label), LAUNCH_KEY_GETJOB);
	errno = 0;
	launch_data_t answer = launch_msg(question);
	printf("launch_msg for the job %s: ", label);
	if (!answer)
		printf("no answer (%s)\n", strerror(errno));
	else if (launch_data_get_type(answer) == LAUNCH_DATA_ERRNO)
		printf("answered that it is not to be: %s\n", strerror(launch_data_get_errno(answer)));
	else
		printf("answered with something of the type %d\n", launch_data_get_type(answer));
	if (answer) launch_data_free(answer);
	launch_data_free(question);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	asked(LAUNCH_KEY_CHECKIN);
	asked(LAUNCH_KEY_CHECKIN);
	asked("NoSuchRequest");
	askedOf("com.apple.syslogd");
	askedOf("info.ipswrun.nothing");
	return 0;
}
