// What the kernel says of itself and of what it has loaded: its own number (kern.uuid), and
// its answers to the questions written as property lists that logd asks it (kext_request of
// the host's port, which a user may ask too). It says how the answers hang together, and not
// what they are, which is each machine's own: a Mac has loaded what it is made of needs. It
// prints the same natively on a Mac as under ipswrun.
#include <ctype.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

extern kern_return_t kext_request(host_priv_t, uint32_t, vm_offset_t, mach_msg_type_number_t, vm_offset_t *, mach_msg_type_number_t *, vm_offset_t *, mach_msg_type_number_t *, kern_return_t *);

static char *answer;
static mach_msg_type_number_t length;

// asked puts a question to the kernel and says how it went.
static void asked(const char *what, const char *question) {
	vm_offset_t said = 0, logged = 0;
	mach_msg_type_number_t logLength = 0;
	kern_return_t how = -1;
	length = 0;
	kern_return_t kr = kext_request(mach_host_self(), 0, (vm_offset_t)question, (mach_msg_type_number_t)strlen(question) + 1, &said, &length, &logged, &logLength, &how);
	answer = (char *)said;
	printf("%s: sent %d, it went %#x; what the kernel logged meanwhile: \"%.*s\"", what, kr, how, (int)logLength, logged ? (char *)logged : "");
	if (length)
		printf("; the answer ends in a zero byte: %d, and has no other: %d", answer[length - 1] == 0, strlen(answer) == length - 1);
	else
		printf("; no answer");
	printf("\n");
}

// between is the text of the answer between two marks, the first after a place.
static const char *between(const char *from, const char *open, const char *close) {
	static char text[4][128];
	static int next;
	char *t = text[next++ % 4];
	t[0] = 0;
	const char *a = from ? strstr(from, open) : NULL, *b = a ? strstr(a + strlen(open), close) : NULL;
	if (a && b && (size_t)(b - a - strlen(open)) < 127)
		snprintf(t, 128, "%.*s", (int)(b - a - strlen(open)), a + strlen(open));
	return t;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	char uuid[64] = "";
	size_t n = sizeof uuid;
	int r = sysctlbyname("kern.uuid", uuid, &n, NULL, 0);
	int shaped = strlen(uuid) == 36;
	for (int i = 0; i < 36 && shaped; i++)
		shaped = i == 8 || i == 13 || i == 18 || i == 23 ? uuid[i] == '-' : isdigit((unsigned char)uuid[i]) || (uuid[i] >= 'A' && uuid[i] <= 'F');
	printf("the kernel's own number: asked for %d, of %zu bytes with its end, written as such a number is, in capitals: %d\n", r, n, shaped);

	asked("which extensions are loaded, by each one's number",
	      "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleTextUUID</string></array></dict></dict>");
	const char *kernel = answer ? strstr(answer, "<key>__kernel__</key>") : NULL;
	char number[64];
	snprintf(number, sizeof number, "%s", between(kernel, "<key>OSBundleTextUUID</key><data ID=\"3\">", "</data>"));
	printf("it begins with the kernel itself: %d, named %s, whose number is 24 letters of 16 bytes: %d\n", answer && !strncmp(answer, "<dict ID=\"0\"><key>__kernel__</key><dict ID=\"1\">", 47),
	       between(kernel, "<key>CFBundleIdentifier</key><string ID=\"2\">", "</string>"), strlen(number) == 24 && number[22] == '=' && number[23] == '=');

	char question[600];
	snprintf(question, sizeof question,
	         "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info By UUID</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleExecutablePath</string><string>OSBundleLogStrings</string><string>OSBundleTextUUID</string></array><key>CFBundleIdentifier</key><array><string>%s</string></array></dict></dict>",
	         uuid);
	asked("what has the kernel's own number, by where it is kept, what its messages are written from, and its number", question);
	char opening[128];
	snprintf(opening, sizeof opening, "<dict ID=\"0\"><key>%s</key><dict ID=\"1\"><key>OSBundleLogStrings</key><data ID=\"2\">", uuid);
	int opens = answer && !strncmp(answer, opening, strlen(opening));
	const char *data = opens ? answer + strlen(opening) : NULL, *after = data ? strstr(data, "</data>") : NULL;
	// The first 10 letters are of the first 8 bytes: a 1 and a 3, for three sections.
	printf("it is one thing, under that number: %d; what its messages are written from begins with a 1 and a 3: %d, and is long: %d, in one line: %d\n", opens, data && !strncmp(data, "AQAAAAMAAA", 10), after && after - data > 100000,
	       answer && strchr(answer, '\n') == NULL);
	if (after && strlen(after + 7) < 200) {
		char rest[200];
		snprintf(rest, sizeof rest, "%s", after + 7);
		char *at = strstr(rest, number);
		if (at && strlen(number) == 24)
			memcpy(at, "(the kernel's number)   ", 24);
		printf("after it: %s\n", rest);
	}

	snprintf(question, sizeof question,
	         "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info By UUID</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleExecutablePath</string><string>OSBundleLogStrings</string><string>OSBundleTextUUID</string></array><key>CFBundleIdentifier</key><array><string>%s</string></array></dict></dict>",
	         "00000000-0000-0000-0000-000000000000");
	asked("the same of a number nothing has", question);
	printf("it says: %s\n", answer ? answer : "");
	return 0;
}
