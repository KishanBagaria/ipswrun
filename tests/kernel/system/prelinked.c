// logd_helper asks for the entire prelinked catalog, including drivers
// which have never been started. Check relationships, since the set
// depends on the device and the release.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern kern_return_t kext_request(host_priv_t, uint32_t, vm_offset_t, mach_msg_type_number_t, vm_offset_t *,
				  mach_msg_type_number_t *, vm_offset_t *, mach_msg_type_number_t *, kern_return_t *);

static char *answer;
static mach_msg_type_number_t length;

// asked puts a question to the kernel and says how it went.
static void asked(const char *what, const char *question) {
	vm_offset_t said = 0, logged = 0;
	mach_msg_type_number_t logLength = 0;
	kern_return_t how = -1;
	length = 0;
	kern_return_t kr = kext_request(mach_host_self(), 0, (vm_offset_t)question, (mach_msg_type_number_t)strlen(question) + 1,
					&said, &length, &logged, &logLength, &how);
	answer = (char *)said;
	printf("%s: sent %d, it went %#x; what the kernel logged meanwhile: \"%.*s\"", what, kr, how, (int)logLength,
	       logged ? (char *)logged : "");
	if (length)
		printf("; the answer ends in a zero byte: %d, and has no other: %d", answer[length - 1] == 0,
		       strlen(answer) == length - 1);
	else
		printf("; no answer");
	printf("\n");
}

int main(void) {
	asked("all",
	      "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request "
	      "Arguments</key><dict><key>Kext Request Info "
	      "Keys</key><array><string>OSBundleAllPrelinked</string><string>OSBundleKextsInKernelText</"
	      "string><string>OSBundleExecutablePath</string><string>OSBundleLogStrings</string><string>OSBundleTextUUID</"
	      "string><string>OSBundleLoadAddress</string><string>OSBundleExecLoadAddress</string><string>OSBundleExecLoadSize</"
	      "string><string>OSBundleCacheLoadAddress</string></array></dict></dict>");
	if (!answer)
		return 1;
	int programs = 0, interfaces = 0, codeless = 0, broken = 0;
	char *key = strstr(answer, "<key>__kernel__</key>");
	int builtin = key && strstr(key, "<key>OSBundleKextsInKernelText</key><true/>");
	printf("kernel first %d\n", key && key == strstr(answer, "<key>"));
	while (key) {
		char *end = strstr(key, "</dict>");
		if (!end)
			return 2;
		*end = 0;
		char *name = strstr(key, "</key>");
		char *identifier = strstr(key, "<key>CFBundleIdentifier</key>");
		if (!name || !identifier || !(identifier = strstr(identifier, "<string ")) ||
		    !(identifier = strchr(identifier, '>')))
			return 3;
		size_t len = name - (key + 5);
		if (strncmp(key + 5, identifier + 1, len) || strncmp(identifier + 1 + len, "</string>", 9))
			broken++;
		int logs = strstr(key, "<key>OSBundleLogStrings</key>") != NULL;
		int uuid = strstr(key, "<key>OSBundleTextUUID</key>") != NULL;
		int layout = strstr(key, "<key>OSBundleLoadAddress</key>") && strstr(key, "<key>OSBundleExecLoadAddress</key>") &&
			     strstr(key, "<key>OSBundleExecLoadSize</key>");
		if (logs && !strstr(key, "AQAAAAMAAA"))
			broken++;
		int path = strstr(key, "<key>OSBundleExecutablePath</key>") != NULL;
		if (uuid && layout && path) {
			if (builtin && (logs || !strstr(key, "<key>OSBundleCacheLoadAddress</key>")))
				broken++;
			if (!builtin && !logs)
				broken++;
			programs++;
		}
		if (!logs && uuid && layout && !path)
			interfaces++;
		if (!logs && !uuid && !layout)
			codeless++;
		if (strstr(key, "<key>__kernel__</key>") && !(logs && uuid && layout))
			broken++;
		key = strstr(end + 7, "<key>");
	}
	printf("programs %d interfaces %d codeless %d broken %d\n", programs > 0, interfaces > 0, codeless > 0, broken);
	asked("filtered", "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string>"
			  "<key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array>"
			  "<string>__kernel__</string><string>com.example.ipswrun.missing</string></array>"
			  "<key>Kext Request Info Keys</key><array><string>OSBundleAllPrelinked</string>"
			  "<string>OSBundleTextUUID</string></array></dict></dict>");
	if (!answer)
		return 4;
	char *first = strstr(answer, "<key>CFBundleIdentifier</key>");
	printf("kernel only %d, UUID %d, omitted logs %d\n",
	       first && strstr(answer, "<key>__kernel__</key>") && !strstr(first + 1, "<key>CFBundleIdentifier</key>"),
	       strstr(answer, "<key>OSBundleTextUUID</key>") != NULL, strstr(answer, "OSBundleLogStrings") == NULL);
	return 0;
}
