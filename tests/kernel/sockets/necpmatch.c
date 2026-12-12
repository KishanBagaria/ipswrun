// necp_match_policy. A booted Mac's default route, agent UUIDs and policy IDs
// belong to that machine. Check the size and compare equivalent queries there.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static unsigned char answer[2048], baseline[2048];
static void match(const char *what, const void *parameters, size_t length, void *out) {
	memset(answer, 0xa5, sizeof answer);
	if (syscall(460, parameters, length, out) < 0) {
		printf("%s: errno %d\n", what, errno);
		return;
	}
	size_t n = sizeof answer;
	while (n && answer[n-1] == 0xa5) n--;
	uint32_t policy;
	memcpy(&policy, answer + 20, sizeof policy);
	printf("%s: %zu bytes, policy id %s", what, n, policy ? "set" : "unset");
	if (baseline[sizeof baseline-1] == 0) memcpy(baseline, answer, sizeof answer);
	else printf(", %s", memcmp(baseline, answer, sizeof answer) ? "different" : "same");
	puts("");
}

int main(void) {
	unsigned char params[1025] = {0};
	match("null parameters", NULL, 1, answer);
	match("null result", params, 1, NULL);
	match("empty", params, 0, answer);
	match("too long", params, 1025, answer);
	match("wide length", params, (1ULL << 32) + 1, answer);
	match("bad parameters", (void *)1, 1, answer);
	match("bad result", params, 1, (void *)1);
	match("short header", params, 1, answer);
	match("zero length value", params, 5, answer);
	match("maximum", params, 1024, answer);
	params[0] = 13;
	params[1] = 29;
	match("truncated address", params, 7, answer);
	match("invalid address family", params, 34, answer);
	params[0] = 255;
	match("unknown parameter", params, 34, answer);
	return 0;
}
