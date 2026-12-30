// What the sandbox says of entering a parser (asr-parser-enter), as ASRKit asks it for ImageIO
// before a picture is read (sandbox_check_asr_parser, of libsystem_sandbox since macOS 27.3),
// where no process is confined. The check is Sandbox 2 with a filter of type 0xf3, whose
// argument is two words, a number and the parser's name; the library's own call is laid out as
// here: the result's address, the process, the operation, the filter type, the argument, the
// flags and the process's version, in 176 bytes.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int __sandbox_ms(const char *policy, int call, void *arg);

struct parser {
	uint64_t number;
	const char *name;
};

static uint64_t version; // of the process asked of, which the flag 0x40000000 says is given

static void ask(const char *what, uint64_t pid, const char *operation, uint64_t type, const void *argument, uint64_t flags) {
	uint64_t result = 99, words[22] = {(uint64_t)&result, pid, (uint64_t)operation, type, (uint64_t)argument, flags, version};
	errno = 0;
	int r = __sandbox_ms("Sandbox", 2, words);
	printf("%s: %d errno %d, result %llu\n", what, r, r ? errno : 0, (unsigned long long)result);
}

int main(void) {
	const char *enter = "asr-parser-enter";
	const uint64_t asr = 0xf3, versioned = 0x40000000;
	uint64_t me = getpid();
	audit_token_t token;
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count) != KERN_SUCCESS) {
		printf("no audit token\n");
		return 1;
	}
	version = token.val[7];
	struct parser png = {0, "com.apple.imageio.png"}, other = {0, "no.such.parser"}, empty = {0, ""}, unnamed = {0, NULL},
		      capitals = {0, "com.apple.imageio.PNG"}, more = {0, "com.apple.imageio.pngx"}, less = {0, "com.apple.imageio.pn"};
	ask("a parser entered", me, enter, asr, &png, versioned);
	ask("by its number alone", me, enter, asr, &png, 0);
	ask("a parser there is not", me, enter, asr, &other, versioned);
	ask("and by its number alone", me, enter, asr, &other, 0);
	ask("a name in capitals", me, enter, asr, &capitals, versioned);
	ask("a name with a letter more", me, enter, asr, &more, versioned);
	ask("a name with a letter less", me, enter, asr, &less, versioned);
	ask("an empty name", me, enter, asr, &empty, versioned);
	// Each name ImageIO of macOS 27.3.1 has for a parser of its own.
	static const char *const imageio[] = {"ai", "applejpeg", "astc", "atx", "bc", "bmp", "cmphoto", "cur", "etc", "gif", "icns", "ico",
		"jp2", "ktx", "ktx2", "libjpeg", "mpo", "openexr", "pbm", "pdf", "pict", "png", "psd", "pvrtc", "radiance", "rawcamera", "sgi",
		"tga", "tiff", "webp", "allowabletypes", ""};
	for (unsigned i = 0; i < sizeof imageio / sizeof *imageio; i++) {
		char name[64], what[80];
		snprintf(name, sizeof name, "com.apple.imageio.%s", imageio[i]);
		snprintf(what, sizeof what, "the parser %s", name);
		ask(what, me, enter, asr, &(struct parser){0, name}, versioned);
	}
	// The number is the parser's domain, of which the low 32 bits count.
	static const uint64_t domains[] = {1, 2, 7, 0xffffffff, 0x100000000};
	for (unsigned i = 0; i < sizeof domains / sizeof *domains; i++) {
		char what[80];
		snprintf(what, sizeof what, "domain %#llx, a parser there is not", (unsigned long long)domains[i]);
		ask(what, me, enter, asr, &(struct parser){domains[i], "no.such.parser"}, versioned);
		snprintf(what, sizeof what, "domain %#llx, a parser there is", (unsigned long long)domains[i]);
		ask(what, me, enter, asr, &(struct parser){domains[i], "com.apple.imageio.png"}, versioned);
	}
	// What is wrong with the argument is said before what is wrong with the operation.
	char name[300];
	memset(name, 'a', sizeof name);
	name[254] = 0;
	ask("a name of 254 bytes", me, enter, asr, &(struct parser){0, name}, versioned);
	name[254] = 'a', name[255] = 0;
	struct parser lengthy = {0, name}, far = {1, name};
	ask("a name of 255 bytes", me, enter, asr, &lengthy, versioned);
	ask("and in domain 1", me, enter, asr, &far, versioned);
	ask("no name", me, enter, asr, &unnamed, versioned);
	ask("no argument", me, enter, asr, NULL, versioned);
	ask("an argument that is not mapped", me, enter, asr, (void *)8, versioned);
	ask("a name that is not mapped", me, enter, asr, &(struct parser){0, (const char *)8}, versioned);
	ask("no operation", me, NULL, asr, &other, versioned);
	ask("no operation and no argument", me, NULL, asr, NULL, versioned);
	ask("no operation and an argument that is not mapped", me, NULL, asr, (void *)8, versioned);
	ask("no operation and no name", me, NULL, asr, &unnamed, versioned);
	ask("an operation there is not", me, "no-such-operation", asr, &png, versioned);
	ask("an operation there is not and no argument", me, "no-such-operation", asr, NULL, versioned);
	ask("an operation there is not and no name", me, "no-such-operation", asr, &unnamed, versioned);
	ask("an operation there is not and a long name", me, "no-such-operation", asr, &lengthy, versioned);
	ask("another operation", me, "file-read-data", asr, &other, versioned);
	ask("another operation and no argument", me, "file-read-data", asr, NULL, versioned);
	ask("another operation and no name", me, "file-read-data", asr, &unnamed, versioned);
	ask("another operation and a long name", me, "file-read-data", asr, &lengthy, versioned);
	ask("mach-lookup", me, "mach-lookup", asr, &other, versioned);
	ask("default", me, "default", asr, &other, versioned);
	ask("the operation with no filter", me, enter, 0, NULL, versioned);
	ask("the operation and a path", me, enter, 1, "/etc", versioned);
	// Whom it is asked of.
	ask("of launchd by its number", 1, enter, asr, &png, 0);
	ask("of launchd, a parser there is not", 1, enter, asr, &other, 0);
	ask("of process 0 by its number", 0, enter, asr, &png, 0);
	ask("of process 0, a parser there is not", 0, enter, asr, &other, 0);
	ask("of no process by its number", 99999, enter, asr, &png, 0);
	ask("of launchd with this version", 1, enter, asr, &png, versioned);
	ask("of process 0 with this version", 0, enter, asr, &png, versioned);
	ask("of no process", 99999, enter, asr, &png, versioned);
	ask("of no process, no argument", 99999, enter, asr, NULL, versioned);
	ask("of no process, an operation there is not", 99999, "no-such-operation", asr, NULL, versioned);
	pid_t ended = fork();
	if (ended == 0) {
		_exit(0);
	}
	waitpid(ended, NULL, 0);
	ask("of a process that has ended", (uint64_t)ended, enter, asr, &png, versioned);
	version++;
	ask("of another version of this process", me, enter, asr, &png, versioned);
	version = 0;
	ask("of version 0 of this process", me, enter, asr, &png, versioned);
	return 0;
}
