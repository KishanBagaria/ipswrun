// A sandbox extension for an HTML file is of the folder it is in, and says so with the flag
// 0x8000, whoever it is for; a file named otherwise, a folder named so and a name.html that is
// not there are of themselves. The flags of a file that change nothing of its token: hidden,
// not to be dumped, and compressed (the release's own files of
// /Library/WebServer, named by /Library and by the data volume's mount). It prints, of each,
// whether the token is of the file or of its folder, whether the file is there, and the
// token's flags; the same on a Mac as under ipswrun.
#include <bsm/libbsm.h>
#include <errno.h>
#include <limits.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *sandbox_extension_issue_file(const char *class, const char *path, unsigned flags);
char *sandbox_extension_issue_file_to_process(const char *class, const char *path, unsigned flags, audit_token_t);

static const char *field(const char *token, int n, char *out, size_t size) {
	const char *at = token;
	for (int i = 0; at && i < n; i++)
		at = strchr(at, ';') ? strchr(at, ';') + 1 : NULL;
	if (!at)
		return "none";
	snprintf(out, size, "%.*s", (int)(strchr(at, ';') ? strchr(at, ';') - at : strlen(at)), at);
	return out;
}

static void say(const char *what, const char *path, int toSelf) {
	char *token;
	if (toSelf) {
		audit_token_t self;
		mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
		task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n);
		token = sandbox_extension_issue_file_to_process("com.apple.app-sandbox.read", path, 0, self);
	} else
		token = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	if (!token) {
		printf("%s: no token: %s\n", what, strerror(errno));
		return;
	}
	char flags[32], there[8], ino[32], dir[PATH_MAX];
	field(token, 2, flags, sizeof flags);
	field(token, 7, there, sizeof there);
	field(token, 9, ino, sizeof ino);
	unsigned long long number = strtoull(ino, NULL, 16);
	struct stat own, folder;
	snprintf(dir, sizeof dir, "%s", path);
	*strrchr(dir, '/') = 0;
	int ownThere = !stat(path, &own);
	stat(dir, &folder);
	const char *of = ownThere && number == own.st_ino ? "the file" : number == folder.st_ino ? "its folder" : "something else";
	printf("%s: of %s, there %s, flags %s\n", what, of, there, flags);
	free(token);
}

static void make(const char *path, unsigned flags) {
	FILE *f = fopen(path, "w");
	if (!f) {
		printf("cannot make %s: %s\n", path, strerror(errno));
		exit(1);
	}
	fputs("x\n", f);
	fclose(f);
	if (flags && chflags(path, flags))
		printf("cannot flag %s: %s\n", path, strerror(errno));
}

int main(void) {
	char base[PATH_MAX], dir[PATH_MAX], p[PATH_MAX];
	if (!confstr(_CS_DARWIN_USER_TEMP_DIR, base, sizeof base) || !realpath(base, dir)) {
		printf("no temporary folder: %s\n", strerror(errno));
		return 1;
	}
	snprintf(p, sizeof p, "%s/tokenhtml.%d", dir, getpid());
	if (mkdir(p, 0755)) {
		printf("cannot make a folder: %s\n", strerror(errno));
		return 1;
	}
	snprintf(dir, sizeof dir, "%s", p);
	const char *names[] = {"page.html", "page.htm", "a.b.htm", ".html", "PAGE.HTML", "page.xhtml", "page.shtml", "page.txt", "html"};
	for (int i = 0; i < 9; i++) {
		snprintf(p, sizeof p, "%s/%s", dir, names[i]);
		make(p, 0);
		say(names[i], p, 0);
	}
	snprintf(p, sizeof p, "%s/page.html", dir);
	say("page.html, for the process itself", p, 1);
	snprintf(p, sizeof p, "%s/folder.html", dir);
	mkdir(p, 0755);
	say("a folder named folder.html", p, 0);
	snprintf(p, sizeof p, "%s/not-there.html", dir);
	say("not-there.html", p, 0);
	struct { const char *name; unsigned flags; } flagged[] = {{"hidden", UF_HIDDEN}, {"nodump", UF_NODUMP}};
	for (int i = 0; i < 2; i++) {
		snprintf(p, sizeof p, "%s/%s.txt", dir, flagged[i].name);
		make(p, flagged[i].flags);
		say(flagged[i].name, p, 0);
	}
	const char *release[] = {"/Library/WebServer/share/httpd/manual/LICENSE", "/System/Volumes/Data/Library/WebServer/share/httpd/manual/LICENSE", "/Library/WebServer/share/httpd/manual/index.html"};
	for (int i = 0; i < 3; i++) {
		struct stat st;
		if (stat(release[i], &st)) {
			printf("%s: %s\n", release[i], strerror(errno));
			continue;
		}
		printf("%s compressed %d\n", release[i], (st.st_flags & UF_COMPRESSED) != 0);
		say(release[i], release[i], 0);
	}
	return 0;
}
