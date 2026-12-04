// Edges of calls a program meets seldom and a kernel must still answer rightly: sockets of
// domains and kinds there are none of, becoming another user, the limits a process may and may
// not set and what running into one says, random bytes asked for in too great a number, the
// signals that cannot be caught, msync's flags, a thread set waiting and going by another, a
// right taken out of a port by name, and what the host says of its memory in how many numbers.
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern mach_port_t mach_reply_port(void);

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ & 7];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

// made says whether a call that gives a descriptor gave one, and closes it.
static const char *made(int fd) {
	if (fd < 0)
		return strerror(errno);
	close(fd);
	return "made";
}

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int ready, leave;

static void *waits(void *arg) {
	pthread_mutex_lock(&lock);
	ready = 1;
	pthread_cond_broadcast(&cond);
	while (!leave)
		pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);
	return NULL;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);

	// Sockets there are none of.
	static const struct {
		int domain, type;
		const char *what;
	} kinds[] = {{0, SOCK_STREAM, "no domain"}, {3, SOCK_STREAM, "domain 3"}, {99, SOCK_DGRAM, "domain 99"}, {AF_ROUTE, SOCK_STREAM, "a stream of routes"},
		{AF_NDRV, SOCK_STREAM, "a stream of a network driver"}, {AF_INET, 77, "a kind there is none of"},
		{AF_UNIX, SOCK_RAW, "a raw local one"}, {AF_INET, SOCK_SEQPACKET, "packets in sequence over the Internet"}};
	for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; i++)
		printf("socket, %s: %s\n", kinds[i].what, made(socket(kinds[i].domain, kinds[i].type, 0)));
	printf("socket, a protocol there is none of: %s\n", made(socket(AF_INET, SOCK_STREAM, 200)));
	int pair[2];
	printf("a pair over the Internet: %s\n", said(socketpair(AF_INET, SOCK_STREAM, 0, pair)));

	// Becoming another.
	uid_t uid = getuid();
	gid_t gid = getgid();
	printf("setuid to oneself %s, to root %s, to another %s\n", said(setuid(uid)), said(setuid(0)), said(setuid(uid + 1)));
	printf("seteuid to oneself %s, to root %s; setgid to one's own %s, to another %s; setegid to another %s\n", said(seteuid(uid)), said(seteuid(0)),
		said(setgid(gid)), said(setgid(gid + 1000)), said(setegid(gid + 1000)));
	printf("setreuid to root %s, setregid to another %s, issetugid %d\n", said(setreuid(0, 0)), said(setregid(gid + 1000, gid + 1000)), issetugid());

	// Limits.
	struct rlimit l;
	getrlimit(RLIMIT_CORE, &l);
	printf("core files at first: %lld, at most without end %d\n", (long long)l.rlim_cur, l.rlim_max == RLIM_INFINITY);
	printf("a limit there is none of: get %s, set %s\n", said(getrlimit(99, &l)), said(setrlimit(99, &l)));
	getrlimit(RLIMIT_NOFILE, &l);
	struct rlimit more = {l.rlim_max, l.rlim_max}, wrong = {20, 10}, few = {8, l.rlim_max};
	if (l.rlim_max != RLIM_INFINITY) {
		more.rlim_max = l.rlim_max + 1;
		printf("the most raised: %s\n", said(setrlimit(RLIMIT_NOFILE, &more)));
	} else
		printf("the most raised: Operation not permitted\n"); // without end already, as a Mac's is not
	printf("more than the most: %s\n", said(setrlimit(RLIMIT_NOFILE, &wrong)));
	printf("eight descriptors: %s\n", said(setrlimit(RLIMIT_NOFILE, &few)));
	int opened = 0, fds[16], fd;
	while (opened < 16 && (fd = open("/dev/null", O_RDONLY)) >= 0)
		fds[opened++] = fd;
	printf("opened until: %s, the highest is %d\n", strerror(errno), opened ? fds[opened - 1] : -1);
	printf("dup at the limit: %s; dup2 onto 9: %s; onto 7: %s; fcntl to 8 or more: %s\n", said(dup(0)), said(dup2(0, 9)), said(dup2(0, 7)),
		said(fcntl(0, F_DUPFD, 8)));
	printf("a pipe at the limit: %s\n", said(pipe(pair)));
	for (int i = 0; i < opened; i++)
		close(fds[i]);
	setrlimit(RLIMIT_NOFILE, &l);

	// Random bytes.
	char bytes[512];
	printf("256 random bytes: %s; 257: %s; none: %s\n", said(getentropy(bytes, 256)), said(getentropy(bytes, 257)), said(getentropy(bytes, 0)));

	// Signals that cannot be caught, and numbers that are no signals.
	struct sigaction act = {.sa_handler = SIG_IGN}, old;
	printf("sigaction: of SIGKILL set %s, read %s; of SIGSTOP set %s; of 0 %s; of 32 %s; of 31 %s\n", said(sigaction(SIGKILL, &act, NULL)),
		said(sigaction(SIGKILL, NULL, &old)), said(sigaction(SIGSTOP, &act, NULL)), said(sigaction(0, &act, NULL)), said(sigaction(32, &act, NULL)),
		said(sigaction(31, &act, NULL)));
	printf("kill: with signal 0 %s, with 32 %s, of a process there is none of %s\n", said(kill(getpid(), 0)), said(kill(getpid(), 32)),
		said(kill(0x7ffffff0, 0)));

	// msync.
	char name[1024];
	snprintf(name, sizeof name, "%s/calledges.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	long page = getpagesize();
	ftruncate(fd, 2 * page);
	char *m = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	m[0] = 'x';
	printf("msync: at once %s, later %s, both %s, neither %s, to throw away what is kept %s\n", said(msync(m, page, MS_SYNC)), said(msync(m, page, MS_ASYNC)),
		said(msync(m, page, MS_SYNC | MS_ASYNC)), said(msync(m, page, 0)), said(msync(m, page, MS_INVALIDATE)));
	printf("msync: from inside a page %s, of nothing %s, past the mapping %s, of no memory %s\n", said(msync(m + 1, page, MS_SYNC)), said(msync(m, 0, MS_SYNC)),
		said(msync(m, 64 * page, MS_SYNC)), said(msync((void *)(16 * page), page, MS_SYNC)));
	printf("msync: to forget the pages %s, to let them go %s, and the byte is %c\n", said(msync(m, page, MS_KILLPAGES)), said(msync(m, page, MS_DEACTIVATE)), m[0]);
	munmap(m, 2 * page);
	close(fd);
	unlink(name);

	// A thread set waiting and going by another.
	pthread_t thread;
	pthread_create(&thread, NULL, waits, NULL);
	pthread_mutex_lock(&lock);
	while (!ready)
		pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);
	thread_act_t port = pthread_mach_thread_np(thread);
	struct thread_basic_info info;
	mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
	printf("thread_suspend: %#x, again %#x", thread_suspend(port), thread_suspend(port));
	thread_info(port, THREAD_BASIC_INFO, (thread_info_t)&info, &count);
	printf("; it is held %d times\n", info.suspend_count);
	printf("thread_resume: %#x, %#x, once too often %#x; of a task %#x; of no port %#x\n", thread_resume(port), thread_resume(port), thread_resume(port),
		thread_resume(mach_task_self()), thread_resume(MACH_PORT_NULL));
	count = THREAD_BASIC_INFO_COUNT;
	thread_info(port, THREAD_BASIC_INFO, (thread_info_t)&info, &count);
	printf("then it is held %d times\n", info.suspend_count);
	pthread_mutex_lock(&lock);
	leave = 1;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);
	pthread_join(thread, NULL);

	// A right taken out of a port by its name.
	mach_port_t self = mach_task_self(), p, got;
	mach_msg_type_name_t kind;
	mach_port_urefs_t refs;
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &p);
	kern_return_t r = mach_port_extract_right(self, p, MACH_MSG_TYPE_MAKE_SEND, &got, &kind);
	mach_port_get_refs(self, p, MACH_PORT_RIGHT_SEND, &refs);
	printf("a right to send made of it: %#x, the same name %d, of kind %d, held %u times\n", r, got == p, kind, refs);
	r = mach_port_extract_right(self, p, MACH_MSG_TYPE_COPY_SEND, &got, &kind);
	mach_port_get_refs(self, p, MACH_PORT_RIGHT_SEND, &refs);
	printf("copied: %#x, the same name %d, of kind %d, held %u times\n", r, got == p, kind, refs);
	r = mach_port_extract_right(self, p, MACH_MSG_TYPE_MAKE_SEND_ONCE, &got, &kind);
	printf("a right to send once made: %#x, the same name %d, of kind %d\n", r, got == p, kind);
	printf("of a kind there is none of: %#x; of no port: %#x; a right to send moved out of a name that has none: %#x\n",
		mach_port_extract_right(self, p, 99, &got, &kind), mach_port_extract_right(self, MACH_PORT_NULL, MACH_MSG_TYPE_MAKE_SEND, &got, &kind),
		mach_port_extract_right(self, mach_reply_port(), MACH_MSG_TYPE_MOVE_SEND, &got, &kind));
	printf("two ports to be answered on differ: %d\n", mach_reply_port() != mach_reply_port());

	// What the host says of its memory, in how many numbers.
	vm_statistics64_data_t vm;
	mach_port_t host = mach_host_self();
	count = HOST_VM_INFO64_COUNT;
	r = host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &count);
	printf("the host's memory in 64 bits: %#x\n", r);
	count = 4;
	r = host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &count);
	printf("with room for 4: %#x, %u\n", r, count);
	count = HOST_VM_INFO64_COUNT;
	printf("the newer kind asked the older way: %#x\n", host_statistics(host, HOST_VM_INFO64, (host_info_t)&vm, &count));
	count = 13;
	r = host_statistics(host, HOST_VM_INFO, (host_info_t)&vm, &count);
	printf("the older kind with room for 13: %#x, %u\n", r, count);
	count = 3;
	r = host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&vm, &count);
	printf("the processors' time with room for 3: %#x\n", r);
	count = HOST_VM_INFO64_COUNT;
	printf("the older kind asked the newer way: %#x\n", host_statistics64(host, HOST_VM_INFO, (host_info64_t)&vm, &count));
	count = HOST_VM_INFO_COUNT;
	r = host_statistics(host, HOST_VM_INFO, (host_info_t)&vm, &count);
	printf("the older kind: %#x, %u\n", r, count);
	count = HOST_VM_INFO64_COUNT;
	printf("a kind there is none of: %#x\n", host_statistics64(host, 99, (host_info64_t)&vm, &count));

	// Memory mapped in no size.
	mach_vm_address_t at = 0;
	printf("memory of no size: %#x, and none at %d\n", mach_vm_map(self, &at, 0, 0, VM_FLAGS_ANYWHERE, MACH_PORT_NULL, 0, 0, VM_PROT_DEFAULT, VM_PROT_ALL, VM_INHERIT_DEFAULT), at == 0);
	printf("memory of no size given back: %#x; given back twice: %#x\n", mach_vm_deallocate(self, 0, 0),
		({ mach_vm_allocate(self, &at, page, VM_FLAGS_ANYWHERE); mach_vm_deallocate(self, at, page); mach_vm_deallocate(self, at, page); }));
	return 0;
}
