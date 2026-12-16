// A server on 127.0.0.1 in a thread of this program, answering every connection with one short
// HTTP reply, asked by plain sockets and by NSURLSession, which asks the kernel for a path to it
// first (NECP, by Network.framework): what each is told. Nothing leaves the machine.
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int port;
static const char *reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

static void *serve(void *listener) {
	int l = (int)(intptr_t)listener;
	for (;;) {
		int c = accept(l, NULL, NULL);
		if (c < 0) {
			return NULL;
		}
		char buf[2048];
		ssize_t n = read(c, buf, sizeof buf);
		(void)n;
		write(c, reply, strlen(reply));
		close(c);
	}
}

static void plain(void) {
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int r = connect(s, (struct sockaddr *)&a, sizeof a);
	const char *req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
	write(s, req, strlen(req));
	char buf[256] = {0};
	ssize_t got = 0, n;
	while ((n = read(s, buf + got, sizeof buf - 1 - got)) > 0) {
		got += n;
	}
	close(s);
	printf("plain sockets: connect %d, %s\n", r, strstr(buf, "\r\n\r\nhello") ? "told hello" : "not told");
}

static void session(NSString *host) {
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	NSString *url = [NSString stringWithFormat:@"http://%@:%d/", host, port];
	__block NSString *said = @"timed out";
	[[NSURLSession.sharedSession dataTaskWithURL:[NSURL URLWithString:url]
	                           completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
		                           if (error) {
			                           said = [NSString stringWithFormat:@"error %@ %ld", error.domain, (long)error.code];
		                           } else {
			                           NSString *body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
			                           said = [NSString stringWithFormat:@"%ld, %@", (long)((NSHTTPURLResponse *)response).statusCode,
			                                                             [body isEqual:@"hello"] ? @"told hello" : @"not told"];
		                           }
		                           dispatch_semaphore_signal(done);
	                           }] resume];
	dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC));
	printf("NSURLSession of %s: %s\n", host.UTF8String, said.UTF8String);
}

int main(void) {
	@autoreleasepool {
		int l = socket(AF_INET, SOCK_STREAM, 0);
		int on = 1;
		setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
		struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		bind(l, (struct sockaddr *)&a, sizeof a);
		listen(l, 8);
		socklen_t len = sizeof a;
		getsockname(l, (struct sockaddr *)&a, &len);
		port = ntohs(a.sin_port);
		pthread_t t;
		pthread_create(&t, NULL, serve, (void *)(intptr_t)l);
		plain();
		session(@"127.0.0.1");
	}
	return 0;
}
