// SPDX-License-Identifier: GPL-3.0-or-later
// Booted-system smoke probe. No credentials, account access, or custom TLS trust.
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int direct_resolver(const char *host) {
    unsigned char addresses[64];
    size_t size = sizeof addresses;
    int r = sysctlbyname("net.idroid.resolve4", addresses, &size, (void *)host, strlen(host));
    int e = r ? errno : 0;
    int ok = !r && size >= 4 && size <= sizeof addresses && size % 4 == 0;
    printf("NETFIX resolver host=%s ok=%d errno=%d records=%zu\n", host, ok, e, ok ? size/4 : 0);
    return ok;
}

// Query the private UDP listener through the guest socket ABI, not through Android run-as.
static int private_dns(void) {
    unsigned char q[] = {0x4e,0x46,1,0,0,1,0,0,0,0,0,0,
                          7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    unsigned char r[512];
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return 0;
    struct sockaddr_in dst = {.sin_len=sizeof dst, .sin_family=AF_INET, .sin_port=htons(53)};
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ok = 0;
    if (connect(fd,(struct sockaddr *)&dst,sizeof dst) == 0 &&
        send(fd,q,sizeof q,0) == sizeof q) {
        struct pollfd p = {fd,POLLIN,0};
        if (poll(&p,1,5000) == 1 && (p.revents & POLLIN)) {
            ssize_t n = recv(fd,r,sizeof r,MSG_DONTWAIT);
            ok = n >= 12 && r[0]==q[0] && r[1]==q[1] &&
                 (r[2]&0x82)==0x80 && (r[3]&15)==0 && (r[6]||r[7]);
        }
    }
    close(fd);
    printf("NETFIX guest-udp53 ok=%d\n",ok);
    return ok;
}

static int tcp_one(const struct addrinfo *a) {
    int fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);
    if(fd<0) return 0;
    int ok=0;
    if(fcntl(fd,F_SETFL,O_NONBLOCK)==0) {
        if(connect(fd,a->ai_addr,a->ai_addrlen)==0) ok=1;
        else if(errno==EINPROGRESS) {
            struct pollfd p={fd,POLLOUT,0};
            int error=-1;
            socklen_t len=sizeof error;
            if(poll(&p,1,5000)==1 &&
               getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len)==0 && !error) ok=1;
        }
    }
    close(fd);
    return ok;
}

static int libc_and_tcp(const char *host) {
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM};
    struct addrinfo *list=NULL;
    int e=getaddrinfo(host,"443",&hints,&list);
    int dns=!e && list!=NULL, tcp=0, attempts=0;
    if(dns) for(struct addrinfo *a=list;a && !tcp && attempts<3;a=a->ai_next,++attempts) tcp=tcp_one(a);
    if(list) freeaddrinfo(list);
    printf("NETFIX libc host=%s ok=%d gai=%d tcp443=%d\n",host,dns,e,tcp);
    return dns && tcp;
}

static int https(NSString *url) {
    NSURLSessionConfiguration *cfg=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.HTTPCookieStorage=nil;
    cfg.URLCredentialStorage=nil;
    cfg.URLCache=nil;
    cfg.timeoutIntervalForRequest=15;
    cfg.timeoutIntervalForResource=20;
    NSURLSession *session=[NSURLSession sessionWithConfiguration:cfg];
    dispatch_semaphore_t finished=dispatch_semaphore_create(0);
    __block NSInteger status=0;
    __block NSInteger code=0;
    __block BOOL ok=NO;
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    request.HTTPMethod=@"HEAD";
    NSURLSessionDataTask *task=[session dataTaskWithRequest:request completionHandler:
      ^(NSData *data, NSURLResponse *response, NSError *error) {
        (void)data;
        if([response isKindOfClass:NSHTTPURLResponse.class]) status=((NSHTTPURLResponse *)response).statusCode;
        code=error ? error.code : 0;
        ok=!error && status>=200 && status<400;
        dispatch_semaphore_signal(finished);
      }];
    [task resume];
    long waited=dispatch_semaphore_wait(finished,dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC));
    if(waited) { [task cancel]; [session invalidateAndCancel]; printf("NETFIX https host=%s timeout\n",request.URL.host.UTF8String); return 0; }
    printf("NETFIX https host=%s ok=%d status=%ld error=%ld\n",request.URL.host.UTF8String,ok,(long)status,(long)code);
    [session finishTasksAndInvalidate];
    return ok;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    @autoreleasepool {
        // configd and mDNSResponder start asynchronously during a cold boot.
        sleep(20);
        int host=direct_resolver("example.com");
        int udp=0;
        for(int i=0;i<4 && !udp;i++) { udp=private_dns(); if(!udp) sleep(5); }
        int dns=libc_and_tcp("example.com");
        int apple=libc_and_tcp("www.apple.com");
        int store=libc_and_tcp("apps.apple.com");
        int h1=https(@"https://example.com/");
        int h2=https(@"https://www.apple.com/");
        int h3=https(@"https://apps.apple.com/us/");
        int ok=host && udp && dns && apple && store && h1 && h2 && h3;
        printf("NETFIX_RESULT %s\n",ok?"PASS":"FAIL");
        return ok?0:1;
    }
}
