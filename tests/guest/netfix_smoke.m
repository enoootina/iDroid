// SPDX-License-Identifier: GPL-3.0-or-later
// Booted-system smoke probe. No credentials, account access, or custom TLS trust.
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <ifaddrs.h>
#include <dispatch/dispatch.h>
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

// Separate DNS configuration from actual connectivity. Log no addresses.
static void inspect_configuration(void) {
    struct ifaddrs *list=NULL;
    int e=getifaddrs(&list), en=0, lo=0;
    if(!e) for(struct ifaddrs *i=list;i;i=i->ifa_next) {
        if(!i->ifa_addr || i->ifa_addr->sa_family!=AF_INET) continue;
        if(!strcmp(i->ifa_name,"en0")) en=1;
        if(!strcmp(i->ifa_name,"lo0")) lo=1;
    }
    if(list) freeifaddrs(list);
    printf("NETFIX config interfaces_rc=%d en0_ipv4=%d lo0_ipv4=%d\n",e,en,lo);
    void *lib=dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",RTLD_LAZY);
    if(!lib) { puts("NETFIX config store_library=unavailable"); return; }
    typedef CFTypeRef (*create_fn)(CFAllocatorRef,CFStringRef,void*,void*);
    typedef CFPropertyListRef (*copy_fn)(CFTypeRef,CFStringRef);
    create_fn create=(create_fn)dlsym(lib,"SCDynamicStoreCreate");
    copy_fn copy=(copy_fn)dlsym(lib,"SCDynamicStoreCopyValue");
    CFTypeRef store=create&&copy?create(NULL,CFSTR("netfix.smoke"),NULL,NULL):NULL;
    if(!store) { puts("NETFIX config store_session=unavailable"); return; }
    CFStringRef keys[]={CFSTR("State:/Network/Service/dev.idroid.en0/IPv4"),
                       CFSTR("State:/Network/Service/dev.idroid.en0/DNS"),
                       CFSTR("State:/Network/Global/IPv4"),
                       CFSTR("State:/Network/Global/DNS")};
    const char *names[]={"service_ipv4","service_dns","global_ipv4","global_dns"};
    for(int i=0;i<4;i++) {
        CFPropertyListRef value=copy(store,keys[i]);
        int loop=0, count=0;
        if(value && CFGetTypeID(value)==CFDictionaryGetTypeID()) {
            CFTypeRef servers=CFDictionaryGetValue((CFDictionaryRef)value,CFSTR("ServerAddresses"));
            if(servers && CFGetTypeID(servers)==CFArrayGetTypeID()) {
                count=(int)CFArrayGetCount((CFArrayRef)servers);
                loop=CFArrayContainsValue((CFArrayRef)servers,CFRangeMake(0,count),CFSTR("127.0.0.1"));
            }
        }
        printf("NETFIX config key=%s present=%d servers=%d loopback=%d\n",names[i],value!=NULL,count,loop);
        if(value) CFRelease(value);
    }
    CFRelease(store);
}

static int numeric_tcp(const char *host) {
    uint32_t addresses[16];
    size_t size=sizeof addresses;
    int ok=0;
    if(!sysctlbyname("net.idroid.resolve4",addresses,&size,(void*)host,strlen(host)) &&
       size<=sizeof addresses && size%4==0) {
        for(size_t i=0;i<size/4 && i<2 && !ok;i++) {
            struct sockaddr_in dst={.sin_len=sizeof dst,.sin_family=AF_INET,.sin_port=htons(443)};
            dst.sin_addr.s_addr=addresses[i];
            struct addrinfo a={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM,
                               .ai_protocol=IPPROTO_TCP,.ai_addrlen=sizeof dst,
                               .ai_addr=(struct sockaddr*)&dst};
            ok=tcp_one(&a);
        }
    }
    printf("NETFIX numeric-tcp host=%s ok=%d\n",host,ok);
    return ok;
}

static int libc_and_tcp_inner(const char *host) {
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM};
    struct addrinfo *list=NULL;
    int e=getaddrinfo(host,"443",&hints,&list);
    int dns=!e && list!=NULL, tcp=0, attempts=0;
    if(dns) for(struct addrinfo *a=list;a && !tcp && attempts<3;a=a->ai_next,++attempts) tcp=tcp_one(a);
    if(list) freeaddrinfo(list);
    printf("NETFIX libc host=%s ok=%d gai=%d tcp443=%d\n",host,dns,e,tcp);
    return dns && tcp;
}

// Bound each lookup independently; a stalled libc call must not suppress all
// later endpoint/service observations. The worker owns its result variables.
static int libc_and_tcp(const char *host) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block int ok=0;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        ok=libc_and_tcp_inner(host);
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC))) {
        printf("NETFIX libc host=%s timeout\n",host);
        return 0;
    }
    return ok;
}

// Do not follow redirects when measuring a particular authentication host.
// No custom authentication-challenge handler: Foundation uses normal trust.
@interface NetFixNoRedirect : NSObject <NSURLSessionTaskDelegate>
@end
@implementation NetFixNoRedirect
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response
    newRequest:(NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    (void)session; (void)task; (void)response; (void)request;
    completionHandler(nil);
}
@end

static int https(NSString *url, BOOL endpointOnly) {
    NSURLSessionConfiguration *cfg=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.HTTPCookieStorage=nil;
    cfg.HTTPShouldSetCookies=NO;
    cfg.URLCredentialStorage=nil;
    cfg.URLCache=nil;
    cfg.timeoutIntervalForRequest=15;
    cfg.timeoutIntervalForResource=20;
    NSURLSession *session=endpointOnly ? [NSURLSession sessionWithConfiguration:cfg delegate:[NetFixNoRedirect new] delegateQueue:nil] : [NSURLSession sessionWithConfiguration:cfg];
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
        BOOL correctHost=[response.URL.host.lowercaseString isEqualToString:request.URL.host.lowercaseString] &&
                         [response.URL.scheme.lowercaseString isEqualToString:@"https"];
        // A 401/403/404/405 can be normal for a credential-free HEAD. It is
        // evidence of an HTTP response, not successful authentication.
        ok=!error && (endpointOnly ? correctHost && status>=100 && status<=599 : status>=200 && status<400);
        dispatch_semaphore_signal(finished);
      }];
    [task resume];
    long waited=dispatch_semaphore_wait(finished,dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC));
    if(waited) { [task cancel]; [session invalidateAndCancel]; printf("NETFIX https host=%s timeout\n",request.URL.host.UTF8String); return 0; }
    printf("NETFIX %s host=%s ok=%d status=%ld error=%ld\n",endpointOnly?"auth-transport":"https",request.URL.host.UTF8String,ok,(long)status,(long)code);
    [session finishTasksAndInvalidate];
    return ok;
}

// Credential-free lookup in the normal mobile bootstrap namespace. This tests
// reachability of a registered Mach service, not its privileged methods or an account.
// Access denial can be a probe entitlement limitation, and is never treated as success.
static int account_service(const char *name) {
    typedef kern_return_t (*lookup_fn)(mach_port_t, const char *, mach_port_t *);
    lookup_fn lookup=(lookup_fn)dlsym(RTLD_DEFAULT,"bootstrap_look_up");
    if(!lookup) {
        printf("NETFIX auth-service name=%s unavailable=bootstrap_look_up\n",name);
        return 0;
    }
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block kern_return_t result=KERN_FAILURE;
    __block BOOL found=NO;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        mach_port_t bootstrap=MACH_PORT_NULL, service=MACH_PORT_NULL;
        result=task_get_special_port(mach_task_self(),TASK_BOOTSTRAP_PORT,&bootstrap);
        if(result==KERN_SUCCESS && MACH_PORT_VALID(bootstrap)) result=lookup(bootstrap,name,&service);
        found=result==KERN_SUCCESS && MACH_PORT_VALID(service);
        if(MACH_PORT_VALID(service)) mach_port_deallocate(mach_task_self(),service);
        if(MACH_PORT_VALID(bootstrap)) mach_port_deallocate(mach_task_self(),bootstrap);
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC))) {
        printf("NETFIX auth-service name=%s timeout\n",name);
        return 0;
    }
    printf("NETFIX auth-service name=%s lookup=%d kr=%d\n",name,found,result);
    return found;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    @autoreleasepool {
        // configd and mDNSResponder start asynchronously during a cold boot.
        sleep(20);
        puts("NETFIX phase=network");
        inspect_configuration();
        int direct=direct_resolver("example.com");
        numeric_tcp("example.com");
        numeric_tcp("www.apple.com");
        int udp=0;
        for(int i=0;i<4 && !udp;i++) { udp=private_dns(); if(!udp) sleep(5); }
        int dns=libc_and_tcp("example.com");
        int apple=libc_and_tcp("www.apple.com");
        int store=libc_and_tcp("apps.apple.com");
        int h1=https(@"https://example.com/",NO);
        int h2=https(@"https://www.apple.com/",NO);
        int h3=https(@"https://apps.apple.com/us/",NO);
        int network=direct && udp && dns && apple && store && h1 && h2 && h3;
        printf("NETFIX_NETWORK %s\n",network?"PASS":"FAIL");

        puts("NETFIX phase=auth-transport");
        // Apple's published enterprise network requirements (support.apple.com/101555).
        const char *hosts[]={"account.apple.com","appleid.cdn-apple.com","idmsa.apple.com","gsa.apple.com"};
        int transport=1;
        for(unsigned i=0;i<sizeof hosts/sizeof hosts[0];++i) {
            int d=libc_and_tcp(hosts[i]);
            int h=https([NSString stringWithFormat:@"https://%s/",hosts[i]],YES);
            transport &= d && h;
        }
        // These names come from the original firmware jobs, not fabricated endpoints.
        puts("NETFIX phase=auth-services");
        int ak=account_service("com.apple.ak.auth.xpc");
        int aa=account_service("com.apple.aa.daemon.xpc");
        int setup=account_service("com.apple.appleidsetup.xpc");
        int services=ak && aa && setup;
        int web=https(@"https://www.icloud.com/",NO);
        printf("NETFIX_AUTH_TRANSPORT %s\n",transport?"PASS":"FAIL");
        printf("NETFIX_AUTH_SERVICE_LOOKUP %s\n",services?"PASS":"UNVERIFIED");
        printf("NETFIX_ICLOUD_WEB_HTTP %s\n",web?"PASS":"FAIL");
        printf("NETFIX_SIGNIN NOT_RUN (no credentials or interactive 2FA)\n");
        int ok=network && transport && services && web;
        printf("NETFIX_RESULT %s\n",ok?"PASS":"FAIL");
        return ok?0:1;
    }
}
