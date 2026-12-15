// SPDX-License-Identifier: GPL-3.0-or-later
// Booted-system smoke probe. No credentials, account access, or custom TLS trust.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <WebKit/WebKit.h>
#import <UIKit/UIKit.h>
#import <OSLog/OSLog.h>
#include <os/log.h>
#include <sys/mman.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <ifaddrs.h>
#include <dispatch/dispatch.h>
#include <netdb.h>
#include <dns_sd.h>
#include <sys/un.h>
#include <sys/event.h>
#include <stdlib.h>
#include <stddef.h>
#include <time.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

// Real public page download, not just HEAD. No identifiers, credentials,
// private API calls, body contents, cookies or headers are logged.
static int public_get(NSString *url) {
    NSURLSessionConfiguration *cfg=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.URLCredentialStorage=nil;
    cfg.URLCache=nil;
    cfg.timeoutIntervalForRequest=15;
    cfg.timeoutIntervalForResource=20;
    NSURLSession *session=[NSURLSession sessionWithConfiguration:cfg];
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block NSInteger status=0, code=0;
    __block NSUInteger bytes=0;
    __block BOOL ok=NO, html=NO;
    NSURLRequest *request=[NSURLRequest requestWithURL:[NSURL URLWithString:url]];
    NSURLSessionDataTask *task=[session dataTaskWithRequest:request completionHandler:
      ^(NSData *data, NSURLResponse *response, NSError *error) {
        if([response isKindOfClass:NSHTTPURLResponse.class]) status=((NSHTTPURLResponse *)response).statusCode;
        bytes=data.length;
        code=error ? error.code : 0;
        html=[response.MIMEType.lowercaseString isEqualToString:@"text/html"];
        ok=!error && status>=200 && status<300 && bytes>0 && html &&
            [response.URL.scheme.lowercaseString isEqualToString:@"https"];
        dispatch_semaphore_signal(done);
      }];
    [task resume];
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC))) {
        [session invalidateAndCancel];
        printf("NETFIX public-get host=%s timeout\n",request.URL.host.UTF8String);
        return 0;
    }
    printf("NETFIX public-get host=%s ok=%d status=%ld bytes=%lu html=%d error=%ld\n",
           request.URL.host.UTF8String,ok,(long)status,(unsigned long)bytes,html,(long)code);
    [session finishTasksAndInvalidate];
    return ok;
}

// A unique synthetic item in this disposable CI guest, in its own access
// group from netfix_smoke.entitlements. Never read or modify Apple Account
// items, grant privileged entitlements, or bypass keychain access controls.
static int keychain_probe(void) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block BOOL ok=NO;
    __block BOOL missingEntitlement=NO;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        NSDictionary *query=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService:@"dev.netfix.ci.synthetic",
            (__bridge id)kSecAttrAccount:NSUUID.UUID.UUIDString,
            (__bridge id)kSecAttrAccessGroup:@"NETFIXCI01.dev.netfix.ci.smoke"};
        NSData *value=[@"netfix-ci-test" dataUsingEncoding:NSUTF8StringEncoding];
        NSMutableDictionary *add=[query mutableCopy];
        add[(__bridge id)kSecValueData]=value;
        OSStatus a=SecItemAdd((__bridge CFDictionaryRef)add,NULL);
        printf("NETFIX keychain stage=add status=%d\n",(int)a);
        if(a==errSecSuccess) {
            NSMutableDictionary *read=[query mutableCopy];
            read[(__bridge id)kSecReturnData]=@YES;
            CFTypeRef result=NULL;
            OSStatus b=SecItemCopyMatching((__bridge CFDictionaryRef)read,&result);
            BOOL equal=b==errSecSuccess && result && [value isEqual:(__bridge id)result];
            if(result) CFRelease(result);
            OSStatus c=SecItemDelete((__bridge CFDictionaryRef)query);
            printf("NETFIX keychain stage=read status=%d matched=%d\n",(int)b,equal);
            printf("NETFIX keychain stage=delete status=%d\n",(int)c);
            ok=equal && c==errSecSuccess;
        } else missingEntitlement=a==errSecMissingEntitlement;
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC))) {
        puts("NETFIX_KEYCHAIN UNVERIFIED (timeout)");
        return 0;
    }
    // Print one terminal verdict here. A late worker may still report its
    // numeric stages, but cannot turn an already-timed-out probe into PASS.
    if(missingEntitlement) puts("NETFIX_KEYCHAIN FAIL (own-group entitlement rejected)");
    else printf("NETFIX_KEYCHAIN %s\n",ok?"PASS":"FAIL");
    return ok;
}

// Credential-free browser diagnostics. No account data, no authentication
// submission, and no changes to TLS trust or browser security policy.
@interface NetFixWebProbe : NSObject <WKNavigationDelegate>
@property(nonatomic, copy) NSString *caseLabel;
@property(nonatomic) NSTimeInterval began;
@property(nonatomic) BOOL started;
@property(nonatomic) BOOL committed;
@property(nonatomic) BOOL finished;
@property(nonatomic) BOOL failed;
@property(nonatomic) NSInteger errorCode;
- (void)note:(const char *)event;
@end
@implementation NetFixWebProbe
- (void)note:(const char *)event {
    // Fixed event names and monotonic elapsed time only, no URLs or page contents.
    printf("NETFIX webkit-event case=%s event=%s elapsed_ms=%lld\n",
           self.caseLabel.UTF8String,event,
           (long long)((NSProcessInfo.processInfo.systemUptime-self.began)*1000));
}
- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    if(!self.started) [self note:"start"];
    self.started=YES;
}
- (void)webView:(WKWebView *)webView didReceiveServerRedirectForProvisionalNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    [self note:"redirect"];
}
- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    if(!self.committed) [self note:"commit"];
    self.committed=YES;
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    if(!self.finished) [self note:"finish"];
    self.finished=YES;
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)webView; (void)navigation; self.errorCode=error.code; self.failed=YES;
    [self note:"fail"];
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void)webView; (void)navigation; self.errorCode=error.code; self.failed=YES;
    [self note:"fail-provisional"];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    (void)webView; self.failed=YES; self.errorCode=-1;
    [self note:"content-terminated"];
}
@end

static void webkit_spin(void) {
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
}

// Open only the public sign-in landing page. Never read or submit any fields.
// A public landing page may require a real gesture before it creates an auth frame.
@interface NetFixReadyProbe : NetFixWebProbe <WKScriptMessageHandler>
@property(nonatomic) unsigned observed;
@property(nonatomic) NSTimeInterval widgetBegan;
@property(nonatomic) unsigned frameCount;
@end
@implementation NetFixReadyProbe
- (void)webView:(WKWebView *)webView decidePolicyForNavigationResponse:(WKNavigationResponse *)navigationResponse
    decisionHandler:(void (^)(WKNavigationResponsePolicy))decisionHandler {
    (void)webView;
    NSURLResponse *r=navigationResponse.response;
    if([r isKindOfClass:NSHTTPURLResponse.class]) {
        NSString *host=r.URL.host.lowercaseString;
        const char *group=[host isEqualToString:@"www.icloud.com"]?"icloud":
            [host isEqualToString:@"idmsa.apple.com"]?"idmsa":
            [host isEqualToString:@"appleid.apple.com"]?"appleid":
            [host isEqualToString:@"account.apple.com"]?"account":"other";
        printf("NETFIX_ICLOUD_RESPONSE host=%s top=%d status=%ld\n",group,
               navigationResponse.isForMainFrame,(long)((NSHTTPURLResponse *)r).statusCode);
    }
    decisionHandler(navigationResponse.canShowMIMEType ? WKNavigationResponsePolicyAllow : WKNavigationResponsePolicyCancel);
}
- (void)userContentController:(WKUserContentController *)controller
      didReceiveScriptMessage:(WKScriptMessage *)message {
    (void)controller;
    if(![message.body isKindOfClass:NSNumber.class]) return;
    if([message.name isEqualToString:@"policyBits"]) {
        unsigned v=[message.body unsignedIntValue];
        const char *kinds[]={"other","script","script-element","connect","style","style-element",
            "image","frame","worker","font","media","form","style-attribute","script-attribute"};
        unsigned index=v&255u;
        if(index<sizeof(kinds)/sizeof(kinds[0]) && self.frameCount<96) {
            self.frameCount++;
            printf("NETFIX_ICLOUD_CSP top=%d enforced=%d directive=%s inline=%d\n",
                  !!(v&256u),!!(v&512u),kinds[index],!!(v&1024u));
        }
        return;
    }
    if([message.name isEqualToString:@"frameBits"]) {
        unsigned v=[message.body unsignedIntValue];
        unsigned h=v>>20;
        if(h>3 || self.frameCount>=96) return;
        self.frameCount++;
        const char *names[]={"icloud","idmsa","appleid","account"};
        if((v&8u) && !self.widgetBegan) self.widgetBegan=NSProcessInfo.processInfo.systemUptime;
        printf("NETFIX_ICLOUD_FRAME host=%s top=%d hidden=%d complete=%d input=%d widget=%d form=%d width=%d scripts=%d alert=%d csp=%d script_fail=%d error=%d frame_load=%d load=%d raf=%d timer=%d ms=%lld\n",
            names[h],!!(v&(1u<<19)),!!(v&1u),!!(v&2u),!!(v&4u),!!(v&8u),!!(v&16u),!!(v&32u),!!(v&64u),!!(v&128u),
            !!(v&256u),!!(v&512u),!!(v&1024u),!!(v&2048u),!!(v&4096u),!!(v&8192u),!!(v&16384u),
            (long long)((NSProcessInfo.processInfo.systemUptime-self.began)*1000));
        return;
    }
    unsigned bits=[message.body unsignedIntValue] & 262143u;
    if((bits&64u) && !self.widgetBegan) self.widgetBegan=NSProcessInfo.processInfo.systemUptime;
    if(bits & ~self.observed) {
        self.observed |= bits;
        printf("NETFIX_ICLOUD_DOM seen=%u elapsed_ms=%lld\n",self.observed,
               (long long)((NSProcessInfo.processInfo.systemUptime-self.began)*1000));
    }
}
@end

static int icloud_readiness(void) {
    NetFixReadyProbe *probe=[NetFixReadyProbe new];
    probe.caseLabel=@"icloud-readiness";
    probe.began=NSProcessInfo.processInfo.systemUptime;
    WKWebViewConfiguration *config=[WKWebViewConfiguration new];
    config.websiteDataStore=WKWebsiteDataStore.nonPersistentDataStore;
    // Public WebKit scheduling policy for this detached CI view only.
    config.preferences.inactiveSchedulingPolicy=WKInactiveSchedulingPolicyNone;
    WKUserContentController *controller=config.userContentController;
    WKContentWorld *world=WKContentWorld.defaultClientWorld;
    [controller addScriptMessageHandler:probe contentWorld:world name:@"readyBits"];
    [controller addScriptMessageHandler:probe contentWorld:world name:@"frameBits"];
    [controller addScriptMessageHandler:probe contentWorld:world name:@"policyBits"];
    NSString *frameSource=
        @"(()=>{"
        "if(location.protocol!=='https:')return;"
        "const host=['www.icloud.com','idmsa.apple.com','appleid.apple.com','account.apple.com'].indexOf(location.hostname);"
        "if(host<0)return;"
        "let prev=-1,flags=0;"
        "const report=()=>{"
        "const root=document.documentElement;"
        "const b=flags|(document.hidden?1:0)|(document.readyState==='complete'?2:0)|(document.querySelector('input:not([type=hidden])')?4:0)|(document.querySelector('.auth-widget-container iframe')?8:0)|(document.querySelector('form')?16:0)|(root && root.clientWidth>0?32:0)|(document.querySelector('script')?64:0)|(document.querySelector('[role=alert]')?128:0);"
        "if(b!==prev){prev=b;window.webkit.messageHandlers.frameBits.postMessage((host<<20)|(self===top?1<<19:0)|b);}"
        "};"
        "function mark(bit){flags|=bit;report();}"
        "addEventListener('securitypolicyviolation',e=>{"
        "const tags=['other','script-src','script-src-elem','connect-src','style-src','style-src-elem','img-src','frame-src','worker-src','font-src','media-src','form-action','style-src-attr','script-src-attr'];"
        "const v=Math.max(0,tags.indexOf(e.effectiveDirective))|(self===top?256:0)|(e.disposition==='enforce'?512:0)|(e.blockedURI==='inline'?1024:0);"
        "window.webkit.messageHandlers.policyBits.postMessage(v);"
        "mark(256);"
        "});"
        "addEventListener('error',e=>mark(e.target && e.target.tagName==='SCRIPT'?512:1024),true);"
        "addEventListener('load',e=>{if(e.target && e.target.tagName==='IFRAME')mark(2048);},true);"
        "addEventListener('load',()=>mark(4096));"
        "document.addEventListener('visibilitychange',report);"
        "requestAnimationFrame(()=>mark(8192));"
        "setTimeout(()=>mark(16384),1000);"
        "[250,2000,5000,15000,30000,50000,60000].forEach(t=>setTimeout(report,t));"
        "report();"
        "})()";
    [controller addUserScript:[[WKUserScript alloc] initWithSource:frameSource
        injectionTime:WKUserScriptInjectionTimeAtDocumentStart forMainFrameOnly:NO inContentWorld:world]];
    NSString *source=
        @"(()=>{"
        "if(location.protocol!=='https:')return;"
        "const auth=['idmsa.apple.com','appleid.apple.com','account.apple.com'].includes(location.hostname);"
        "if(!auth && location.hostname!=='www.icloud.com')return;"
        "let prev=0,n=0,opened=false;"
        "const enabled=e=>!e.matches(':disabled,[aria-disabled=true]');"
        "const layout=e=>e.getClientRects().length>0 && getComputedStyle(e).visibility==='visible';"
        "const visible=e=>layout(e)&&enabled(e);"
        "const any=q=>Array.from(document.querySelectorAll(q)).some(visible);"
        "function inspect(){"
        "let bits=(self===top?1:0)|((location.hostname==='idmsa.apple.com' && self!==top)?2:0);"
        "const user='input#account_name_text_field,input[autocomplete=username],input[type=email]';"
        "const inputs=Array.from(document.querySelectorAll(user));"
        "if(inputs.length)bits|=4096;"
        "if(inputs.some(e=>!e.readOnly && visible(e)))bits|=4;"
        "const landing='.landing-page .sign-in-button:not(.authenticated)';"
        "const controls=Array.from(document.querySelectorAll(landing)).filter(x=>!x.closest('form'));"
        "const control=controls.find(visible)||controls[0];"
        "if(control)bits|=512;"
        "const child=control && control.querySelector('button,[role=button]');"
        "const start=control && (visible(control)?control:child);"
        "if(document.querySelector('.unsupported-content'))bits|=1024;"
        "if(any('input:not([type=hidden])'))bits|=2048;"
        "if(start && visible(start))bits|=8;"
        "if(document.querySelector('.landing-page'))bits|=32;"
        "if(document.querySelector('iframe'))bits|=64;"
        "if(document.hidden)bits|=128;"
        "if(n>0)bits|=256;"
        "if(control && layout(control))bits|=8192;"
        "if(child && layout(child))bits|=16384;"
        "if(control && (!enabled(control)||(child && !enabled(child))))bits|=32768;"
        "if(location.pathname==='/')bits|=65536;"
        "if(!document.hidden)bits|=131072;"
        "const open=!!start && visible(start) &&"
        "enabled(start) && enabled(control) && (!child||enabled(child)) && !auth && self===top && !opened && location.pathname==='/' &&"
        "!start.closest('form') && !start.form && !inputs.length && !document.querySelector('input[type=password]');"
        "if(open){opened=true;start.click();}"
        "if(opened)bits|=16;"
        "if(bits!==prev){window.webkit.messageHandlers.readyBits.postMessage(bits);prev=bits;}"
        "}"
        "const observer=new MutationObserver(inspect);"
        "observer.observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['class','style','disabled','readonly','aria-disabled']});"
        "inspect();"
        "const timer=setInterval(()=>{n++;inspect();if(n>=185 || (prev&4)){observer.disconnect();clearInterval(timer);}},500);"
        "})()";
    [controller addUserScript:[[WKUserScript alloc] initWithSource:source
        injectionTime:WKUserScriptInjectionTimeAtDocumentEnd forMainFrameOnly:NO inContentWorld:world]];
    WKWebView *view=[[WKWebView alloc] initWithFrame:CGRectMake(0,0,390,844) configuration:config];
    view.navigationDelegate=probe;
    WKNavigation *nav=[view loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"https://www.icloud.com/"]]];
    printf("NETFIX_ICLOUD_VIEW window=%d main_thread=%d\n",view.window!=nil,NSThread.isMainThread);
    while(nav && !probe.failed && !(probe.observed&4u)) {
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(now-probe.began>=90 || (probe.widgetBegan && now-probe.widgetBegan>=65)) break;
        webkit_spin();
    }
    [view stopLoading];
    view.navigationDelegate=nil;
    [controller removeScriptMessageHandlerForName:@"frameBits" contentWorld:world];
    [controller removeScriptMessageHandlerForName:@"policyBits" contentWorld:world];
    [controller removeScriptMessageHandlerForName:@"readyBits" contentWorld:world];
    printf("NETFIX_ICLOUD_READY accepted=%d finished=%d failed=%d error=%ld main_seen=%d idmsa_seen=%d username_seen=%d button_seen=%d landing_click=%d landing_seen=%d frame_seen=%d hidden_seen=%d timer_seen=%d control_seen=%d unsupported_seen=%d input_seen=%d username_dom=%d control_layout=%d child_layout=%d disabled=%d root_path=%d foreground=%d submitted=0\n",
           nav!=nil,probe.finished,probe.failed,(long)probe.errorCode,
           !!(probe.observed&1u),!!(probe.observed&2u),!!(probe.observed&4u),!!(probe.observed&8u),!!(probe.observed&16u),!!(probe.observed&32u),
           !!(probe.observed&64u),!!(probe.observed&128u),!!(probe.observed&256u),
           !!(probe.observed&512u),!!(probe.observed&1024u),!!(probe.observed&2048u),
           !!(probe.observed&4096u),!!(probe.observed&8192u),!!(probe.observed&16384u),
           !!(probe.observed&32768u),!!(probe.observed&65536u),!!(probe.observed&131072u));
    return nav && !probe.failed && (probe.observed&4u) ? 0 : 2;
}

static int webkit_page(BOOL local, const char *label) {
    printf("NETFIX webkit case=%s stage=create\n",label);
    WKWebViewConfiguration *config=[WKWebViewConfiguration new];
    config.websiteDataStore=WKWebsiteDataStore.nonPersistentDataStore;
    WKWebView *view=[[WKWebView alloc] initWithFrame:CGRectMake(0,0,390,844) configuration:config];
    NetFixWebProbe *probe=[NetFixWebProbe new];
    probe.caseLabel=[NSString stringWithUTF8String:label];
    probe.began=NSProcessInfo.processInfo.systemUptime;
    view.navigationDelegate=probe;
    WKNavigation *requested=nil;
    if(local) {
        requested=[view loadHTMLString:@"<!doctype html><html><body><form><input id='synthetic'><button type='button' id='check'>Check</button></form><script>document.getElementById('check').onclick=()=>document.body.dataset.result=document.getElementById('synthetic').value;</script></body></html>" baseURL:nil];
    } else {
        requested=[view loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"https://www.icloud.com/"]]];
    }
    printf("NETFIX webkit-request case=%s accepted=%d\n",label,requested!=nil);
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+30;
    NSTimeInterval nextSample=NSProcessInfo.processInfo.systemUptime+5;
    while(!probe.finished && !probe.failed && NSProcessInfo.processInfo.systemUptime<deadline) {
        webkit_spin();
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(now>=nextSample && !probe.finished && !probe.failed) {
            printf("NETFIX webkit-state case=%s elapsed_ms=%lld start=%d commit=%d loading=%d progress_pct=%d\n",
                   label,(long long)((now-probe.began)*1000),probe.started,probe.committed,
                   view.isLoading,(int)(view.estimatedProgress*100));
            nextSample=now+10;
        }
    }
    // Freeze the original verdict before any supplemental diagnostic.
    BOOL navigationPassed=probe.finished && !probe.failed;
    printf("NETFIX webkit case=%s stage=navigation finished=%d failed=%d error=%ld\n",
           label,probe.finished,probe.failed,(long)probe.errorCode);
    printf("NETFIX webkit-final case=%s start=%d commit=%d loading=%d progress_pct=%d\n",
           label,probe.started,probe.committed,view.isLoading,(int)(view.estimatedProgress*100));
    if(!navigationPassed) {
        if(!probe.failed) {
            // A separate, read-only, five-second diagnostic after the original timeout.
            // Bits 0-1: DOM readiness (1 loading, 2 interactive, 3 complete);
            // bit 2: body exists; bits 3-4: synthetic input and button exist.
            // Neither late navigation success nor this result can pass the original test.
            __block BOOL domDone=NO;
            __block NSInteger domBits=-1, domError=0;
            [view evaluateJavaScript:@"(function(){let r=document.readyState;return (r==='complete'?3:r==='interactive'?2:r==='loading'?1:0)+(document.body?4:0)+(document.getElementById('synthetic')?8:0)+(document.getElementById('check')?16:0);})()"
                completionHandler:^(id value,NSError *error) {
                    domError=error?error.code:0;
                    if(!error && [value isKindOfClass:NSNumber.class]) domBits=[value integerValue];
                    domDone=YES;
                }];
            NSTimeInterval diagDeadline=NSProcessInfo.processInfo.systemUptime+5;
            while(!domDone && !probe.failed && NSProcessInfo.processInfo.systemUptime<diagDeadline) webkit_spin();
            printf("NETFIX webkit-timeout-dom case=%s completed=%d bits=%ld error=%ld late_finish=%d\n",
                   label,domDone,(long)domBits,(long)domError,probe.finished);
        }
        [view stopLoading]; view.navigationDelegate=nil; return 0;
    }
    NSString *js=local ?
        @"(function(){let i=document.getElementById('synthetic');i.value='netfix-ci';document.getElementById('check').click();return document.body.dataset.result==='netfix-ci';})()" :
        @"(function(){return document.readyState==='complete' && !!document.body && document.scripts.length>0;})()";
    __block BOOL done=NO, ok=NO;
    __block NSInteger errorCode=0;
    [view evaluateJavaScript:js completionHandler:^(id value,NSError *error) {
        errorCode=error?error.code:0;
        ok=!error && [value isKindOfClass:NSNumber.class] && [value boolValue];
        done=YES;
    }];
    deadline=NSProcessInfo.processInfo.systemUptime+15;
    while(!done && !probe.failed && NSProcessInfo.processInfo.systemUptime<deadline) webkit_spin();
    int success=done && ok && !probe.failed;
    printf("NETFIX webkit case=%s stage=javascript completed=%d ok=%d error=%ld\n",
           label,done,success,(long)errorCode);
    [view stopLoading]; view.navigationDelegate=nil;
    return success;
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

// Check the local daemon endpoint separately from DNS-SD client processing.
static void local_dns_socket(void) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    int ok=0,e=0;
    struct sockaddr_un a={.sun_len=sizeof a,.sun_family=AF_UNIX};
    strlcpy(a.sun_path,"/var/run/mDNSResponder",sizeof a.sun_path);
    if(fd<0) e=errno;
    else if(fcntl(fd,F_SETFL,O_NONBLOCK)<0) e=errno;
    else if(connect(fd,(struct sockaddr*)&a,sizeof a)==0) ok=1;
    else if(errno==EINPROGRESS) {
        struct pollfd p={fd,POLLOUT,0};
        socklen_t len=sizeof e;
        if(poll(&p,1,3000)>0 && getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&len)==0) ok=!e;
        else e=ETIMEDOUT;
    } else e=errno;
    if(fd>=0) close(fd);
    printf("NETFIX control mdns_socket_connect=%d errno=%d\n",ok,e);
}

struct DNSProbe {
    int callbacks, addresses;
    DNSServiceErrorType last;
};

static void dns_address(DNSServiceRef ref,DNSServiceFlags flags,uint32_t iface,
    DNSServiceErrorType error,const char *host,const struct sockaddr *addr,
    uint32_t ttl,void *context) {
    (void)ref; (void)iface; (void)host; (void)ttl;
    struct DNSProbe *p=context;
    ++p->callbacks; p->last=error;
    if(!error && (flags & kDNSServiceFlagsAdd) && addr && addr->sa_family==AF_INET)
        ++p->addresses;
}

static void dns_record(DNSServiceRef ref,DNSServiceFlags flags,uint32_t iface,
    DNSServiceErrorType error,const char *host,uint16_t type,uint16_t cls,
    uint16_t len,const void *data,uint32_t ttl,void *context) {
    (void)ref; (void)iface; (void)host; (void)ttl; (void)cls;
    struct DNSProbe *p=context;
    ++p->callbacks; p->last=error;
    if(!error && (flags & kDNSServiceFlagsAdd) && type==1 && len==4 && data)
        ++p->addresses;
}

static void dnssd_inner(int query) {
    // DNS-SD is part of libSystem on iOS, not a separate libdns_sd
    // image. Try the normal global exports, then the actual system image.
    void *lib=RTLD_DEFAULT;
    if(!dlsym(lib,"DNSServiceQueryRecord") || !dlsym(lib,"DNSServiceGetAddrInfo")) {
        lib=dlopen("/usr/lib/system/libsystem_dnssd.dylib",RTLD_LAZY);
        if(!lib) { printf("NETFIX control dnssd mode=%d library=unavailable\n",query); return; }
    }
    __typeof__(&DNSServiceQueryRecord) qr=(__typeof__(qr))dlsym(lib,"DNSServiceQueryRecord");
    __typeof__(&DNSServiceGetAddrInfo) ai=(__typeof__(ai))dlsym(lib,"DNSServiceGetAddrInfo");
    __typeof__(&DNSServiceRefSockFD) sock=(__typeof__(sock))dlsym(lib,"DNSServiceRefSockFD");
    __typeof__(&DNSServiceProcessResult) process=(__typeof__(process))dlsym(lib,"DNSServiceProcessResult");
    __typeof__(&DNSServiceRefDeallocate) release=(__typeof__(release))dlsym(lib,"DNSServiceRefDeallocate");
    if(!qr || !ai || !sock || !process || !release) {
        printf("NETFIX control dnssd mode=%d symbols=unavailable\n",query); return;
    }
    DNSServiceRef ref=NULL;
    struct DNSProbe result={0};
    DNSServiceErrorType start=query ? qr(&ref,0,0,"example.com.",kDNSServiceType_A,kDNSServiceClass_IN,dns_record,&result)
        : ai(&ref,0,0,kDNSServiceProtocol_IPv4,"example.com.",dns_address,&result);
    printf("NETFIX control dnssd mode=%d start=%d\n",query,start);
    if(start || !ref) return;
    int fd=sock(ref), ready=0, processed=0;
    for(int i=0;i<3 && !result.callbacks;i++) {
        struct pollfd p={fd,POLLIN,0};
        ready=poll(&p,1,3000);
        if(ready<=0 || !(p.revents&POLLIN)) break;
        processed=process(ref);
        if(processed) break;
    }
    printf("NETFIX control dnssd mode=%d fd_valid=%d poll=%d process=%d callbacks=%d addresses=%d error=%d\n",
           query,fd>=0,ready,processed,result.callbacks,result.addresses,result.last);
    release(ref);
}

static void dnssd_bounded(int query) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        dnssd_inner(query);
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC)))
        printf("NETFIX control dnssd mode=%d timeout\n",query);
}

// Read the actual resolver snapshot used by mDNSResponder, not only
// the Dynamic Store keys that IPMonitor publishes. Prefix layouts from
// Apple's configd/dnsinfo/dnsinfo.h (DNSINFO_VERSION 20170629, pack(4)).
// Do not modify the configuration or emit any names or addresses.
#pragma pack(push,4)
struct ResolverPrefix {
    const char *domain;
    int32_t n_nameserver;
    struct sockaddr **nameserver;
};
struct ConfigPrefix {
    int32_t n_resolver;
    struct ResolverPrefix **resolver;
    int32_t n_scoped_resolver;
    struct ResolverPrefix **scoped_resolver;
    uint64_t generation;
    int32_t n_service_specific_resolver;
    struct ResolverPrefix **service_specific_resolver;
    uint32_t version;
};
#pragma pack(pop)
_Static_assert(offsetof(struct ConfigPrefix, version)==44,"dns_config_t prefix");
_Static_assert(offsetof(struct ResolverPrefix,nameserver)==12,"dns_resolver_t prefix");

static void inspect_dns_snapshot_inner(void) {
    typedef struct ConfigPrefix *(*copy_fn)(void);
    typedef void (*free_fn)(struct ConfigPrefix *);
    void *lib=RTLD_DEFAULT;
    copy_fn copy=(copy_fn)dlsym(lib,"dns_configuration_copy");
    free_fn release=(free_fn)dlsym(lib,"dns_configuration_free");
    if(!copy || !release) {
        lib=dlopen("/usr/lib/system/libsystem_configuration.dylib",RTLD_LAZY);
        if(lib) {
            copy=(copy_fn)dlsym(lib,"dns_configuration_copy");
            release=(free_fn)dlsym(lib,"dns_configuration_free");
        }
    }
    if(!copy || !release) {
        puts("NETFIX control dns_snapshot symbols=unavailable");
        return;
    }
    struct ConfigPrefix *cfg=copy();
    if(!cfg) { puts("NETFIX control dns_snapshot null=1"); return; }
    printf("NETFIX control dns_snapshot version=%u ordinary=%d scoped=%d service=%d\n",
           cfg->version,cfg->n_resolver,cfg->n_scoped_resolver,cfg->n_service_specific_resolver);
    if(cfg->version==20170629) {
        int32_t counts[]={cfg->n_resolver,cfg->n_scoped_resolver,cfg->n_service_specific_resolver};
        struct ResolverPrefix **lists[]={cfg->resolver,cfg->scoped_resolver,cfg->service_specific_resolver};
        for(int group=0;group<3;++group) {
            if(counts[group]<0 || counts[group]>128 || (counts[group] && !lists[group])) continue;
            int servers=0, loopback=0;
            for(int i=0;i<counts[group];++i) {
                struct ResolverPrefix *r=lists[group][i];
                if(!r || r->n_nameserver<0 || r->n_nameserver>64 ||
                   (r->n_nameserver && !r->nameserver)) continue;
                servers+=r->n_nameserver;
                for(int j=0;j<r->n_nameserver;++j) {
                    const struct sockaddr *sa=r->nameserver[j];
                    if(sa && sa->sa_family==AF_INET && sa->sa_len>=sizeof(struct sockaddr_in) &&
                       ((const struct sockaddr_in*)sa)->sin_addr.s_addr==htonl(INADDR_LOOPBACK)) ++loopback;
                }
            }
            printf("NETFIX control dns_snapshot group=%d nameservers=%d loopback=%d\n",group,servers,loopback);
        }
    } else puts("NETFIX control dns_snapshot layout=unverified");
    release(cfg);
}

static void inspect_dns_snapshot(void) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        inspect_dns_snapshot_inner();
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC)))
        puts("NETFIX control dns_snapshot timeout");
}

static void numeric_name(void) {
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM,.ai_flags=AI_NUMERICHOST},*list=NULL;
    int e=getaddrinfo("127.0.0.1","443",&hints,&list);
    printf("NETFIX control numeric_getaddrinfo=%d gai=%d\n",!e&&list!=NULL,e);
    if(list) freeaddrinfo(list);
}

// Read actual SystemConfiguration reachability without forcing flags.
static void reachability_inner(void) {
    void *lib=dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",RTLD_LAZY);
    if(!lib) { puts("NETFIX reachability library=unavailable"); return; }
    typedef CFTypeRef (*addr_fn)(CFAllocatorRef,const struct sockaddr*);
    typedef CFTypeRef (*name_fn)(CFAllocatorRef,const char*);
    typedef Boolean (*flags_fn)(CFTypeRef,uint32_t*);
    addr_fn address=(addr_fn)dlsym(lib,"SCNetworkReachabilityCreateWithAddress");
    name_fn name=(name_fn)dlsym(lib,"SCNetworkReachabilityCreateWithName");
    flags_fn flags=(flags_fn)dlsym(lib,"SCNetworkReachabilityGetFlags");
    if(!address || !name || !flags) { puts("NETFIX reachability symbols=unavailable"); return; }
    struct sockaddr_in zero={.sin_len=sizeof zero,.sin_family=AF_INET};
    const char* labels[]={"default-route","example.com","www.apple.com"};
    for(int i=0;i<3;i++) {
        CFTypeRef ref=i?name(NULL,labels[i]):address(NULL,(struct sockaddr*)&zero);
        uint32_t bits=0; int rc=ref?flags(ref,&bits):0;
        printf("NETFIX reachability target=%s ok=%d flags=0x%x reachable=%d connection_required=%d\n",
               labels[i],rc,bits,!!(bits&2),!!(bits&4));
        if(ref) CFRelease(ref);
    }
}
static void reachability(void) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        reachability_inner();
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC)))
        puts("NETFIX reachability timeout");
}
// CI-only synthetic socket activation. This does not touch the real DNS job.
static int activation_server(void) {
    typedef int (*activate_fn)(const char*,int**,size_t*);
    activate_fn activate=(activate_fn)dlsym(RTLD_DEFAULT,"launch_activate_socket");
    if(!activate) {
        void *lib=dlopen("/usr/lib/system/libxpc.dylib",RTLD_LAZY);
        if(lib) activate=(activate_fn)dlsym(lib,"launch_activate_socket");
    }
    if(!activate) { puts("NETFIX activation server symbol=unavailable"); return 1; }
    int *fds=NULL; size_t count=0;
    puts("NETFIX activation server phase=activate");
    int rc=activate("Listener",&fds,&count);
    printf("NETFIX activation server rc=%d count=%zu\n",rc,count);
    int ok=0;
    if(!rc && count==1 && fds) {
        int fd=fds[0], type=0, listening=0;
        int valid=fcntl(fd,F_GETFD);
        int valid_error=valid<0?errno:0;
        printf("NETFIX activation server fd=%d valid=%d errno=%d\n",fd,valid>=0,valid_error);
        socklen_t len=sizeof type;
        int t=getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len);
        len=sizeof listening;
        int l=getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listening,&len);
        printf("NETFIX activation server type_rc=%d type=%d listen_rc=%d listening=%d\n",t,type,l,listening);
        // The private retained copy is allocated from fd 2000 upward.
        // A service must receive the listener only through its Mach right,
        // not inherit another copy of that same socket from launchd.
        struct stat own={0};
        int no_leak=fstat(fd,&own)==0;
        unsigned inherited=0;
        if(no_leak) {
            for(int candidate=2000;candidate<2512;candidate++) {
                if(candidate==fd) continue;
                struct stat st={0};
                if(!fstat(candidate,&st) && st.st_dev==own.st_dev &&
                   st.st_ino==own.st_ino && S_ISSOCK(st.st_mode)) ++inherited;
            }
            no_leak=inherited==0;
        }
        printf("NETFIX activation server retained_inherited=%u isolated=%d\n",inherited,no_leak);
        int kq=kqueue();
        if(kq>=0) {
            struct kevent64_s ev={.ident=(uint64_t)fd,.filter=EVFILT_READ,.flags=EV_ADD|EV_ONESHOT};
            struct timespec wait={8,0};
            int n=kevent64(kq,&ev,1,&ev,1,0,&wait);
            printf("NETFIX activation server event=%d flags=%u data=%lld\n",n,n==1?ev.flags:0,n==1?(long long)ev.data:0);
            if(n==1 && !(ev.flags&(EV_ERROR|EV_EOF)) && ev.data>0) {
                int peer=accept(fd,NULL,NULL);
                printf("NETFIX activation server accept=%d errno=%d\n",peer>=0,peer<0?errno:0);
                if(peer>=0) {
                    struct pollfd p={peer,POLLIN,0};
                    char b=0;
                    int ready=poll(&p,1,8000);
                    int poll_error=ready<0?errno:0;
                    ssize_t nr=(ready==1 && (p.revents&POLLIN))?recv(peer,&b,1,MSG_DONTWAIT):-1;
                    int read_error=nr<0?errno:0;
                    printf("NETFIX activation server read poll=%d revents=%d poll_errno=%d n=%zd errno=%d\n",
                           ready,p.revents,poll_error,nr,read_error);
                    // Use send, whose kernel translation suppresses host SIGPIPE.
                    // A client that timed out must not kill the diagnostic before its report.
                    ssize_t nw=(nr==1 && b=='Q')?send(peer,"R",1,0):-1;
                    int write_error=nw<0?errno:0;
                    printf("NETFIX activation server reply n=%zd errno=%d\n",nw,write_error);
                    ok=no_leak && !t && type==SOCK_STREAM && !l && listening && nr==1 && b=='Q' && nw==1;
                    close(peer);
                }
            }
            close(kq);
        }
    }
    if(!rc && fds) for(size_t i=0;i<count;i++) close(fds[i]);
    free(fds);
    printf("NETFIX activation server result=%d\n",ok);
    return !ok;
}

static int activation_client(void) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0), ok=0, e=0;
    struct sockaddr_un a={.sun_len=sizeof a,.sun_family=AF_UNIX};
    strlcpy(a.sun_path,"/private/var/tmp/netfix-activation.sock",sizeof a.sun_path);
    if(fd>=0 && fcntl(fd,F_SETFL,O_NONBLOCK)==0) {
        int rc=connect(fd,(struct sockaddr*)&a,sizeof a);
        if(rc<0 && errno==EINPROGRESS) {
            struct pollfd p={fd,POLLOUT,0}; socklen_t len=sizeof e;
            if(poll(&p,1,3000)==1 && !getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&len) && !e) rc=0;
            else e=e?e:ETIMEDOUT;
        } else if(rc<0) e=errno;
        printf("NETFIX activation client connect=%d errno=%d\n",rc==0,e);
        if(!rc && send(fd,"Q",1,0)==1) {
            struct pollfd p={fd,POLLIN,0}; char b=0;
            // The previous run accepted the connection, but the client gave
            // up at 20s before the server could report its reply. Allow cold
            // launchd activation time, recording the actual poll result.
            int ready=poll(&p,1,90000);
            int pe=ready<0?errno:0;
            ssize_t n=(ready==1 && (p.revents&POLLIN))?recv(fd,&b,1,MSG_DONTWAIT):-1;
            printf("NETFIX activation client read poll=%d revents=%d poll_errno=%d n=%zd\n",ready,p.revents,pe,n);
            ok=n==1 && b=='R';
        }
    }
    if(fd>=0) close(fd);
    printf("NETFIX activation client result=%d\n",ok);
    return ok;
}

// Separate credential-free JavaScriptCore control: no WKWebView or network.
// It runs in its own CI launchd job so a crash cannot hide the browser result.
static int jsc_control(void) {
    puts("NETFIX JSC_CONTROL stage=load");
    void *lib=dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",RTLD_LAZY|RTLD_LOCAL);
    if(!lib) { puts("NETFIX_JSC_CONTROL FAIL (load)"); return 1; }
    typedef void *(*create_ctx_fn)(void *);
    typedef void (*release_fn)(void *);
    typedef void *(*create_str_fn)(const char *);
    typedef const void *(*eval_fn)(void *,void *,void *,void *,int,const void **);
    typedef double (*number_fn)(void *,const void *,const void **);
    create_ctx_fn create=(create_ctx_fn)dlsym(lib,"JSGlobalContextCreate");
    release_fn release=(release_fn)dlsym(lib,"JSGlobalContextRelease");
    create_str_fn str=(create_str_fn)dlsym(lib,"JSStringCreateWithUTF8CString");
    release_fn str_release=(release_fn)dlsym(lib,"JSStringRelease");
    eval_fn eval=(eval_fn)dlsym(lib,"JSEvaluateScript");
    number_fn number=(number_fn)dlsym(lib,"JSValueToNumber");
    if(!create||!release||!str||!str_release||!eval||!number) {
        puts("NETFIX_JSC_CONTROL FAIL (symbols)"); return 1;
    }
    puts("NETFIX JSC_CONTROL stage=context");
    void *ctx=create(NULL);
    if(!ctx) { puts("NETFIX_JSC_CONTROL FAIL (context)"); return 1; }
    puts("NETFIX JSC_CONTROL stage=eval");
    void *script=str("(()=>{let n=0;for(let i=0;i<1000;++i)n+=i;return n;})()");
    if(!script) { release(ctx); puts("NETFIX_JSC_CONTROL FAIL (script)"); return 1; }
    const void *error=NULL;
    const void *value=eval(ctx,script,NULL,NULL,1,&error);
    double result=(!error&&value)?number(ctx,value,&error):0;
    int ok=!error && value && result==499500;
    str_release(script);
    release(ctx);
    printf("NETFIX_JSC_CONTROL %s\n",ok?"PASS":"FAIL");
    return !ok;
}

// Exercise the real BSD mprotect path used by libmalloc's mvm_protect.
// The protection is actually changed; it is never bypassed or simulated.
static int guard_protection_probe(void) {
    const size_t page = (size_t)getpagesize();
    const unsigned pages = 1024;
    if(page != 16384) {
        printf("NETFIX_GUARD_PROBE FAIL page=%zu errno=0 operations=0\n",page);
        return 0;
    }
    const size_t length = page * pages;
    unsigned char *mem = mmap(NULL,length,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    if(mem==MAP_FAILED) {
        printf("NETFIX_GUARD_PROBE FAIL page=%zu errno=%d operations=0\n",page,errno);
        return 0;
    }
    unsigned operations=0;
    int error=0;
    for(unsigned i=0;i<pages;i++) mem[i*page]=(unsigned char)(i^0x5a);
    for(unsigned round=0;round<4&&!error;round++) {
        for(unsigned i=round%2;i<pages;i+=2) {
            if(mprotect(mem+i*page,page,PROT_NONE)) { error=errno; break; }
            ++operations;
        }
        // Restore the original protections and check that all bytes survived.
        // On any failure stop, release the mapping, and report a failure.
        if(!error) {
            for(unsigned i=round%2;i<pages;i+=2) {
                if(mprotect(mem+i*page,page,PROT_READ|PROT_WRITE)) { error=errno; break; }
                ++operations;
            }
        }
        if(!error) {
            for(unsigned i=0;i<pages;i++)
                if(mem[i*page]!=(unsigned char)(i^0x5a)) { error=EIO; break; }
        }
    }
    if(munmap(mem,length) && !error) error=errno;
    printf("NETFIX_GUARD_PROBE %s page=%zu errno=%d operations=%u\n",
           error?"FAIL":"PASS",page,error,operations);
    return !error && operations==4096;
}

// Only the probe's own synthetic public messages. No account data, other
// processes' entries, private log arguments, credentials or raw log export.
static void log_store_probe(void) {
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block BOOL seen=NO;
    __block NSInteger errorCode=0;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        @autoreleasepool {
            @try {
                NSDate *start=[NSDate dateWithTimeIntervalSinceNow:-2];
                os_log_t logger=os_log_create("dev.netfix.ci.logprobe","synthetic");
                for(unsigned i=0;i<2048;i++) {
                    os_log_error(logger,"NETFIX synthetic record %{public}u",i);
                    if((i&63u)==63u) usleep(1000);
                }
                os_log_error(logger,"NETFIX synthetic readback marker");
                sleep(3);
                NSError *err=nil;
                OSLogStore *store=[OSLogStore storeWithScope:OSLogStoreCurrentProcessIdentifier error:&err];
                if(store) {
                    NSPredicate *predicate=[NSPredicate predicateWithFormat:@"subsystem == %@",@"dev.netfix.ci.logprobe"];
                    OSLogEnumerator *entries=[store entriesEnumeratorWithOptions:0
                        position:[store positionWithDate:start] predicate:predicate error:&err];
                    for(unsigned i=0;entries&&i<4096;i++) {
                        OSLogEntry *entry=[entries nextObject];
                        if(!entry) break;
                        if([entry.composedMessage isEqualToString:@"NETFIX synthetic readback marker"]) {
                            seen=YES;
                            break;
                        }
                    }
                }
                errorCode=err?err.code:0;
            } @catch(NSException *exception) {
                (void)exception;
                errorCode=-1;
            }
        }
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,30*NSEC_PER_SEC))) {
        puts("NETFIX_LOG_STORE TIMEOUT");
        return;
    }
    printf("NETFIX_LOG_STORE %s code=%ld\n",seen?"PASS":"UNVERIFIED",(long)errorCode);
}

int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    if(argc==2 && !strcmp(argv[1],"activation-server")) return activation_server();
    if(argc==2 && !strcmp(argv[1],"jsc-control")) return jsc_control();
    @autoreleasepool {
        if(argc==2 && !strcmp(argv[1],"icloud-readiness")) return icloud_readiness();
        // configd and mDNSResponder start asynchronously during a cold boot.
        sleep(20);
        puts("NETFIX phase=activation");
        int activation=activation_client();
        printf("NETFIX_ACTIVATION %s\n",activation?"PASS":"FAIL");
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
        reachability();
        int h1=https(@"https://example.com/",NO);
        int h2=https(@"https://www.apple.com/",NO);
        int h3=https(@"https://apps.apple.com/us/",NO);
        int network=direct && udp && dns && apple && store && h1 && h2 && h3;
        // Require a second successful round before calling the external network
        // smoke stable. A first failure remains a failure; do not retry it away.
        if(network) {
            puts("NETFIX phase=network-repeat");
            int d2=libc_and_tcp("example.com");
            int a2=libc_and_tcp("www.apple.com");
            int s2=libc_and_tcp("apps.apple.com");
            int h4=https(@"https://example.com/",NO);
            int h5=https(@"https://www.apple.com/",NO);
            int h6=https(@"https://apps.apple.com/us/",NO);
            network &= d2 && a2 && s2 && h4 && h5 && h6;
            printf("NETFIX_NETWORK_REPEAT %s\n",network?"PASS":"FAIL");
        } else puts("NETFIX_NETWORK_REPEAT NOT_RUN (first round failed)");
        printf("NETFIX_NETWORK %s\n",network?"PASS":"FAIL");

        puts("NETFIX phase=resolver-control");
        numeric_name();
        local_dns_socket();
        inspect_dns_snapshot();
        dnssd_bounded(1);
        dnssd_bounded(0);
        libc_and_tcp("example.com.");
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
        int push=account_service("com.apple.apsd");
        printf("NETFIX_PUSH_LOOKUP %s\n",push?"PASS":"FAIL");
        // The CI launcher supplies names from this firmware's original job
        // definition. Only lookup: no credentials, CDP methods or trust changes.
        int cdp_found=0, cdp_attempts=0;
        if(argc>=3 && !strcmp(argv[1],"cdp-probe")) {
            for(int i=2;i<argc && i<34 && !cdp_found;i++) {
                if(strncmp(argv[i],"com.apple.cdp",13)) continue;
                ++cdp_attempts;
                cdp_found=account_service(argv[i]);
            }
        }
        printf("NETFIX_CDP_LOOKUP %s attempts=%d\n",cdp_found?"PASS":cdp_attempts?"FAIL":"NOT_RUN",cdp_attempts);
        // Lookup the genuine service only. Do not send authentication or
        // device identity requests, generate credentials, or change trust.
        int adid=account_service("com.apple.adid");
        printf("NETFIX_ADID_LOOKUP %s\n",adid?"PASS":"FAIL");
        // Only a genuine bootstrap lookup, using the existing probe's
        // permissions. A denied lookup is informative, not a bypass target.
        int token=account_service("com.apple.ctkd.token-client");
        int embedded=account_service("com.apple.identityservicesd.embedded.auth");
        int followup=account_service("com.apple.corefollowup.agent");
        printf("NETFIX_ACCOUNT_DEPENDENCIES_LOOKUP token=%d embedded=%d followup=%d\n",token,embedded,followup);
        int cloud=account_service("com.apple.cloudd");
        int engagement=account_service("com.apple.xpc.amsengagementd");
        printf("NETFIX_CLOUD_DEPENDENCIES_LOOKUP cloudd=%d engagement=%d\n",cloud,engagement);
        int transparency=account_service("com.apple.transparencyd");
        int family=account_service("com.apple.familycircle.agent");
        int proxy=account_service("com.apple.networkserviceproxy.fetch-token");
        printf("NETFIX_EXTRA_DEPENDENCIES_LOOKUP transparency=%d family=%d proxy=%d\n",transparency,family,proxy);
        int kv=account_service("com.apple.kvsd");
        printf("NETFIX_KV_SYNC_LOOKUP %s\n",kv?"PASS":"UNVERIFIED");
        int biome=account_service("com.apple.biome.access.user");
        int spotlight=account_service("com.apple.spotlight.IndexAgent");
        int statuskit=account_service("com.apple.StatusKit.publish");
        printf("NETFIX_UI_DEPENDENCIES_LOOKUP biome=%d spotlight=%d statuskit=%d\n",biome,spotlight,statuskit);
        int services=ak && aa && setup && push && adid;
        int web=https(@"https://www.icloud.com/",NO);
        puts("NETFIX phase=auth-deep-diagnostics");
        int icloudBody=public_get(@"https://www.icloud.com/");
        int accountBody=public_get(@"https://account.apple.com/");
        printf("NETFIX_PUBLIC_GET %s\n",icloudBody && accountBody?"PASS":"FAIL");
        int keychain=keychain_probe();
        puts("NETFIX phase=webkit-credential-free");
        int localForm=webkit_page(YES,"synthetic-form");
        int publicPage=webkit_page(NO,"icloud-public");
        if(publicPage) (void)icloud_readiness();
        // Supplemental warm local navigation isolates cold-start failures from
        // loadHTMLString-specific ones. It does not replace the first attempt.
        if(!localForm && publicPage) {
            int warmLocal=webkit_page(YES,"synthetic-warm");
            printf("NETFIX_WEBKIT_WARM_LOCAL %s\n",warmLocal?"PASS":"FAIL");
        } else {
            puts("NETFIX_WEBKIT_WARM_LOCAL NOT_RUN");
        }
        printf("NETFIX_WEBKIT_PROBE %s\n",localForm && publicPage?"PASS":"FAIL");
        puts("NETFIX_WEBKIT_INTERACTIVE NOT_RUN (no real account submitted)");
        printf("NETFIX_AUTH_TRANSPORT %s\n",transport?"PASS":"FAIL");
        printf("NETFIX_AUTH_SERVICE_LOOKUP %s\n",services?"PASS":"UNVERIFIED");
        // Supplemental Store diagnostics: public HTTPS and the actual service
        // named in upstream iDroid #804/#1192. No credentials or privileged calls.
        int storeService=account_service("com.apple.xpc.amsaccountsd");
        int storeDNS=libc_and_tcp("itunes.apple.com");
        int storeHTTPS=https(@"https://itunes.apple.com/",YES);
        printf("NETFIX_STORE_SERVICE_LOOKUP %s\n",storeService?"PASS":"UNVERIFIED");
        printf("NETFIX_STORE_TRANSPORT %s\n",storeDNS && storeHTTPS?"PASS":"FAIL");
        puts("NETFIX_STORE_NATIVE_CATALOG NOT_RUN");
        printf("NETFIX_ICLOUD_WEB_HTTP %s\n",web?"PASS":"FAIL");
        printf("NETFIX_SIGNIN NOT_RUN (no credentials or interactive 2FA)\n");
        puts("NETFIX phase=guard-and-log");
        int guards=guard_protection_probe();
        log_store_probe();
        // All required credential-free probes must pass. Endpoint reachability
        // alone cannot pass a broken Keychain or WebKit, or prove real sign-in.
        int ok=activation && network && transport && services && web && icloudBody && accountBody &&
               guards && keychain && localForm && publicPage;
        printf("NETFIX_RESULT %s\n",ok?"PASS":"FAIL");
        return ok?0:1;
    }
}
