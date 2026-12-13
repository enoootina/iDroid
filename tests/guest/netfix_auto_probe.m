// SPDX-License-Identifier: GPL-3.0-or-later
// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <JavaScriptCore/JavaScript.h>
#include <dlfcn.h>
#include <stdio.h>

static void report(const char *name,int status,long long value) {
    printf("NETFIX_AUTO name=%s status=%d value=%lld\n",name,status,value);
}

// Resolve public C APIs at runtime so the first load also occurs on the worker.
static int evaluate(int phase) {
    report("load_begin",0,phase);
    void *lib=dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
                     RTLD_LAZY|RTLD_LOCAL);
    if(!lib) { report("load_error",1,phase); return 1; }
#define RESOLVE(fn) __typeof__(&fn) fn##Ptr=(__typeof__(&fn))dlsym(lib,#fn)
    RESOLVE(JSGlobalContextCreate);
    RESOLVE(JSGlobalContextRelease);
    RESOLVE(JSStringCreateWithUTF8CString);
    RESOLVE(JSStringRelease);
    RESOLVE(JSEvaluateScript);
    RESOLVE(JSValueToNumber);
#undef RESOLVE
    if(!JSGlobalContextCreatePtr || !JSGlobalContextReleasePtr ||
       !JSStringCreateWithUTF8CStringPtr || !JSStringReleasePtr ||
       !JSEvaluateScriptPtr || !JSValueToNumberPtr) {
        report("symbols_error",1,phase);
        return 1;
    }

    report("context_begin",0,phase);
    JSGlobalContextRef ctx=JSGlobalContextCreatePtr(NULL);
    if(!ctx) { report("context_error",1,phase); return 1; }
    JSStringRef script=JSStringCreateWithUTF8CStringPtr(
        "(()=>{let n=0;for(let i=0;i<1000;++i)n+=i;return n;})()");
    if(!script) {
        report("script_error",1,phase);
        JSGlobalContextReleasePtr(ctx);
        return 1;
    }
    report("eval_begin",0,phase);
    JSValueRef exception=NULL;
    JSValueRef v=JSEvaluateScriptPtr(ctx,script,NULL,NULL,1,&exception);
    double n=v && !exception ? JSValueToNumberPtr(ctx,v,&exception) : 0;
    int status=exception ? 2 : (!v || n!=499500);
    report("eval_end",status,phase);
    JSStringReleasePtr(script);
    JSGlobalContextReleasePtr(ctx);
    report("released",status,phase);
    // Keep the framework loaded across phases for the lifetime of this process.
    return status;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    report("entered",0,1);
    @autoreleasepool {
        dispatch_semaphore_t done=dispatch_semaphore_create(0);
        __block int worker=1;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{
            @autoreleasepool {
                report("worker_is_main",0,[NSThread isMainThread]);
                // Phase 1 is cold, phase 2 repeats on the same worker.
                worker=evaluate(1);
                if(!worker) worker=evaluate(2);
            }
            dispatch_semaphore_signal(done);
        });

        // Service main-thread callbacks while waiting for worker initialization.
        double deadline=NSProcessInfo.processInfo.systemUptime+15;
        while(dispatch_semaphore_wait(done,DISPATCH_TIME_NOW)) {
            if(NSProcessInfo.processInfo.systemUptime>=deadline) {
                report("worker_timeout",1,15);
                return 1;
            }
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
        }
        report("main_is_main",0,[NSThread isMainThread]);
        int mainStatus=evaluate(3);
        report("complete",worker || mainStatus,3);
        return worker || mainStatus;
    }
}
