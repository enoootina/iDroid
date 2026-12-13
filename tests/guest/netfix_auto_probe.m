// SPDX-License-Identifier: GPL-3.0-or-later
// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <JavaScriptCore/JavaScript.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>

static void report(const char *name,int status,long long value) {
    printf("NETFIX_AUTO name=%s status=%d value=%lld\n",name,status,value);
}

// Sample contiguous headroom before load, after load, after context creation
// and with a live typed array. Leave no reservation across JSC calls.
static int sample(int phase) {
    const size_t size=(size_t)31<<30;
    void *p=mmap(NULL,size,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    report("room31",p==MAP_FAILED?errno:0,phase);
    int rc=0;
    if(p!=MAP_FAILED) {
        rc=munmap(p,size);
        report("released31",rc?errno:0,phase);
        if(rc) return rc;
    }
    // Match the failed WebContent request: writable, private, anonymous 32 GiB.
    // Touch only two pages; validate that the sparse anonymous mapping is real,
    // initially zero-filled, writable, and not an alias of the first page.
    const size_t large=(size_t)32<<30;
    p=mmap(NULL,large,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    report("room32rw",p==MAP_FAILED?errno:0,phase);
    if(p==MAP_FAILED) return 0;
    volatile unsigned char *bytes=(volatile unsigned char *)p;
    int bad=(bytes[0]!=0 || bytes[large-1]!=0);
    bytes[0]=0x5a;
    bytes[large-1]=0xa5;
    bad |= (bytes[0]!=0x5a || bytes[large-1]!=0xa5);
    report("room32touch",bad,phase);
    rc=munmap(p,large);
    report("released32rw",rc?errno:0,phase);
    return rc || bad;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    if(sample(0)) return 1;
    void *lib=dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
                     RTLD_LAZY|RTLD_LOCAL);
    report("load",!lib,1);
    if(!lib) return 1;
#define LOAD(fn) __typeof__(&fn) p_##fn=(__typeof__(&fn))dlsym(lib,#fn)
    LOAD(JSGlobalContextCreate);
    LOAD(JSGlobalContextRelease);
    LOAD(JSObjectMakeTypedArray);
    LOAD(JSObjectGetTypedArrayBytesPtr);
#undef LOAD
    if(!p_JSGlobalContextCreate || !p_JSGlobalContextRelease ||
       !p_JSObjectMakeTypedArray || !p_JSObjectGetTypedArrayBytesPtr) {
        report("symbols",1,1);
        return 1;
    }
    if(sample(1)) return 1;
    JSGlobalContextRef ctx=p_JSGlobalContextCreate(NULL);
    report("context",!ctx,2);
    if(!ctx) return 1;
    int failed=1;
    if(!sample(2)) {
        JSValueRef exception=NULL;
        JSObjectRef array=p_JSObjectMakeTypedArray(ctx,kJSTypedArrayTypeUint8Array,
                                                    1024*1024,&exception);
        report("array",exception || !array,3);
        if(array && !exception) {
            void *bytes=p_JSObjectGetTypedArrayBytesPtr(ctx,array,&exception);
            // Report only membership in the extra guest range from d45058c.
            int high=bytes && ((uintptr_t)bytes>>30)>=64 && ((uintptr_t)bytes>>30)<96;
            report("array_high",exception || !bytes,high);
            failed=sample(3) || exception || !bytes;
        }
    }
    p_JSGlobalContextRelease(ctx);
    return failed;
}
