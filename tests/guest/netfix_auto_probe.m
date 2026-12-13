// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

static void report(const char *name,int status,long long value) {
    printf("NETFIX_AUTO name=%s status=%d value=%lld\n",name,status,value);
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout,NULL,_IONBF,0);
        long page=sysconf(_SC_PAGESIZE);
        report("page_size",page>0?0:errno,page);
        if(page<=0) return 1;

        // Test ordinary anonymous VM and protection changes without requesting execute access.
        void *a=mmap(NULL,(size_t)page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
        report("vm_map",a==MAP_FAILED?errno:0,a!=MAP_FAILED);
        if(a!=MAP_FAILED) {
            *(volatile uint32_t *)a=0x1234;
            int k=mprotect(a,(size_t)page,PROT_READ);
            report("vm_readonly",k?errno:0,k==0);
            report("vm_readback",*(volatile uint32_t *)a==0x1234?0:1,*(volatile uint32_t *)a==0x1234);
            k=munmap(a,(size_t)page);
            report("vm_unmap",k?errno:0,k==0);
        }

        // A bounded serial-queue round trip exercises asynchronous worker setup.
        dispatch_queue_t q=dispatch_queue_create("dev.netfix.synthetic",DISPATCH_QUEUE_SERIAL);
        dispatch_semaphore_t sem=dispatch_semaphore_create(0);
        dispatch_async(q,^{ dispatch_semaphore_signal(sem); });
        long wait=dispatch_semaphore_wait(sem,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC));
        report("dispatch_roundtrip",wait?1:0,wait==0);
        return 0;
    }
}
