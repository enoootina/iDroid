// SPDX-License-Identifier: GPL-3.0-or-later
// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <errno.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>

static void report(const char *name,int status,long long value) {
    printf("NETFIX_AUTO name=%s status=%d value=%lld\n",name,status,value);
}

// Compare virtual address capacity without touching any reserved pages.
// Values are GiB. Allocation failures are observations, cleanup failures stop the run.
static int measure(unsigned gib) {
    const vm_size_t size=(vm_size_t)gib<<30;
    report("begin_gib",0,gib);
    void *p=mmap(NULL,size,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    report("bsd_reserve",p==MAP_FAILED?errno:0,gib);
    if(p!=MAP_FAILED) {
        int rc=munmap(p,size);
        report("bsd_release",rc?errno:0,gib);
        if(rc) return 1;
    }

    vm_address_t addr=0;
    mach_port_t task=mach_task_self();
    kern_return_t kr=vm_map(task,&addr,size,0,VM_FLAGS_ANYWHERE,
                            MACH_PORT_NULL,0,FALSE,VM_PROT_NONE,
                            VM_PROT_NONE,VM_INHERIT_NONE);
    report("mach_reserve",kr,gib);
    if(kr==KERN_SUCCESS) {
        kr=vm_deallocate(task,addr,size);
        report("mach_release",kr,gib);
        if(kr!=KERN_SUCCESS) return 1;
    }
    return 0;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    return measure(1) || measure(16) || measure(32);
}
