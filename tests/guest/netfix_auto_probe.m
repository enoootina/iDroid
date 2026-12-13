// SPDX-License-Identifier: GPL-3.0-or-later
// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <stdint.h>
#include <stdio.h>

static void report(const char *name,int status,long long value) {
    printf("NETFIX_AUTO name=%s status=%d value=%lld\n",name,status,value);
}

// Model the allocator's post-remap protection order with data pages only.
static int measure(boolean_t guarded) {
    const vm_size_t step=vm_page_size, size=3*step;
    const vm_size_t total=size+(guarded?2*step:0);
    mach_port_t task=mach_task_self();
    vm_address_t base=0,view=0;
    kern_return_t kr=vm_allocate(task,&base,total,VM_FLAGS_ANYWHERE);
    report("reserve",kr,guarded);
    if(kr!=KERN_SUCCESS) return 1;

    vm_address_t page=base+(guarded?step:0);
    int result=2;
    if(guarded) {
        kr=vm_protect(task,base,step,TRUE,VM_PROT_NONE);
        report("guard_low",kr,0);
        if(kr!=KERN_SUCCESS) goto cleanup;
        kr=vm_protect(task,page+size,step,TRUE,VM_PROT_NONE);
        report("guard_high",kr,0);
        if(kr!=KERN_SUCCESS) goto cleanup;
    }
    for(unsigned i=0;i<3;i++) *(volatile uint32_t *)(page+i*step)=100+i;
    vm_prot_t cur=0,max=0;
    const vm_prot_t rw=VM_PROT_READ|VM_PROT_WRITE;
    kr=vm_remap(task,&view,size,0,VM_FLAGS_ANYWHERE,task,page,FALSE,
                &cur,&max,VM_INHERIT_DEFAULT);
    report("range_remap",kr,cur);
    result=3;
    if(kr!=KERN_SUCCESS || !view || (view<base+total && view+size>base))
        goto cleanup;
    if((cur&rw)!=rw || (max&rw)!=rw) goto release;

    result=4;
    kr=vm_protect(task,page,size,TRUE,VM_PROT_READ);
    report("limit_source",kr,guarded);
    if(kr!=KERN_SUCCESS) goto release;
    result=5;
    kr=vm_protect(task,view,size,TRUE,rw);
    report("limit_view",kr,guarded);
    if(kr!=KERN_SUCCESS) goto release;

    unsigned mismatch=0;
    for(unsigned i=0;i<3;i++) {
        volatile uint32_t *alias=(volatile uint32_t *)(view+i*step);
        if(*alias!=100+i) mismatch|=1u<<i;
        *alias=200+i;
    }
    for(unsigned i=0;i<3;i++)
        if(*(volatile uint32_t *)(page+i*step)!=200+i) mismatch|=8u<<i;
    report(guarded?"guarded_mask":"plain_mask",mismatch!=0,mismatch);
    result=mismatch?6:0;
release:
    kr=vm_deallocate(task,view,size);
    report("release_view",kr,guarded);
    if(kr!=KERN_SUCCESS && !result) result=7;
cleanup:
    kr=vm_deallocate(task,base,total);
    report("release_range",kr,guarded);
    return kr!=KERN_SUCCESS && !result?7:result;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    report("entered",0,vm_page_size);
    int plain=measure(FALSE);
    int guarded=measure(TRUE);
    int outcome=8*plain+guarded;
    report("range_outcome",outcome!=0,outcome);
    return outcome;
}
