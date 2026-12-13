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

// Query protection masks through a new shared view of one synthetic page.
// Neither case requests execute access or tries to restore write access.
static int measure(boolean_t maximum) {
    const vm_size_t size=vm_page_size;
    mach_port_t task=mach_task_self();
    vm_address_t page=0,view=0;
    kern_return_t kr=vm_allocate(task,&page,size,VM_FLAGS_ANYWHERE);
    report("allocate",kr,maximum);
    if(kr!=KERN_SUCCESS) return 1;

    *(volatile uint32_t *)page=1234;
    kr=vm_protect(task,page,size,maximum,VM_PROT_READ);
    report("protect",kr,maximum);
    int failed=kr!=KERN_SUCCESS;
    if(!failed) {
        vm_prot_t cur=0,max=0;
        kr=vm_remap(task,&view,size,0,VM_FLAGS_ANYWHERE,task,page,FALSE,
                    &cur,&max,VM_INHERIT_DEFAULT);
        report("remap",kr,maximum);
        failed=kr!=KERN_SUCCESS;
        if(!failed) {
            report(maximum?"limit_current":"control_current",0,cur);
            report(maximum?"limit_max":"control_max",0,max);
            failed=cur!=VM_PROT_READ ||
                   (maximum ? max!=VM_PROT_READ : !(max&VM_PROT_WRITE));
            if(cur&VM_PROT_READ) {
                uint32_t sample=*(volatile uint32_t *)view;
                report("readback",sample!=1234,sample);
                failed|=sample!=1234;
            }
            kr=vm_deallocate(task,view,size);
            report("release_view",kr,maximum);
            failed|=kr!=KERN_SUCCESS;
        }
    }
    kr=vm_deallocate(task,page,size);
    report("release_page",kr,maximum);
    return failed || kr!=KERN_SUCCESS;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    report("entered",0,vm_page_size);
    int control=measure(FALSE);
    int limit=measure(TRUE);
    report("protection_difference",control || limit,control+2*limit);
    return control || limit;
}
