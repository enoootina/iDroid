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

// Distinguish shared aliases from snapshots using ordinary writable data.
// Each case starts with a fresh allocation and requests no execute access.
static int measure(boolean_t copy) {
    const vm_size_t size=vm_page_size;
    mach_port_t task=mach_task_self();
    vm_address_t page=0,view=0;
    kern_return_t kr=vm_allocate(task,&page,size,VM_FLAGS_ANYWHERE);
    report("allocate",kr,copy);
    if(kr!=KERN_SUCCESS) return 1;

    volatile uint32_t *source=(volatile uint32_t *)page;
    *source=101;
    vm_prot_t cur=0,max=0;
    kr=vm_remap(task,&view,size,0,VM_FLAGS_ANYWHERE,task,page,copy,
                &cur,&max,VM_INHERIT_DEFAULT);
    report(copy?"copy_remap":"shared_remap",kr,cur);
    int result=0;
    if(kr!=KERN_SUCCESS) {
        result=2;
    } else {
        const vm_prot_t rw=VM_PROT_READ|VM_PROT_WRITE;
        if(!view || view==page || (cur&rw)!=rw) {
            result=3;
        } else {
            volatile uint32_t *alias=(volatile uint32_t *)view;
            uint32_t initial=*alias;
            report(copy?"copy_initial":"shared_initial",initial!=101,initial);
            *source=202;
            uint32_t forward=*alias;
            int badForward=forward!=(copy?101u:202u);
            report(copy?"copy_forward":"shared_forward",badForward,forward);
            *alias=303;
            uint32_t reverse=*source;
            int badReverse=reverse!=(copy?202u:303u);
            report(copy?"copy_reverse":"shared_reverse",badReverse,reverse);
            result=initial!=101?4:badForward?5:badReverse?6:0;
        }
        if(view && view!=page) {
            kr=vm_deallocate(task,view,size);
            report("release_view",kr,copy);
            if(kr!=KERN_SUCCESS && !result) result=7;
        }
    }
    kr=vm_deallocate(task,page,size);
    report("release_page",kr,copy);
    return kr!=KERN_SUCCESS && !result?7:result;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    report("entered",0,vm_page_size);
    int snapshot=measure(TRUE);
    int shared=measure(FALSE);
    // Preserve both observations even when the runner captures no stdout.
    int outcome=8*snapshot+shared;
    report("alias_outcome",outcome!=0,outcome);
    return outcome;
}
