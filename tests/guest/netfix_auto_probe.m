// Supplemental synthetic ABI probe; never a release gate.
// No account data, external network requests, private Apple APIs, or credentials.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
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

        // Test a normal writable region, its reported protections and cleanup.
        mach_vm_address_t a=0;
        kern_return_t k=mach_vm_allocate(mach_task_self(),&a,(mach_vm_size_t)page,VM_FLAGS_ANYWHERE);
        report("vm_allocate",k,k==KERN_SUCCESS);
        if(k==KERN_SUCCESS) {
            *(volatile uint32_t *)(uintptr_t)a=0x1234;
            mach_vm_address_t query=a;
            mach_vm_size_t size=0;
            vm_region_basic_info_data_64_t info={0};
            mach_msg_type_number_t count=VM_REGION_BASIC_INFO_COUNT_64;
            mach_port_t object=MACH_PORT_NULL;
            k=mach_vm_region(mach_task_self(),&query,&size,VM_REGION_BASIC_INFO_64,
                             (vm_region_info_t)&info,&count,&object);
            report("vm_region",k,k==KERN_SUCCESS?info.protection:-1);
            if(object!=MACH_PORT_NULL) mach_port_deallocate(mach_task_self(),object);
            k=mach_vm_deallocate(mach_task_self(),a,(mach_vm_size_t)page);
            report("vm_deallocate",k,k==KERN_SUCCESS);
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
