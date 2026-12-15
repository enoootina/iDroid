// SPDX-License-Identifier: GPL-3.0-or-later
// Android emulator fixture implementing only an unchanging BGRX test frame
// and a reader for events sent by our own viewer. XHD/XHI ABI from ASoftware c6d9f02.
#include "xhd.h"
#include <android/log.h>
#include <jni.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <string.h>
#include <unistd.h>

#define NOTE(...) __android_log_print(ANDROID_LOG_INFO,"NetFixFixture",__VA_ARGS__)
enum { W=1312, H=1456 };

static void frame_server(int sock) {
    int mem=xhd_memfd("test-grid",W*H*4u);
    if (mem<0) { NOTE("memfd %d",mem); return; }
    uint32_t *p=mmap(NULL,W*H*4u,PROT_READ|PROT_WRITE,MAP_SHARED,mem,0);
    if (p==MAP_FAILED) { close(mem); return; }
    // A solid green square centered on (25%,75%) of a blue rectangle.
    for (int y=0;y<H;y++) for (int x=0;x<W;x++)
        p[y*W+x]=(x>=W/4-60 && x<W/4+60 && y>=3*H/4-60 && y<3*H/4+60) ? 0xff00ff00 : 0xff1448e0;
    munmap(p,W*H*4u);
    for (;;) {
        int client=accept(sock,NULL,NULL);
        if (client<0) break;
        if (!xhd_send_hello(client,W,H,W*4,mem)) {
            while (xhd_send_flush(client,0,0,W,H)==0) usleep(200000);
        }
        close(client);
    }
    close(mem);
}

struct event { uint16_t type,code; int32_t value; };
static void input_server(JNIEnv *env,jclass cls,int sock) {
    jmethodID key=(*env)->GetStaticMethodID(env,cls,"key","(I)V");
    if (!key) return;
    for (;;) {
        int client=accept(sock,NULL,NULL);
        if (client<0) return;
        for (;;) {
            struct { char magic[4]; uint32_t count,flags; struct event e[64]; } msg;
            ssize_t n=recv(client,&msg,sizeof msg,0);
            if (n<=0) break;
            if (n<12 || memcmp(msg.magic,"XHI1",4) || msg.count>64 || n!=12+(ssize_t)msg.count*8) break;
            int x=-1,y=-1;
            for (unsigned i=0;i<msg.count;i++) {
                struct event e=msg.e[i];
                if (e.type==3 && e.code==53) x=e.value;
                if (e.type==3 && e.code==54) y=e.value;
                if (e.type==1 && e.value==1 && (e.code==116 || e.code==172)) {
                    (*env)->CallStaticVoidMethod(env,cls,key,(jint)e.code);
                    NOTE("key %u",e.code);
                }
            }
            if (x>=0 && y>=0) NOTE("point %d %d",x,y);
        }
        close(client);
    }
}

JNIEXPORT void JNICALL Java_com_asoft_ios_XnuRuntime_serve(JNIEnv *env,jclass cls,jstring path,jboolean input) {
    const char *address=(*env)->GetStringUTFChars(env,path,0);
    if (!address) return;
    int sock=xhd_listen(address);
    (*env)->ReleaseStringUTFChars(env,path,address);
    if (sock<0) { NOTE("listen %d",sock); return; }
    if (input) input_server(env,cls,sock);
    else frame_server(sock);
    close(sock);
}
