// SPDX-License-Identifier: GPL-3.0-or-later
// Connect through ASoftware's MIT display client. Do not retain frame contents.
#include "xhd.h"
#include <poll.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    volatile int stop = 0;
    int fd = xhd_connect(argv[1], 12000, &stop);
    if (fd < 0) { fprintf(stderr,"XNU_FRAME connect=%d\n", fd); return 3; }
    struct xhd_frame f = {0};
    int hello = xhd_recv_hello(fd, &f, 6000);
    if (hello < 0) { fprintf(stderr,"XNU_FRAME hello=%d\n",hello); return 4; }
    int varied=0, events=0;
    time_t start=time(NULL);
    do {
        struct pollfd p = {.fd=fd,.events=POLLIN};
        struct xhd_rect damage = {0};
        if (poll(&p,1,400)>0) {
            if (xhd_drain(fd,&f,&damage)<0) break;
            if (damage.w && damage.h) events++;
        }
        unsigned low=765,high=0;
        for (unsigned y=0;y<f.height;y+=11)
            for (unsigned x=0;x<f.width;x+=11) {
                const volatile unsigned char *v = f.pixels + y*f.stride + x*4;
                unsigned n=v[0]+v[1]+v[2];
                if (n<low) low=n;
                if (n>high) high=n;
            }
        if (high>low+30) varied++;
        if (varied>=3) break;
    } while (time(NULL)-start<30);
    fprintf(stderr,"XNU_FRAME width=%u height=%u updates=%d nonuniform=%d\n",f.width,f.height,events,varied);
    if (varied < 3 || !((f.width==1312 && f.height==1456) ||
                        (f.width==844 && f.height==1976))) return 5;
    printf("%u %u\n",f.width,f.height);
    fflush(stdout);
    // Keep draining even while the OCR client is busy. A request returns one
    // grayscale frame over a private pipe, never to a file or the CI log.
    for (;;) {
        struct pollfd p[] = {{fd, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
        if (poll(p,2,10000) < 0) return 6;
        struct xhd_rect damage = {0};
        if (p[0].revents && xhd_drain(fd,&f,&damage)<0) return 7;
        if (damage.w && damage.h) events++;
        if (!p[1].revents) continue;
        char next;
        if (read(STDIN_FILENO,&next,1) != 1 || next!='F') break;
        unsigned char row[1312];
        for (unsigned y=0;y<f.height;y++) {
            const unsigned char *v = f.pixels + y*f.stride;
            for (unsigned x=0;x<f.width;x++,v+=4)
                row[x] = (v[0]*29 + v[1]*150 + v[2]*77) >> 8;
            if (fwrite(row,1,f.width,stdout)!=f.width) return 8;
        }
        fflush(stdout);
    }
    fprintf(stderr,"XNU_FRAME total_flush_batches=%d\n",events);
    xhd_frame_close(&f);
    close(fd);
    return 0;
}
