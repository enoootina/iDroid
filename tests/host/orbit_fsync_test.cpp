// SPDX-License-Identifier: GPL-3.0-or-later
// Host harness for the exact fsync switch branch extracted by orbit-restart.sh.
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
enum { B_fsync, B_fsync_nocancel };
namespace d {
constexpr int EINVAL_=EINVAL, EBADF_=EBADF;
int err(int n) { return n; }
}
namespace threads { struct BlockingGuard { BlockingGuard() {} ~BlockingGuard() {} }; }
struct Sys {
  int error;
  static Sys fail(int e) { return {e}; }
  static Sys ok() { return {0}; }
};
[[maybe_unused]] static Sys host(long v) { return v < 0 ? Sys::fail(errno) : Sys::ok(); }
static bool is_anonymous_pipe(int) { return true; }
static int calls, failure;
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
  ++calls;
  if (failure) { errno=failure; return -1; }
  return __real_fsync(fd);
}
static bool run(int op, int fd, Sys* out) {
  const uint64_t a[]={static_cast<uint64_t>(fd)};
  switch(op) {
#include "orbit_fsync_case.inc"
    default: return false;
  }
}
int main(int argc,char** argv) {
  assert(argc==2);
  int dir=open(argv[1],O_RDONLY|O_DIRECTORY);
  assert(dir>=0);
  int file=openat(dir,"db-wal",O_CREAT|O_EXCL|O_RDWR,0600);
  assert(file>=0 && write(file,"entry",5)==5);
  int pipefd[2],sock[2];
  assert(!pipe(pipefd) && !socketpair(AF_UNIX,SOCK_STREAM,0,sock));
  int bad=0;
  auto check=[&](int op,int fd,int expected,int n) {
    calls=0;
    Sys res{-1};
    assert(run(op,fd,&res));
    if (res.error!=expected || calls!=n) {
      printf("op=%d expected errno=%d calls=%d got errno=%d calls=%d\n",op,expected,n,res.error,calls);
      ++bad;
    }
  };
  for(int op=0;op<2;++op) {
    failure=0;
    check(op,file,0,1);
    check(op,dir,0,1);
    check(op,-1,EBADF,0);
    check(op,pipefd[1],EINVAL,0);
    check(op,sock[0],EINVAL,0);
    failure=EIO;
    check(op,file,EIO,1);
    failure=ENOSPC;
    check(op,dir,ENOSPC,1);
    failure=EINTR;
    check(op,file,EINTR,1);
  }
  printf("fsync: %d failures in 16 cases\n",bad);
  return bad!=0;
}
