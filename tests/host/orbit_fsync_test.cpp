// SPDX-License-Identifier: GPL-3.0-or-later
// Host harness for the exact fsync switch branch extracted by orbit-restart.sh.
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
enum { B_fsync, B_fsync_nocancel, B_fdatasync, B_msync, B_msync_nocancel };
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
static bool anonymous_pipe(int) { return true; }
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
static Sys flush_hint(int fd, int cmd) {
  switch(cmd) {
#include "orbit_hint.inc"
    default: return Sys::fail(EINVAL);
  }
}
static Sys mapped(int op, void* addr, size_t n, unsigned flags=0x10) {
  const uint64_t a[]={reinterpret_cast<uintptr_t>(addr),n,flags};
  switch(op) {
#include "orbit_mapped.inc"
    default: return Sys::fail(ENOSYS);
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
    if (op>=44) res=flush_hint(fd,op);
    else if (!run(op,fd,&res)) res=Sys::fail(ENOSYS);
    if (res.error!=expected || calls!=n) {
      printf("op=%d expected errno=%d calls=%d got errno=%d calls=%d\n",op,expected,n,res.error,calls);
      ++bad;
    }
  };
  const int ops[]={B_fsync,B_fsync_nocancel,B_fdatasync,51,85};
  for(int op:ops) {
    int invalid=(op==51 || op==85)?EBADF:EINVAL;
    failure=0;
    check(op,file,0,1);
    check(op,dir,0,1);
    check(op,-1,EBADF,0);
    check(op,pipefd[1],invalid,0);
    check(op,sock[0],invalid,0);
    failure=EIO;
    check(op,file,EIO,1);
    failure=ENOSPC;
    check(op,dir,ENOSPC,1);
    failure=EINTR;
    check(op,file,EINTR,1);
  }
  failure=0;
  check(48,dir,0,0);
  check(44,dir,EINVAL,0);
  auto page=static_cast<size_t>(sysconf(_SC_PAGESIZE));
  assert(ftruncate(file,page)==0);
  auto mem=static_cast<char*>(mmap(nullptr,page,PROT_READ|PROT_WRITE,MAP_SHARED,file,0));
  assert(mem!=MAP_FAILED);
  for(int op=B_msync;op<=B_msync_nocancel;++op) {
    mem[0]=static_cast<char>(op);
    if (mapped(op,mem,page).error) ++bad;
    if (mapped(op,mem+1,1).error!=EINVAL) ++bad;
    if (mapped(op,mem,0).error!=EINVAL) ++bad;
    if (mapped(op,mem,page,0x11).error!=EINVAL) ++bad;
    if (mapped(op,mem,page,0x13).error!=EINVAL) ++bad;
    if (mapped(op,mem,page,0x01).error) ++bad;
    if (mapped(op,mem,page,0).error) ++bad;
  }
  assert(munmap(mem,page)==0);
  printf("flush: %d failures in 56 cases\n",bad);
  return bad!=0;
}
