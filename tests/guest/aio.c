// SPDX-License-Identifier: GPL-3.0-or-later
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

static int wait_for(struct aiocb* cb, ssize_t count) {
  const struct aiocb* list[] = {cb};
  struct timespec limit = {5, 0};
  if (aio_suspend(list, 1, &limit) || aio_error(cb) ||
      aio_return(cb) != count) return 1;
  errno = 0;
  return aio_return(cb) != -1 || errno != EINVAL;
}
int main(void) {
  char name[] = "/tmp/netfix-aio.XXXXXX";
  int fd = mkstemp(name);
  if (fd < 0) return 1;
  unlink(name);
  char data[] = "async data";
  struct aiocb w = {0};
  w.aio_fildes = fd; w.aio_offset = 7; w.aio_buf = data;
  w.aio_nbytes = sizeof data; w.aio_sigevent.sigev_notify = SIGEV_NONE;
  if (aio_write(&w) || wait_for(&w, sizeof data)) return 1;
  char got[sizeof data] = {0};
  struct aiocb r = w;
  r.aio_buf = got;
  if (aio_read(&r) || wait_for(&r, sizeof got) || memcmp(data, got, sizeof got)) return 1;
  if (lseek(fd, 0, SEEK_CUR) != 0) return 1;
  struct aiocb sync = w;
  if (aio_fsync(O_SYNC, &sync) || wait_for(&sync, 0)) return 1;
  // XNU's SIGEV_KEVENT (4) delivers error and byte count in ext[0:1].
  int kq = kqueue();
  if (kq < 0) return 1;
  w.aio_sigevent.sigev_notify = 4;
  w.aio_sigevent.sigev_signo = kq;
  w.aio_sigevent.sigev_value.sival_ptr = (void*)0x1234;
  w.aio_offset = 32;
  if (aio_write(&w)) return 1;
  struct kevent64_s ev = {0};
  struct timespec timeout = {5, 0};
  if (kevent64(kq, NULL, 0, &ev, 1, 0, &timeout) != 1 ||
      ev.filter != EVFILT_AIO || ev.ident != (uintptr_t)&w ||
      ev.udata != 0x1234 || ev.fflags != 1 || ev.ext[0] != 0 ||
      ev.ext[1] != sizeof data) return 1;
  if (pread(fd, got, sizeof got, 32) != sizeof got || memcmp(data, got, sizeof got)) return 1;
  pid_t child = fork();
  if (child == 0) {
    r.aio_sigevent.sigev_notify = SIGEV_NONE;
    _exit(aio_read(&r) || wait_for(&r, sizeof got));
  }
  int status;
  if (child < 0 || waitpid(child, &status, 0) != child || status) return 1;
  close(kq);
  close(fd);
  errno = 0;
  r.aio_fildes = -1;
  if (aio_read(&r) != -1 || errno != EBADF) return 1;
  puts("done");
  return 0;
}
