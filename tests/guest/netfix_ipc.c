// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise a local stream request with a separate reply socket passed as
// SCM_RIGHTS, like DNS-SD IPC. No real DNS names, credentials or external I/O.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int option_value(int fd, int option, int expected) {
  int value = -1;
  socklen_t len = sizeof value;
  int rc = getsockopt(fd, SOL_SOCKET, option, &value, &len);
  if (rc || len != sizeof value || value != expected) {
    printf("NETFIX IPC option=%d rc=%d value=%d expected=%d\n",option,rc,value,expected);
    return 0;
  }
  return 1;
}
static int readable(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 4000) == 1 && (p.revents & POLLIN);
}
static int event_read(int kq, int fd, int add) {
  struct kevent64_s ev = {.ident = (uint64_t)fd, .filter = EVFILT_READ, .flags = EV_ADD | EV_ONESHOT};
  struct timespec wait = {4,0};
  int n = kevent64(kq, add ? &ev : NULL, add ? 1 : 0, &ev, 1, 0, &wait);
  return n == 1 && ev.ident == (uint64_t)fd && !(ev.flags & (EV_ERROR | EV_EOF)) && ev.data > 0;
}
static int client(struct sockaddr_un *a) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0), pair[2] = {-1,-1};
  int ok = 0;
  if (fd < 0 || connect(fd, (struct sockaddr*)a, sizeof *a) ||
      socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) goto out;
  char header = 'H', payload = 'P', response = 0;
  if (write(fd, &header, 1) != 1) goto out;
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
  struct iovec iov = {&payload,1};
  struct msghdr m = {.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_len = CMSG_LEN(sizeof(int)); h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS;
  memcpy(CMSG_DATA(h), &pair[1], sizeof(int));
  if (sendmsg(fd,&m,0) != 1) goto out;
  close(pair[1]); pair[1] = -1;
  ok = readable(pair[0]) && read(pair[0],&response,1)==1 && response=='R';
out:
  if (fd>=0) close(fd);
  if (pair[0]>=0) close(pair[0]);
  if (pair[1]>=0) close(pair[1]);
  return ok ? 0 : 1;
}
int main(void) {
  setvbuf(stdout,NULL,_IONBF,0);
  alarm(18);
  int srv=-1,kq=-1,conn=-1,reply=-1,bad=1;
  pid_t child=-1;
  struct sockaddr_un a={.sun_len=sizeof a,.sun_family=AF_UNIX};
  snprintf(a.sun_path,sizeof a.sun_path,"/private/var/tmp/netfix-ipc-%d",getpid());
  srv=socket(AF_UNIX,SOCK_STREAM,0);
  kq=kqueue();
  if(srv<0 || kq<0 || !option_value(srv,SO_TYPE,SOCK_STREAM) ||
     !option_value(srv,SO_ACCEPTCONN,0) || bind(srv,(struct sockaddr*)&a,sizeof a) ||
     listen(srv,4) || !option_value(srv,SO_ACCEPTCONN,1) || !option_value(srv,SO_ERROR,0)) goto out;
  int alias=dup(srv);
  if(alias<0) goto out;
  int alias_ok=option_value(alias,SO_TYPE,SOCK_STREAM) && option_value(alias,SO_ACCEPTCONN,1);
  close(alias);
  if(!alias_ok) goto out;
  puts("NETFIX IPC listener option state ok");
  struct kevent64_s ev={.ident=(uint64_t)srv,.filter=EVFILT_READ,.flags=EV_ADD|EV_ONESHOT};
  if(kevent64(kq,&ev,1,NULL,0,0,NULL)) goto out;
  child=fork();
  if(child<0) goto out;
  if(child==0) { close(srv); close(kq); _exit(client(&a)); }
  if(!event_read(kq,srv,0)) { puts("NETFIX IPC listener readiness failed"); goto out; }
  conn=accept(srv,NULL,NULL);
  if(conn<0) goto out;
  if(!option_value(conn,SO_TYPE,SOCK_STREAM) || !option_value(conn,SO_ACCEPTCONN,0) ||
     !option_value(conn,SO_ERROR,0)) goto out;
  puts("NETFIX IPC accept ok");
  struct kevent64_s writable={.ident=(uint64_t)conn,.filter=EVFILT_WRITE,.flags=EV_ADD|EV_ONESHOT};
  struct timespec wwait={4,0};
  int wn=kevent64(kq,&writable,1,&writable,1,0,&wwait);
  if(wn!=1 || writable.ident!=(uint64_t)conn || writable.filter!=EVFILT_WRITE ||
     (writable.flags&(EV_ERROR|EV_EOF)) || writable.data<=0) {
    printf("NETFIX IPC writable capacity failed n=%d data=%lld\n",wn,(long long)writable.data);
    goto out;
  }
  puts("NETFIX IPC writable capacity ok");
  if(!event_read(kq,conn,1)) { puts("NETFIX IPC stream readiness failed"); goto out; }
  char header=0,payload=0;
  if(read(conn,&header,1)!=1 || header!='H' || !readable(conn)) goto out;
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
  struct iovec iov={&payload,1};
  struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
  if(recvmsg(conn,&m,0)!=1 || payload!='P' || (m.msg_flags&MSG_CTRUNC)) goto out;
  struct cmsghdr *h=CMSG_FIRSTHDR(&m);
  if(!h || h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS || h->cmsg_len!=CMSG_LEN(sizeof(int))) goto out;
  memcpy(&reply,CMSG_DATA(h),sizeof reply);
  puts("NETFIX IPC SCM_RIGHTS received");
  if(write(reply,"R",1)!=1) goto out;
  int status;
  if(waitpid(child,&status,0)!=child) goto out;
  child=-1;
  if(!WIFEXITED(status) || WEXITSTATUS(status)) goto out;
  puts("NETFIX IPC cross-process reply ok");
  bad=0;
out:
  if(child>0) { kill(child,SIGKILL); waitpid(child,NULL,0); }
  if(reply>=0) close(reply);
  if(conn>=0) close(conn);
  if(kq>=0) close(kq);
  if(srv>=0) close(srv);
  unlink(a.sun_path);
  puts(bad?"FAILED":"done");
  return bad;
}
