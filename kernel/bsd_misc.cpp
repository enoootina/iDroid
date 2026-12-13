// SPDX-License-Identifier: GPL-3.0-or-later

// Policy, accounting and diagnostics calls: jetsam (memorystatus), coalitions, personas,
// I/O policy, work intervals, ledgers, audit sessions, stackshots... They configure
// kernel subsystems that do not exist here; each answers what a system with the feature
// idle would answer.
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <sys/syscall.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/random.h>
#include <poll.h>
#include <cstddef>
#include <string_view>

#include <atomic>
#include <cstring>

#include "darwin.h"
#include "identity.h"
#include "ipc.h"
#include "loader.h"
#include "log.h"
#include "proc.h"
#include "shm.h"
#include "signals.h"
#include "torch.h"
#include "vm.h"
#include "trap.h"
#include "gen/trap_names.inc"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
namespace {

using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }

std::atomic<uint64_t> g_next_coalition{100};

// Personas (usermanagerd registers them; others look them up). Kept in the shared arena so
// every process sees the same set; no process is ever in a persona (PIDINFO/GET: ESRCH).
struct PersonaTable {
  shm::Lock lock;
  uint32_t next_id;
  int n;
  uint8_t info[64][348];  // struct kpersona_info
};
PersonaTable* g_personas;
using proc::kSystemPersona;

// Audit sessions (Security.framework SessionCreate/SessionGetInfo, libbsm audit_get/set_sflags,
// logind, securityd). Shared across processes so A_GETSINFO_ADDR / A_GETSFLAGS / A_SETSFLAGS
// and audit_session_join observe the same session table.
struct AuditSession {
  bool used;
  int32_t asid;
  int32_t auid;
  uint32_t mask_s, mask_f;
  uint8_t termid[24];
  uint64_t flags;
};
struct AuditTable {
  shm::Lock lock;
  int32_t next_asid;
  AuditSession sessions[128];
};
AuditTable* g_audit;

AuditTable* audit_table() {
  if (!g_audit) {
    g_audit = static_cast<AuditTable*>(proc::shared_slot("audit", sizeof(AuditTable)));
    shm::Hold h(g_audit->lock);
    if (g_audit->next_asid == 0) {
      g_audit->next_asid = 100001;
      auto& s = g_audit->sessions[0];
      s.used = true;
      s.asid = 100000;
      s.auid = -1;
      s.flags = 0x1;  // AU_SESSION_FLAG_IS_INITIAL
    }
  }
  return g_audit;
}

AuditSession* audit_find_locked(AuditTable* t, int32_t asid) {
  for (auto& s : t->sessions)
    if (s.used && s.asid == asid) return &s;
  return nullptr;
}

AuditSession* audit_alloc_locked(AuditTable* t, int32_t asid) {
  if (auto* s = audit_find_locked(t, asid)) return s;
  for (auto& s : t->sessions) {
    if (!s.used) {
      memset(&s, 0, sizeof s);
      s.used = true;
      s.asid = asid;
      s.auid = -1;
      return &s;
    }
  }
  return nullptr;
}

void audit_write_addr(const AuditSession& s, uint8_t* dst, size_t len) {
  memset(dst, 0, len);
  if (len >= 4) memcpy(dst + 0, &s.auid, 4);
  if (len >= 12) {
    memcpy(dst + 4, &s.mask_s, 4);
    memcpy(dst + 8, &s.mask_f, 4);
  }
  if (len >= 36) memcpy(dst + 12, s.termid, 24);
  if (len >= 40) memcpy(dst + 36, &s.asid, 4);
  if (len >= 48) memcpy(dst + 40, &s.flags, 8);
}

void persona_fill(uint8_t* info, uint32_t id, int32_t type, uint32_t uid, const char* name) {
  memset(info, 0, 348);
  uint32_t v = 2;  // PERSONA_INFO_V2
  memcpy(info, &v, 4);
  memcpy(info + 4, &id, 4);
  memcpy(info + 8, &type, 4);
  memcpy(info + 12, &uid, 4);   // gid
  memcpy(info + 84, &uid, 4);   // gmuid
  snprintf(reinterpret_cast<char*>(info + 88), 256, "%s", name);
  memcpy(info + 344, &uid, 4);  // uid
}

PersonaTable* personas() {
  if (!g_personas) {
    g_personas = static_cast<PersonaTable*>(proc::shared_slot("personas", sizeof(PersonaTable)));
    // What a set-up device has before anything asks: the mobile user's personal persona
    // (every process runs in it here) and the system proxy persona launchd looks up.
    shm::Hold h(g_personas->lock);
    if (g_personas->n == 0) {
      persona_fill(g_personas->info[0], 1000, 5 /*PERSONA_DEFAULT*/, 501, "mobile");
      persona_fill(g_personas->info[1], 1001, 6 /*PERSONA_SYSTEM_PROXY*/, 0, "systemproxy");
      g_personas->n = 2;
      g_personas->next_id = 2;
      // A watch's launchd spawns nothing into a persona, and its daemons still ask for the
      // caller's (containermanagerd refuses a client without one): there every process is
      // in the kernel's system persona unless it was put in another.
      if (identity::watch()) {
        persona_fill(g_personas->info[2], kSystemPersona, 4 /*PERSONA_SYSTEM*/, 0, "system");
        g_personas->n = 3;
      }
    }
  }
  return g_personas;
}

// Fileports: a descriptor sent in a Mach message (xpc_fd_create). The sender keeps a
// duplicate at a high descriptor; another process takes it over with pidfd_getfd (or, if
// that is refused, reopens it through /proc, which works for files).
struct Fileport { int32_t host_pid; int32_t fd; };
// Experimental sender-mediated transport for launchd's named Unix listeners.
// These entries never recycle within a boot. A repeated export of the same
// open socket reuses its retained duplicate, avoiding per-activation leaks.
constexpr uint64_t kSocketExport = uint64_t{1} << 63;
constexpr unsigned kSocketExports = 256;
constexpr socklen_t kBrokerAddrLen = offsetof(sockaddr_un, sun_path) + 17;
struct SocketExport {
  int fd;
  uint64_t dev, ino;
  uint8_t token[16];
};
struct FileportTable {
  shm::Lock lock;
  uint32_t n;
  Fileport f[4096];
  int32_t broker_pid;
  sockaddr_un broker_address;
  uint32_t exported;
  SocketExport sockets[kSocketExports];
};
static_assert(sizeof(FileportTable) <= 64 * 1024, "proc shared fileports slot");
FileportTable* fileports() {
  static FileportTable* t;
  if (!t) t = static_cast<FileportTable*>(proc::shared_slot("fileports", sizeof(FileportTable)));
  return t;
}

// Observe only the actual fileport path of the launchd/activation experiment.
void fileport_trace(const char* stage, int value, int error, int kind) {
  if (!log_on(Log::kMissing)) return;
  std::string_view path(g_exe_path);
  const char* role = path.ends_with("/launchd") ? "launchd" :
                     path.ends_with("/mDNSResponder") ? "mdns" :
                     path.ends_with("/netfix_smoke") ? "probe" : nullptr;
  if (!role) return;
  static std::atomic<unsigned> count{0};
  if (count.fetch_add(1, std::memory_order_relaxed) >= 160) return;
  logf("NETFIX FILEPORT role=%s stage=%s value=%d errno=%d kind=%d", role, stage, value, error, kind);
}

int fileport_kind(int fd) {
  struct stat st{};
  return fstat(fd, &st) == 0 ? (S_ISSOCK(st.st_mode) ? 1 : S_ISREG(st.st_mode) ? 2 : 3) : 0;
}

// The broker only exports a socket explicitly made into a Mach fileport by
// launchd. It does not expose a PID/fd lookup service. Its address and tokens
// live in the internal shared arena, not the guest address space.
struct BrokerRequest {
  uint32_t index;
  uint8_t token[16];
};
std::atomic<int> g_fileport_broker{-1};
// Process-local ownership records. Never expose the retained transport
// descriptors to a forked guest child. A private mutex serializes publication
// of these copies with host fork; the shared export table stays in launchd.
struct OwnedExport { int fd; uint64_t dev, ino; };
OwnedExport g_owned_exports[kSocketExports]{};
unsigned g_owned_count = 0;
pthread_mutex_t g_export_fork_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_export_hooks = false;
struct ExportForkHold {
  ExportForkHold() { pthread_mutex_lock(&g_export_fork_lock); }
  ~ExportForkHold() { pthread_mutex_unlock(&g_export_fork_lock); }
  ExportForkHold(const ExportForkHold&) = delete;
  ExportForkHold& operator=(const ExportForkHold&) = delete;
};
void fileport_fork_prepare() { pthread_mutex_lock(&g_export_fork_lock); }
void fileport_fork_parent() { pthread_mutex_unlock(&g_export_fork_lock); }

bool broker_address(sockaddr_un* addr) {
  memset(addr, 0, sizeof *addr);
  addr->sun_family = AF_UNIX;
  ssize_t n;
  do { n = getrandom(addr->sun_path + 1, 16, 0); } while (n < 0 && errno == EINTR);
  if (n == 16) return true;
  if (n >= 0) errno = EIO;
  return false;
}

bool named_unix_listener(int fd) {
  int domain = 0, type = 0, listening = 0;
  socklen_t len = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) || domain != AF_UNIX)
    return false;
  len = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM)
    return false;
  len = sizeof(int);
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) || !listening)
    return false;
  sockaddr_un addr{};
  len = sizeof addr;
  return !getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) &&
         len > offsetof(sockaddr_un, sun_path) + 1 && addr.sun_path[0] != 0;
}

bool same_export(int fd, const SocketExport& entry) {
  struct stat st{};
  return fstat(fd, &st) == 0 && static_cast<uint64_t>(st.st_dev) == entry.dev &&
         static_cast<uint64_t>(st.st_ino) == entry.ino && named_unix_listener(fd);
}

void* fileport_broker_main(void* opaque) {
  auto* table = static_cast<FileportTable*>(opaque);
  const int server = g_fileport_broker.load();
  for (;;) {
    BrokerRequest req{};
    sockaddr_un from{};
    iovec iov{&req, sizeof req};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(4*sizeof(int))]{};
    msghdr m{};
    m.msg_name = &from; m.msg_namelen = sizeof from;
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = control; m.msg_controllen = sizeof control;
    ssize_t n = recvmsg(server, &m, MSG_CMSG_CLOEXEC);
    if (n < 0) {
      if (errno == EINTR) continue;
      return nullptr;
    }
    struct ucred cred{};
    bool authenticated = false, unwanted = false;
    for (cmsghdr* h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m,h)) {
      if (h->cmsg_level != SOL_SOCKET) { unwanted = true; continue; }
      if (h->cmsg_type == SCM_CREDENTIALS && h->cmsg_len == CMSG_LEN(sizeof cred)) {
        memcpy(&cred, CMSG_DATA(h), sizeof cred);
        authenticated = true;
      } else if (h->cmsg_type == SCM_RIGHTS && h->cmsg_len >= CMSG_LEN(0)) {
        size_t count = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; ++i) {
          int fd; memcpy(&fd, CMSG_DATA(h)+i*sizeof(int), sizeof fd); close(fd);
        }
        unwanted = true;
      } else unwanted = true;
    }
    if (n != sizeof req || (m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) || unwanted ||
        !authenticated || cred.uid != getuid() || cred.pid <= 0 ||
        proc::guest_pid_of(cred.pid) <= 0 ||
        m.msg_namelen != kBrokerAddrLen || from.sun_family != AF_UNIX || from.sun_path[0])
      continue;
    // The request is generated only after the receiver's Mach send right
    // has been checked. The random per-export capability authenticates it.
    // Send the retained descriptor directly under the table lock. SCM_RIGHTS
    // takes its own reference; no transient duplicate can leak through fork.
    shm::Hold hold(table->lock);
    if (req.index >= table->exported) continue;
    const auto& entry = table->sockets[req.index];
    if (memcmp(req.token, entry.token, sizeof req.token) || !same_export(entry.fd, entry))
      continue;
    int sendfd = entry.fd;
    char ack = 'F';
    iovec riov{&ack, 1};
    alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(int))]{};
    msghdr reply{};
    reply.msg_name = &from; reply.msg_namelen = m.msg_namelen;
    reply.msg_iov = &riov; reply.msg_iovlen = 1;
    reply.msg_control = rights; reply.msg_controllen = sizeof rights;
    auto* h = CMSG_FIRSTHDR(&reply);
    h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &sendfd, sizeof sendfd);
    sendmsg(server, &reply, MSG_DONTWAIT | MSG_NOSIGNAL);
  }
}

// In the child of host fork, the local ownership records are stable
// because fileport_fork_prepare serialized publication. Close only our
// recorded identities, not arbitrary descriptor numbers or the guest's
// original listener. Do not acquire or mutate the shared table in the child.
void close_inherited_fileport_broker() {
  int fd = g_fileport_broker.exchange(-1);
  if (fd >= 0) close(fd);
  for (unsigned i = 0; i < g_owned_count; ++i) {
    const auto& owned = g_owned_exports[i];
    struct stat st{};
    if (!fstat(owned.fd, &st) && static_cast<uint64_t>(st.st_dev) == owned.dev &&
        static_cast<uint64_t>(st.st_ino) == owned.ino)
      close(owned.fd);
  }
  g_owned_count = 0;
  pthread_mutex_unlock(&g_export_fork_lock);
}

bool start_fileport_broker(FileportTable* table) {
  if (table->broker_pid == getpid() && g_fileport_broker.load() >= 0) return true;
  // Install hooks once, including if thread creation fails and is retried.
  if (!g_export_hooks) {
    int rc = pthread_atfork(fileport_fork_prepare, fileport_fork_parent, close_inherited_fileport_broker);
    if (rc) { errno = rc; return false; }
    g_export_hooks = true;
  }
  ExportForkHold fork_hold;
  sockaddr_un addr{};
  if (!broker_address(&addr)) return false;
  int sock = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sock < 0) return false;
  int server = fcntl(sock, F_DUPFD_CLOEXEC, 1900);
  int e = errno;
  close(sock);
  if (server < 0) { errno = e; return false; }
  int on = 1;
  if (setsockopt(server, SOL_SOCKET, SO_PASSCRED, &on, sizeof on) ||
      bind(server, reinterpret_cast<sockaddr*>(&addr), kBrokerAddrLen)) {
    e = errno; close(server); errno = e; return false;
  }
  g_fileport_broker.store(server);
  pthread_t thread{};
  int rc = create_host_thread(&thread, nullptr, fileport_broker_main, table);
  if (rc) {
    g_fileport_broker.store(-1);
    close(server); errno = rc; return false;
  }
  pthread_detach(thread);
  table->broker_address = addr;
  table->broker_pid = getpid();
  return true;
}

Sys export_launchd_listener(FileportTable* table, int fd, uint64_t name_out) {
  if (!vm::range_in_guest(name_out, sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
  if (torch::is_writable_fd(fd)) return Sys::fail(d::EPERM_);
  struct stat st{};
  if (fstat(fd, &st) < 0) return Sys::fail(d::err(errno));
  unsigned index;
  {
    shm::Hold hold(table->lock);
    if (!start_fileport_broker(table)) return Sys::fail(d::err(errno));
    for (index = 0; index < table->exported; ++index)
      if (same_export(fd, table->sockets[index]) &&
          same_export(table->sockets[index].fd, table->sockets[index])) break;
    if (index == table->exported) {
      if (index >= kSocketExports) return Sys::fail(d::ENOMEM_);
      auto& entry = table->sockets[index];
      ssize_t n = getrandom(entry.token, sizeof entry.token, 0);
      if (n != sizeof entry.token) return Sys::fail(d::err(n < 0 ? errno : EIO));
      ExportForkHold fork_hold;
      if (g_owned_count >= kSocketExports) return Sys::fail(d::ENOMEM_);
      entry.fd = fcntl(fd, F_DUPFD_CLOEXEC, 2000);
      if (entry.fd < 0) return Sys::fail(d::err(errno));
      entry.dev = static_cast<uint64_t>(st.st_dev);
      entry.ino = static_cast<uint64_t>(st.st_ino);
      g_owned_exports[g_owned_count++] = {entry.fd, entry.dev, entry.ino};
      ++table->exported;
    }
  }
  uint32_t name = ipc::kobject_port(mig::Kobj::kFileport, kSocketExport | index);
  memcpy(gp<uint8_t>(name_out), &name, sizeof name);
  fileport_trace("socketexport", static_cast<int>(index), 0, 1);
  return Sys::ok(0);
}

int receive_launchd_listener(FileportTable* table, uint64_t index) {
  BrokerRequest req{};
  sockaddr_un server{};
  SocketExport entry{};
  int32_t owner;
  {
    shm::Hold hold(table->lock);
    if (index >= table->exported || index >= kSocketExports || table->broker_pid <= 0) {
      errno = EINVAL; return -1;
    }
    entry = table->sockets[index];
    owner = table->broker_pid;
    server = table->broker_address;
    req.index = static_cast<uint32_t>(index);
    memcpy(req.token, entry.token, sizeof req.token);
  }
  if (owner == getpid()) {
    if (!same_export(entry.fd, entry)) { errno = EBADF; return -1; }
    return fcntl(entry.fd, F_DUPFD, 0);
  }
  sockaddr_un local{};
  if (!broker_address(&local)) return -1;
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) return -1;
  int result = -1, error = 0;
  do {
    if (bind(fd, reinterpret_cast<sockaddr*>(&local), kBrokerAddrLen) ||
        connect(fd, reinterpret_cast<sockaddr*>(&server), kBrokerAddrLen)) { error = errno; break; }
    if (send(fd, &req, sizeof req, MSG_DONTWAIT | MSG_NOSIGNAL) != sizeof req) {
      error = errno ? errno : EIO; break;
    }
    pollfd ready{fd, POLLIN, 0};
    int r = poll(&ready, 1, 3000);
    if (r <= 0 || !(ready.revents & POLLIN)) { error = r < 0 ? errno : ETIMEDOUT; break; }
    char ack = 0;
    iovec iov{&ack, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(4*sizeof(int))]{};
    msghdr m{};
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = control; m.msg_controllen = sizeof control;
    ssize_t n = recvmsg(fd, &m, MSG_CMSG_CLOEXEC);
    if (n < 0) { error = errno; break; }
    int count = 0;
    for (cmsghdr* h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m,h)) {
      if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS ||
          h->cmsg_len < CMSG_LEN(0)) continue;
      size_t nfds = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      for (size_t i = 0; i < nfds; ++i) {
        int received; memcpy(&received, CMSG_DATA(h)+i*sizeof(int), sizeof received);
        if (!count++) result = received;
        else close(received);
      }
    }
    if (n != 1 || ack != 'F' || count != 1 || (m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) ||
        !same_export(result, entry)) {
      if (result >= 0) close(result);
      result = -1; error = EIO; break;
    }
    if (fcntl(result, F_SETFD, 0) < 0) {
      error = errno; close(result); result = -1; break;
    }
  } while (false);
  close(fd);
  if (result < 0) errno = error ? error : EIO;
  return result;
}

Sys fileport_makeport(int fd, uint64_t name_out) {
  FileportTable* t = fileports();
  if (!t) return Sys::fail(d::ENOMEM_);
  // Scope the new transport to the actual launchd listener activation case.
  if (proc::self_pid() == 1 && std::string_view(g_exe_path) == "/sbin/launchd" &&
      named_unix_listener(fd))
    return export_launchd_listener(t, fd, name_out);
  int keep = fcntl(fd, F_DUPFD_CLOEXEC, 2000);
  if (keep < 0) {
    int e = errno;
    fileport_trace("duplicate", -1, e, 0);
    return Sys::fail(d::err(e));
  }
  necp_duplicated(fd, keep, true);
  fileport_trace("duplicate", keep, 0, fileport_kind(keep));
  uint32_t idx;
  {
    shm::Hold h(t->lock);
    idx = t->n++ % 4096;
    t->f[idx] = {static_cast<int32_t>(getpid()), keep};
  }
  uint32_t name = ipc::kobject_port(mig::Kobj::kFileport, idx);
  memcpy(gp<uint8_t>(name_out), &name, 4);
  return Sys::ok(0);
}

Sys fileport_makefd(uint32_t name) {
  uint64_t idx = 0;
  if (ipc::kobject_of(name, &idx) != mig::Kobj::kFileport) {
    fileport_trace("lookup", -1, EINVAL, 0);
    return Sys::fail(d::EINVAL_);
  }
  FileportTable* t = fileports();
  if (!t) return Sys::fail(d::ENOMEM_);
  if (idx & kSocketExport) {
    uint32_t rights = 0;
    if (ipc::port_type(name, &rights) || !(rights & ipc::TYPE_SEND)) return Sys::fail(d::EPERM_);
    int fd = receive_launchd_listener(t, idx & ~kSocketExport);
    int e = fd < 0 ? errno : 0;
    fileport_trace("socketimport", fd, e, fd >= 0 ? fileport_kind(fd) : 0);
    return fd < 0 ? Sys::fail(d::err(e)) : Sys::ok(static_cast<uint64_t>(fd));
  }
  Fileport fp;
  {
    shm::Hold h(t->lock);
    fp = t->f[idx % 4096];
  }
  int fd = -1;
  if (fp.host_pid == getpid()) {
    fd = fcntl(fp.fd, F_DUPFD, 0);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) necp_duplicated(fp.fd, fd);
    fileport_trace("sameprocess", fd, e, fd >= 0 ? fileport_kind(fd) : 0);
    if (fd < 0) errno = e;
  } else {
    int pfd = static_cast<int>(syscall(SYS_pidfd_open, fp.host_pid, 0));
    int pe = pfd < 0 ? errno : 0;
    fileport_trace("pidfdopen", pfd, pe, 0);
    if (pfd >= 0) {
      fd = static_cast<int>(syscall(SYS_pidfd_getfd, pfd, fp.fd, 0));
      int e = fd < 0 ? errno : 0;
      close(pfd);
      fileport_trace("pidfdgetfd", fd, e, fd >= 0 ? fileport_kind(fd) : 0);
    }
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", fp.host_pid, fp.fd);
      fd = open(p, O_RDWR);
      if (fd < 0) fd = open(p, O_RDONLY);
      int e = fd < 0 ? errno : 0;
      fileport_trace("procreopen", fd, e, fd >= 0 ? fileport_kind(fd) : 0);
      if (fd < 0) errno = e;
    }
  }
  if (fd < 0) {
    ILOG(kMissing, "fileport_makefd: pid %d fd %d: %s", fp.host_pid, fp.fd, strerror(errno));
    return Sys::fail(d::err(errno));
  }
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys persona_call(const uint64_t* a) {
  // persona(operation, flags, kpersona_info* info, uid_t* id, size_t* idlen, char* path)
  uint32_t op = static_cast<uint32_t>(a[0]);
  PersonaTable* t = personas();
  if (!t) return Sys::fail(d::ENOMEM_);
  // The process an operation is about: the caller, a pid (PIDINFO) or an audit token's.
  int32_t about = proc::self_pid();
  if (op == 6 && a[3]) memcpy(&about, gp<uint8_t>(a[3]), 4);
  if (op == 10 && a[3]) memcpy(&about, gp<uint8_t>(a[3]) + 20, 4);
  uint32_t current = proc::persona_of_pid(about);
  shm::Hold h(t->lock);
  auto id_of = [&](int i) { uint32_t v; memcpy(&v, t->info[i] + 4, 4); return v; };
  auto type_of = [&](int i) { int32_t v; memcpy(&v, t->info[i] + 8, 4); return v; };
  switch (op) {
    case 1: case 2: {  // ALLOC, PALLOC
      if (!a[2] || t->n >= 64) return Sys::fail(d::EINVAL_);
      uint8_t info[348];
      memcpy(info, gp<uint8_t>(a[2]), sizeof info);
      uint32_t id;
      memcpy(&id, info + 4, 4);
      if (id == 0 || id == 0xffffffffu) id = 1000 + t->next_id++;  // PERSONA_ID_NONE: kernel picks
      memcpy(info + 4, &id, 4);
      memcpy(t->info[t->n++], info, sizeof info);
      if (a[3]) memcpy(gp<uint8_t>(a[3]), &id, 4);
      ILOG(kLoad, "persona alloc id %u type %d", id, type_of(t->n - 1));
      return Sys::ok(0);
    }
    case 3: {  // DEALLOC (id*)
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { memmove(t->info[i], t->info[i + 1], 348 * (t->n - i - 1)); --t->n; return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 4: case 6: case 10: {  // GET (own id), PIDINFO (pid*), PIDINFO by audit token
      for (int i = 0; i < t->n; ++i) {
        if (id_of(i) != current) continue;
        if (op == 4 && a[3]) memcpy(gp<uint8_t>(a[3]), &current, 4);
        if (op != 4 && a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348);
        return Sys::ok(0);
      }
      return Sys::fail(d::ESRCH_);  // no persona, or it is gone
    }
    case 5: {  // INFO (id*, 0: the caller's) -> info
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      if (!id) id = current;
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { if (a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348); return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 7: case 9: {  // FIND (by name/uid in info), FIND_BY_TYPE (info->persona_type)
      int32_t want_type = -1;
      if (op == 9 && a[2]) memcpy(&want_type, gp<uint8_t>(a[2]) + 8, 4);
      uint64_t cap = 0;
      if (a[4]) memcpy(&cap, gp<uint8_t>(a[4]), 8);
      uint64_t found = 0;
      for (int i = 0; i < t->n; ++i) {
        if (op == 9 && type_of(i) != want_type) continue;
        if (a[3] && found < cap) { uint32_t id = id_of(i); memcpy(gp<uint8_t>(a[3]) + 4 * found, &id, 4); }
        ++found;
      }
      if (a[4]) memcpy(gp<uint8_t>(a[4]), &found, 8);
      return Sys::ok(0);
    }
    default:
      ILOG(kMissing, "persona op %u", op);
      return Sys::fail(d::ENOTSUP_);
  }
}



}  // namespace

int32_t audit_auid_of(int32_t asid) {
  auto* t = audit_table();
  shm::Hold h(t->lock);
  auto* s = audit_find_locked(t, asid ? asid : 100000);
  return s ? s->auid : -1;
}

bool misc_call(Ctx& c, int n, const uint64_t* a, Sys* out) {
  switch (n) {
    case B_memorystatus_control: {
      // (command, pid, flags, buffer, buffersize)
      uint32_t cmd = static_cast<uint32_t>(a[0]);
      switch (cmd) {
        case 1:   // GET_PRIORITY_LIST: no entries
        case 3:   // GET_SNAPSHOT
          *out = Sys::ok(0);
          return true;
        case 2:   // SET_PRIORITY_PROPERTIES
        default:
          ILOG(kTrap, "  memorystatus_control cmd %u pid %d", cmd, static_cast<int>(a[1]));
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_memorystatus_get_level:
      if (a[0]) { int32_t lvl = proc::memorystatus_level(); memcpy(gp<uint8_t>(a[0]), &lvl, 4); }
      *out = Sys::ok();
      return true;
    case B_proc_rlimit_control:
    case B_process_policy:
    case B_proc_uuid_policy:
    case B_usrctl:
    case B_ledger:
    case B_vfs_purge:
    case B_sfi_ctl:
    case B_sfi_pidctl:
    case B_system_override:
    case B_telemetry:
    case B_log_data:
    case B_debug_syscall_reject:
    case B_debug_syscall_reject_config:
    case B_coalition_ledger:
    case B_objc_bp_assist_cfg_np:
    case B_pid_shutdown_sockets:
      *out = Sys::ok(0);
      return true;
    case B_auditon: {
      // (cmd, data, length)
      const int32_t cmd = static_cast<int32_t>(a[0]);
      const uint32_t len = static_cast<uint32_t>(a[2]);
      if (cmd == 32 /*A_GETSINFO_ADDR*/) {
        if (!a[1] || len < 48) { *out = Sys::fail(d::EINVAL_); return true; }
        int32_t req = 0;
        memcpy(&req, gp<uint8_t>(a[1]) + 36, 4);
        auto* t = audit_table();
        shm::Hold h(t->lock);
        auto* s = audit_find_locked(t, req ? req : proc::asid());
        if (!s) { *out = Sys::fail(d::EINVAL_); return true; }
        audit_write_addr(*s, gp<uint8_t>(a[1]), len);
        *out = Sys::ok(0);
        return true;
      }
      if (cmd == 39 /*A_GETSFLAGS*/) {
        if (!a[1] || len < 8) { *out = Sys::fail(d::EINVAL_); return true; }
        auto* t = audit_table();
        shm::Hold h(t->lock);
        auto* s = audit_find_locked(t, proc::asid());
        uint64_t fl = s ? s->flags : 0;
        memcpy(gp<uint8_t>(a[1]), &fl, 8);
        *out = Sys::ok(0);
        return true;
      }
      if (cmd == 40 /*A_SETSFLAGS*/) {
        if (!a[1] || len < 8) { *out = Sys::fail(d::EINVAL_); return true; }
        uint64_t fl = 0;
        memcpy(&fl, gp<uint8_t>(a[1]), 8);
        auto* t = audit_table();
        shm::Hold h(t->lock);
        auto* s = audit_alloc_locked(t, proc::asid());
        if (s) s->flags = fl;
        *out = Sys::ok(0);
        return true;
      }
      if (cmd == 28 /*A_GETPINFO_ADDR*/) {
        if (!a[1] || len < 44) { *out = Sys::fail(d::EINVAL_); return true; }
        int32_t pid = 0;
        memcpy(&pid, gp<uint8_t>(a[1]), 4);
        int32_t id = proc::asid_of_pid(pid);
        auto* t = audit_table();
        shm::Hold h(t->lock);
        auto* s = audit_find_locked(t, id);
        if (!s) { *out = Sys::fail(d::EINVAL_); return true; }
        audit_write_addr(*s, gp<uint8_t>(a[1]) + 4, len - 4);
        *out = Sys::ok(0);
        return true;
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_setaudit_addr: {
      if (!a[0] || a[1] < 48) { *out = Sys::fail(d::EINVAL_); return true; }
      const uint8_t* src = gp<uint8_t>(a[0]);
      int32_t auid = -1, req_asid = 0;
      uint32_t ms = 0, mf = 0;
      uint64_t flags = 0;
      memcpy(&auid, src + 0, 4);
      memcpy(&ms, src + 4, 4);
      memcpy(&mf, src + 8, 4);
      memcpy(&req_asid, src + 36, 4);
      memcpy(&flags, src + 40, 8);
      auto* t = audit_table();
      int32_t new_asid = 0;
      {
        shm::Hold h(t->lock);
        if (req_asid == -1 /*AU_ASSIGN_ASID*/) new_asid = t->next_asid++;
        else if (req_asid == 0) new_asid = proc::asid();
        else new_asid = req_asid;
        auto* s = audit_alloc_locked(t, new_asid);
        if (!s) { *out = Sys::fail(d::ENOMEM_); return true; }
        s->auid = auid;
        s->mask_s = ms;
        s->mask_f = mf;
        memcpy(s->termid, src + 12, 24);
        s->flags = flags;
      }
      proc::set_asid(new_asid);
      *out = Sys::ok(0);
      return true;
    }
    case B_identitysvc:
      // KAUTH_EXTLOOKUP_REGISTER (0) / RESULT (1): succeed; WORKER (2): block idle
      // waiting for kernel identity requests (none are generated here).
      if (a[0] == 2) {
        uint32_t never = 0;
        syscall(SYS_futex, &never, 128 /*FUTEX_WAIT_PRIVATE*/, 0, nullptr);
        *out = Sys::fail(d::EINTR_);
      } else {
        *out = Sys::ok(0);
      }
      return true;
    case B_audit_session_join: {
      uint64_t asid = 0;
      if (ipc::kobject_of(static_cast<uint32_t>(a[0]), &asid) == mig::Kobj::kAuditSession && asid) {
        proc::set_asid(static_cast<int32_t>(asid));
        *out = Sys::ok(asid);
      } else {
        *out = Sys::ok(static_cast<uint64_t>(proc::asid()));
      }
      return true;
    }
    case B_work_interval_ctl: {
      // (operation, id, arg, len). Work intervals tell the scheduler about deadlines;
      // nothing is scheduled by them here. They exist as objects: a joinable one is a
      // port (libdispatch's workgroups are made of it and refuse a null one) that
      // remembers the flags it was created with.
      const uint32_t op = static_cast<uint32_t>(a[0]);
      struct CreateParams { uint64_t id; uint32_t port, flags; };
      switch (op) {
        case 4: {  // CREATE2: struct work_interval_create_params, in/out
          if (!a[2] || a[3] < sizeof(CreateParams)) { *out = Sys::fail(d::EINVAL_); return true; }
          CreateParams p;
          memcpy(&p, gp<uint8_t>(a[2]), sizeof p);
          static std::atomic<uint32_t> next{1};
          p.id = static_cast<uint64_t>(getpid()) << 32 | next.fetch_add(1);
          p.port = (p.flags & 0x1 /*JOINABLE*/) ? ipc::kobject_port(mig::Kobj::kWorkInterval, p.flags) : 0;
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 9: {  // GET_FLAGS: id is the port's name
          uint64_t flags = 0;
          if (!a[2] || a[3] < sizeof(CreateParams) ||
              ipc::kobject_of(static_cast<uint32_t>(a[1]), &flags) != mig::Kobj::kWorkInterval) {
            *out = Sys::fail(d::EINVAL_);
            return true;
          }
          CreateParams p{0, static_cast<uint32_t>(a[1]), static_cast<uint32_t>(flags)};
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 1: *out = Sys::fail(d::ENOTSUP_); return true;  // CREATE: removed from XNU
        default:  // DESTROY, NOTIFY, JOIN, SET_NAME, SET_WORKLOAD_ID (its parameters stay as given)
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_iopolicysys: {
      // (cmd, struct _iopol_param_t* {iop_scope, iop_iotype, iop_policy}):
      // IOPOL_CMD_GET 1, IOPOL_CMD_SET 2.
      // Scope: IOPOL_SCOPE_PROCESS 0, IOPOL_SCOPE_THREAD 1, IOPOL_SCOPE_DARWIN_BG 2.
      static std::atomic<int32_t> g_iopol[3][32]{};
      thread_local int32_t t_iopol[32]{};
      if (!a[1]) { *out = Sys::fail(d::EFAULT_); return true; }
      int32_t p[3];
      memcpy(p, gp<uint8_t>(a[1]), sizeof p);
      int32_t scope = p[0], type = p[1], policy = p[2];
      if (scope < 0 || scope > 2 || type < 0 || type >= 32) { *out = Sys::fail(d::EINVAL_); return true; }
      if (a[0] == 2) {
        if (scope == 1) t_iopol[type] = policy;
        else g_iopol[scope][type].store(policy, std::memory_order_relaxed);
      } else if (a[0] == 1) {
        int32_t v = scope == 1 ? t_iopol[type] : g_iopol[scope][type].load(std::memory_order_relaxed);
        memcpy(gp<uint8_t>(a[1]) + 8, &v, 4);
      } else {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition: {
      // (operation, uint64_t* cid, flags): CREATE 1 returns a new id
      if (a[0] == 1 && a[1]) {
        uint64_t id = g_next_coalition.fetch_add(1);
        memcpy(gp<uint8_t>(a[1]), &id, 8);
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition_info:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_persona:
      *out = persona_call(a);
      return true;
    case B_fileport_makeport:
      *out = fileport_makeport(static_cast<int>(a[0]), a[1]);
      return true;
    case B_fileport_makefd:
      *out = fileport_makefd(static_cast<uint32_t>(a[0]));
      return true;
    case B_csrctl:
      // Real XNU with SIP enabled: GET_ACTIVE_CONFIG (1) reports config=0 (all protections
      // active); CHECK (0) and all other ops return EPERM.
      if (a[0] == 1 /*CSR_SYSCALL_GET_ACTIVE_CONFIG*/ && a[1] && a[2] >= 4) {
        uint32_t cfg = 0;
        memcpy(gp<uint8_t>(a[1]), &cfg, 4);
        *out = Sys::ok(0);
      } else {
        *out = Sys::fail(d::EPERM_);  // all protections on
      }
      return true;
    case B_audit_session_self:
      *out = Sys::ok(ipc::kobject_port(mig::Kobj::kAuditSession, static_cast<uint64_t>(proc::asid())));
      return true;
    case B_audit_session_port: {
      if (!a[1]) { *out = Sys::fail(d::EFAULT_); return true; }
      int32_t req = static_cast<int32_t>(a[0]);
      uint64_t asid = (req > 0) ? static_cast<uint64_t>(req) : static_cast<uint64_t>(proc::asid());
      uint32_t port = ipc::kobject_port(mig::Kobj::kAuditSession, asid);
      memcpy(gp<uint8_t>(a[1]), &port, 4);
      *out = Sys::ok(0);
      return true;
    }
    case B_getaudit_addr:
      if (a[0] && a[1]) {
        auto* t = audit_table();
        shm::Hold h(t->lock);
        auto* s = audit_find_locked(t, proc::asid());
        if (s) {
          audit_write_addr(*s, gp<uint8_t>(a[0]), a[1]);
        } else {
          memset(gp<uint8_t>(a[0]), 0, a[1]);
          if (a[1] >= 40) {
            int32_t id = proc::asid();
            memcpy(gp<uint8_t>(a[0]) + 36, &id, 4);
          }
        }
      }
      *out = Sys::ok();
      return true;
    case B_kas_info:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_stack_snapshot_with_config:
    case B_microstackshot:
    case B_grab_pgo_data:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_thread_selfusage:
      *out = Sys::ok(0);
      return true;
    case B_thread_selfcounts:
      if (a[1] && a[2]) memset(gp<uint8_t>(a[1]), 0, a[2]);
      *out = Sys::ok();
      return true;
    case B_os_fault_with_payload:
      logf("ikernel: os_fault_with_payload ns %llu code %#llx: %s", (unsigned long long)a[0],
           (unsigned long long)a[1], a[4] ? reinterpret_cast<const char*>(a[4]) : "");
      *out = Sys::ok();
      return true;
    case B_gethostuuid: {
      // (uuid_t, timespec*): the platform UUID (IOPlatformUUID)
      static const uint8_t kUuid[16] = {0x6B, 0x0E, 0x3C, 0x9A, 0x1D, 0x27, 0x4F, 0x2A,
                                        0x9C, 0x11, 0xD2, 0x7A, 0x00, 0x00, 0x00, 0x01};
      memcpy(gp<uint8_t>(a[0]), kUuid, 16);
      *out = Sys::ok();
      return true;
    }
    case B_getrusage:
      if (a[1]) memset(gp<uint8_t>(a[1]), 0, 144);
      *out = Sys::ok();
      return true;
    case B_setrlimit:
      *out = Sys::ok();
      return true;
    case B_sigpending:
      if (a[0]) memset(gp<uint8_t>(a[0]), 0, 4);
      *out = Sys::ok();
      return true;
    case B_task_read_for_pid:
    case B_task_inspect_for_pid:
      *out = Sys::fail(d::EPERM_);
      return true;
    default:
      return false;
  }
}

}  // namespace idroid::trap
