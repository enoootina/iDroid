// SPDX-License-Identifier: GPL-3.0-or-later

#include "trap.h"
#include "auth_trace.h"
#include "auth_storage.h"
#include "darwin.h"

#include <atomic>
#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#include "commpage.h"
#include "gen/trap_names.inc"
#include "auth_origin.h"
#include "log.h"
#include "signals.h"
#include "proc.h"
#include "vm.h"

namespace idroid::trap {
namespace {

// Read only the integer result of SO_ERROR after a successful copyout.
// Other socket options may carry arbitrary data and are never inspected.
void trace_auth_bsd(int n, const uint64_t* a, const Sys& r) {
  if (!auth_trace::active()) return;
  using S = auth_trace::Stage;
  if (auth_storage::active()) {
    if (const char* label = auth_storage::label(n, a)) {
      auth_trace::event(S::Storage, 0, r.err, 0, label);
      if (r.err == darwin::ENOENT_ && !strcmp(label, "open-read"))
        auth_origin::record(auth_origin::Channel::Open, auth_origin::Event::ReadMissing);
    }
  }
  using namespace gen;
  switch (n) {
    case B_connect: case B_connect_nocancel: case B_connectx:
      auth_trace::event(S::Connect, n, r.err, static_cast<int32_t>(a[0]));
      break;
    case B_socket:
      if (r.err) auth_trace::event(S::SocketError, n, r.err, static_cast<int32_t>(a[0]));
      break;
    case B_setsockopt:
      if (r.err) auth_trace::event(S::SocketError, static_cast<uint32_t>(a[2]), r.err, static_cast<int32_t>(a[1]), "setsockopt");
      break;
    case B_getsockopt:
      if (a[1] == 0xffff && a[2] == 0x1007) {
        int32_t error = 0;
        uint32_t len = 0;
        if (r.err) auth_trace::event(S::SocketError, n, r.err, static_cast<int32_t>(a[0]));
        else if (copy_in(&len, a[4], sizeof len) && len >= sizeof error &&
                 copy_in(&error, a[3], sizeof error))
          auth_trace::event(S::SocketError, n, static_cast<uint32_t>(error), static_cast<int32_t>(a[0]));
      } else if (r.err) {
        auth_trace::event(S::SocketError, static_cast<uint32_t>(a[2]), r.err, static_cast<int32_t>(a[1]), "getsockopt");
      }
      break;
    case B_necp_open: case B_necp_session_open:
      auth_trace::event(S::Necp, n, r.err);
      break;
    case B_necp_client_action: case B_necp_session_action:
      if (r.err || a[1] == 1 || a[1] == 4 || a[1] == 16 || a[1] == 26)
        auth_trace::event(S::Necp, static_cast<uint32_t>(a[1]), r.err, static_cast<int32_t>(a[0]));
      break;
    case B_csops: case B_csops_audittoken:
      if (r.err && r.err != darwin::ERANGE_)
        auth_trace::event(S::SignatureError, static_cast<uint32_t>(a[1]), r.err);
      break;
    default: break;
  }
}

// The guest's return addresses: lr, then the frame-pointer chain (frames are in guest
// memory, which is this process's memory).
void log_frames(int tid, const ucontext_t* uc) {
  char buf[1024];
  int n = snprintf(buf, sizeof buf, "[%d]   from %#llx lr %#llx", tid, (unsigned long long)uc->uc_mcontext.pc,
                   (unsigned long long)uc->uc_mcontext.regs[30]);
  uint64_t fp = uc->uc_mcontext.regs[29];
  for (int i = 0; i < 24 && !(fp & 7) && vm::range_in_guest(fp, 16); ++i) {
    uint64_t f[2];
    memcpy(f, reinterpret_cast<void*>(fp), 16);
    if (f[1] == 0) break;
    n += snprintf(buf + n, sizeof buf - n, " %#llx", (unsigned long long)(f[1] & 0xffffffffffull));
    if (n >= static_cast<int>(sizeof buf) - 24 || f[0] <= fp) break;
    fp = f[0];
  }
  logf("%s", buf);
}

}  // namespace

const char* bsd_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kBsd / sizeof gen::kBsd[0]) && gen::kBsd[n].name)
    return gen::kBsd[n].name;
  return "?";
}
const char* mach_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kMach / sizeof gen::kMach[0]) && gen::kMach[n].name)
    return gen::kMach[n].name;
  return "?";
}

void dispatch(ucontext_t* uc) {
  // Probes go in once the program is past its start (dyld maps over the cache's pages).
  probe_tick();
  Ctx c{uc, current_thread()};
  if (c.th && (c.th->traps++ & 15) == 0) commpage::quiescent_tick();
  uint64_t* x = c.x();
  uint64_t num = x[16];
  // The ARM time traps use a 32-bit call number in w16. The guest never sleeps.
  // XNU osfmk/mach/arm/traps.h: MACH_ARM_TRAP_ABSTIME and MACH_ARM_TRAP_CONTTIME.
  constexpr int32_t kArmAbsTime = -3, kArmContTime = -4;
  if (static_cast<int32_t>(num) == kArmAbsTime || static_cast<int32_t>(num) == kArmContTime) {
    x[0] = commpage::absolute_time();
    return;
  }
  if (num == 0x80000000ull) {  // platform call
    switch (static_cast<uint32_t>(x[3])) {
      case 2:  // set cthread: the guest's TPIDRRO_EL0, which its code reads from x18
        if (c.th) c.th->tsd = x[0];
        x[18] = x[0];
        break;
      case 3:
        x[0] = c.th ? c.th->tsd : x[18];
        break;
      default:
        ILOG(kMissing, "platform call %llu", (unsigned long long)x[3]);
        break;
    }
    return;
  }
  if (static_cast<int64_t>(num) < 0) {
    int n = static_cast<int>(-static_cast<int64_t>(num));
    uint64_t a[9];
    for (int i = 0; i < 9; ++i) a[i] = x[i];
    ILOG(kEnter, "[%d] > mach %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, mach_name(n),
         (unsigned long long)x[0], (unsigned long long)x[1], (unsigned long long)x[2],
         (unsigned long long)x[3], (unsigned long long)x[4], (unsigned long long)x[5]);
    if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
    uint64_t kr = mach(c, n, a);
    ILOG(kTrap, "[%d] mach %s(%#llx, %#llx, %#llx, %#llx) = %#llx", c.th ? c.th->host_tid : 0,
         mach_name(n), (unsigned long long)a[0], (unsigned long long)a[1],
         (unsigned long long)a[2], (unsigned long long)a[3], (unsigned long long)kr);
    x[0] = kr;
    return;
  }
  int n = static_cast<int>(num);
  uint64_t a[9];
  if (n == 0) {
    n = static_cast<int>(x[0]);
    for (int i = 0; i < 8; ++i) a[i] = x[i + 1];
    a[8] = 0;
  } else {
    for (int i = 0; i < 9; ++i) a[i] = x[i];
  }
  ILOG(kEnter, "[%d] > %s(%#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, bsd_name(n),
       (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2], (unsigned long long)a[3]);
  if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
  Sys r = bsd(c, n, a);
  trace_auth_bsd(n, a, r);
  ILOG(kTrap, "[%d] %s(%#llx, %#llx, %#llx, %#llx) = %s%#llx", c.th ? c.th->host_tid : 0,
       bsd_name(n), (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2],
       (unsigned long long)a[3], r.err ? "errno " : "",
       (unsigned long long)(r.err ? static_cast<uint64_t>(r.err) : r.v0));
  constexpr uint64_t kCarry = 1ull << 29;
  if (r.err) {
    x[0] = static_cast<uint64_t>(r.err);
    uc->uc_mcontext.pstate |= kCarry;
  } else {
    x[0] = r.v0;
    x[1] = r.v1;
    uc->uc_mcontext.pstate &= ~kCarry;
  }
}

void guest_crashed(int sig) {
  logf("ikernel: guest process ends on signal %d", sig);
  proc::on_exit(proc::linux_signal_to_darwin(sig));
  signal(sig, SIG_DFL);
  raise(sig);  // the parent's wait sees the signal
  _exit(128 + sig);
}

}  // namespace idroid::trap
