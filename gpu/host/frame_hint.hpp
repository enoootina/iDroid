// SPDX-License-Identifier: GPL-3.0-or-later

// The host's part of each frame, timed against the panel's refresh for Android's performance
// hints (APerformanceHint, API 33).
//
// A frame of the compositor's crosses this process in stages: its command buffers, which the
// library takes from the guest, turns into Vulkan work and submits; their completion, which
// the guest's swap waits for; and the swap's present, whose surface the window draws. Each stage
// is short, and each runs on a thread of this process that wakes for it, on a CPU the kernel's
// governor keeps slow while each thread's load looks light. The compositor draws into two
// surfaces, and starts a frame only once the frame two before is off its surface: where the
// stages add up to more than a refresh, the next frame starts a refresh late.
//
// So this process keeps one hint session of its threads, the way a game's renderer does, and
// reports for each present the window drew how long the frame took from the compositor's swap
// (ikernel's SwapEnd) to the window's picture of it, with the panel's refresh period as the
// target. Android raises the session's threads' clamps while frames take longer and lowers
// them as frames fit; with no frames nothing is reported, and the boost lapses. A Pixel 11 Pro
// (PowerVR CXTP-48-1536) dragging its Home Screen at 120 Hz showed 83 to 93 frames a second
// with no session (--no-frame-hint) and 100 to 109 with one over this process's threads
// (**measured** 2026-12-11, docs/gpu/powervr.md); one over a single stage's threads did little,
// one of no thread of this process's (the GPU's headroom alone) nothing, and one over the
// compositor's threads in the guest no more than this one.
//
// The session's threads are this process's, all of them: each guest process's work runs on
// threads of its own, which come and go with it. They are read again at most once a second,
// as frames are reported, and a changed set replaces the session's (setThreads, API 34; before
// it a new session). Where the device has no hint service (before API 33, or a manager or
// session refused) nothing is reported, and the host runs as it would without.
#pragma once
#include <dirent.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>

#include <algorithm>
#include <mutex>
#include <vector>

// The Power HAL's safe thread-list ceiling (upstream #1047). Include the
// reporting thread, even when it is newer than the first 32 workers.
inline std::vector<int32_t> frame_hint_threads(std::vector<int32_t> tids, int32_t reporter) {
  tids.erase(std::remove_if(tids.begin(), tids.end(), [](int32_t t) { return t <= 0; }), tids.end());
  if (reporter > 0) tids.push_back(reporter);
  std::sort(tids.begin(), tids.end());
  tids.erase(std::unique(tids.begin(), tids.end()), tids.end());
  if (tids.size() > 32) {
    tids.resize(32);
    if (reporter > 0 && !std::binary_search(tids.begin(), tids.end(), reporter)) {
      tids.back() = reporter;
      std::sort(tids.begin(), tids.end());
    }
  }
  return tids;
}

class FrameHint {
 public:
  // `say` writes a line of the host's log.
  explicit FrameHint(void (*say)(const char* fmt, ...)) : say_(say) {}

  // A frame the window drew, `actual_ns` after the compositor's swap, against a refresh of
  // `period_ns`. Nothing for a time of none, or a frame that took a second or more (a guest
  // that stood still, not a frame).
  void report(int64_t actual_ns, int64_t period_ns) {
    if (actual_ns <= 0 || period_ns <= 0 || actual_ns >= kSecondNs) return;
    std::lock_guard<std::mutex> hold(lock_);
    const int64_t now = now_ns();
    target_ns_ = (period_ns * 3) / 4;
    // Keep measuring even on devices without a working hint service.
    note(now, actual_ns);
    if (!load() || now < retry_at_) return;
    if (!session_ || now - threads_at_ >= kThreadRefreshNs) update_threads(now);
    if (!session_) return;
    if (target_ns_ != applied_target_ns_) {
      if (update_target_(session_, target_ns_) != 0) { fail_session(now); return; }
      applied_target_ns_ = target_ns_;
    }
    int64_t reported_ns = actual_ns;
    if (last_report_at_ > 0 && now - last_report_at_ > kIdleGapNs)
      reported_ns = std::max(actual_ns, target_ns_ * 2);
    last_report_at_ = now;
    if (report_(session_, reported_ns) != 0) fail_session(now);
  }

 private:
  using GetManager = void* (*)();
  using CreateSession = void* (*)(void* manager, const int32_t* tids, size_t size, int64_t target_ns);
  using UpdateTarget = int (*)(void* session, int64_t target_ns);
  using ReportActual = int (*)(void* session, int64_t actual_ns);
  using CloseSession = void (*)(void* session);
  using SetThreads = int (*)(void* session, const pid_t* tids, size_t size);

  static constexpr int64_t kSecondNs = 1000000000;
  static constexpr int64_t kThreadRefreshNs = 2 * kSecondNs;
  static constexpr int64_t kIdleGapNs = 250000000;
  static constexpr size_t kTimes = 256;  // the frames of a second the summary's median is of

  static int64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * kSecondNs + ts.tv_nsec;
  }

  // Whether the hint service's functions and manager are here: looked up once.
  bool load() {
    if (loaded_) return manager_ != nullptr;
    loaded_ = true;
    void* lib = dlopen("libandroid.so", RTLD_NOW);
    if (!lib) return false;
    auto get_manager = reinterpret_cast<GetManager>(dlsym(lib, "APerformanceHint_getManager"));
    create_ = reinterpret_cast<CreateSession>(dlsym(lib, "APerformanceHint_createSession"));
    update_target_ = reinterpret_cast<UpdateTarget>(dlsym(lib, "APerformanceHint_updateTargetWorkDuration"));
    report_ = reinterpret_cast<ReportActual>(dlsym(lib, "APerformanceHint_reportActualWorkDuration"));
    close_ = reinterpret_cast<CloseSession>(dlsym(lib, "APerformanceHint_closeSession"));
    set_threads_ = reinterpret_cast<SetThreads>(dlsym(lib, "APerformanceHint_setThreads"));
    if (!get_manager || !create_ || !update_target_ || !report_ || !close_) {
      say_("the frame hint: this Android has no performance hints");
      return false;
    }
    manager_ = get_manager();
    if (!manager_) say_("the frame hint: no performance hint manager");
    return manager_ != nullptr;
  }

  // This process's threads, in order.
  static std::vector<int32_t> threads() {
    std::vector<int32_t> tids;
    DIR* dir = opendir("/proc/self/task");
    if (!dir) return tids;
    while (dirent* e = readdir(dir)) {
      if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
      const int32_t tid = atoi(e->d_name);
      if (tid > 0 && syscall(SYS_tgkill, getpid(), tid, 0) == 0) tids.push_back(tid);
    }
    closedir(dir);
    return tids;
  }

  // The session of this process's threads as they are now, made or changed where they differ
  // from its own.
  void fail_session(int64_t now) {
    if (session_) close_(session_);
    session_ = nullptr;
    tids_.clear();
    last_report_at_ = 0;
    retry_at_ = now + 15 * kSecondNs;
    single_thread_ = true;
    if (!refused_) say_("the frame hint: session unavailable; retry in 15 seconds");
    refused_ = true;
  }

  void update_threads(int64_t now) {
    threads_at_ = now;
    const int32_t self = static_cast<int32_t>(syscall(SYS_gettid));
    // Once a changing worker list is refused, use just the live reporting
    // thread. Do not retry the same invalid list every two seconds.
    std::vector<int32_t> tids = single_thread_ ? std::vector<int32_t>{self} :
        frame_hint_threads(threads(), self);
    if (tids.empty() || (session_ && tids == tids_)) return;
    if (session_ && set_threads_ && set_threads_(session_, tids.data(), tids.size()) == 0) {
      tids_ = std::move(tids);
      return;
    }
    if (session_) {
      close_(session_);
      session_ = nullptr;
    }
    session_ = create_(manager_, tids.data(), tids.size(), target_ns_);
    if (!session_ && tids.size() > 1) {
      single_thread_ = true;
      tids = {self};
      session_ = create_(manager_, tids.data(), tids.size(), target_ns_);
      if (session_) say_("the frame hint: using a single-thread fallback");
    }
    if (!session_) { fail_session(now); return; }
    refused_ = false;
    applied_target_ns_ = target_ns_;
    last_report_at_ = 0;
    tids_ = std::move(tids);
  }

  // Once a second while frames are reported: how many, their median and longest time, and
  // the target.
  void note(int64_t now, int64_t actual_ns) {
    if (times_.size() < kTimes) times_.push_back(actual_ns);
    if (!since_) since_ = now;
    if (now - since_ < kSecondNs) return;
    std::sort(times_.begin(), times_.end());
    say_("the frame hint: %zu frames in %.2f s took %.1f ms from swap to picture at the median (longest %.1f) "
         "against %.2f ms; %zu threads",
         times_.size(), (now - since_) / 1e9, times_[times_.size() / 2] / 1e6, times_.back() / 1e6,
         target_ns_ / 1e6, tids_.size());
    times_.clear();
    since_ = now;
  }

  void (*say_)(const char* fmt, ...);
  std::mutex lock_;  // all below
  bool loaded_ = false, refused_ = false, single_thread_ = false;
  void* manager_ = nullptr;
  void* session_ = nullptr;
  CreateSession create_ = nullptr;
  UpdateTarget update_target_ = nullptr;
  ReportActual report_ = nullptr;
  CloseSession close_ = nullptr;
  SetThreads set_threads_ = nullptr;
  std::vector<int32_t> tids_;  // the session's
  int64_t threads_at_ = 0;     // when they were last read
  int64_t last_report_at_ = 0;
  int64_t target_ns_ = 0, applied_target_ns_ = 0, retry_at_ = 0;
  int64_t since_ = 0;
  std::vector<int64_t> times_;
};
