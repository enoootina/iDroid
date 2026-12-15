// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "darwin.h"
#include "shm.h"

namespace idroid::named_sem {

// The word is shared between mappings of the same named semaphore.
inline void post(std::atomic<uint32_t>* w) {
  w->fetch_add(1);
  // wake_all also increments the word, which would let two waiters through.
  shm::futex_wake_all(w);
}

inline int wait(std::atomic<uint32_t>* w, bool try_only) {
  for (;;) {
    uint32_t v = w->load();
    if (v > 0) {
      if (w->compare_exchange_weak(v, v - 1)) return 0;
    } else if (try_only) {
      return darwin::EAGAIN_;
    } else {
      shm::wait(w, 0, -1);
    }
  }
}

}  // namespace idroid::named_sem
