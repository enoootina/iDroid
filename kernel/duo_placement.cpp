// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_placement.h"
#include "vm.h"

#include <algorithm>
#include <cerrno>
#include <sys/random.h>

namespace idroid::duo {
uint64_t reserve_image_span(uint64_t minimum, uint64_t end, bool dylinker, bool pie,
                            uint64_t ceiling) {
  if (ceiling <= vm::kGuestLo || ceiling > vm::guest_hi() || ceiling % vm::kPage ||
      end <= minimum || minimum % vm::kPage || end - minimum > ceiling - vm::kGuestLo) return 0;
  uint64_t length = vm::round_up(end - minimum);
  uint64_t hint = dylinker ? 0x104000000ull : minimum;
  if (pie && hint < vm::kGuestLo) hint = vm::kGuestLo;
  if (hint < vm::kGuestLo || hint > ceiling - length) return 0;
  if (!dylinker && !pie) return vm::claim_if_free(hint, length) ? hint : 0;

  uint32_t entropy;
  ssize_t n;
  do { n = getrandom(&entropy, sizeof entropy, 0); } while (n < 0 && errno == EINTR);
  if (n != sizeof entropy) return 0;
  uint64_t pages = std::min<uint64_t>(0x400, (ceiling - length - hint) / vm::kPage);
  if (!pages) return 0;
  hint += (1 + entropy % pages) * vm::kPage;
  uint64_t allocated = vm::allocate(length, hint);
  if (!allocated) return 0;
  if (allocated < vm::kGuestLo || allocated > ceiling - length) {
    vm::release(allocated, length);
    return 0;
  }
  return allocated;
}
}  // namespace idroid::duo
