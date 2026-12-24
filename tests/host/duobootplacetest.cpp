// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/duo_placement.h"
#include "../../kernel/vm.h"

#include <cassert>
#include <cstdint>
#include <initializer_list>

namespace {
using namespace idroid;
constexpr uint64_t ceiling = 0x16f000000ull;
constexpr uint64_t first = vm::kGuestLo, span = vm::kPage + 1, rounded = 2 * vm::kPage;

// Model the allocator's documented ownership contract. allocate() returns a
// range already marked as used. claim_if_free() must refuse a second claim.
struct Allocator {
  unsigned allocations{}, claims{}, releases{};
  uint64_t forced_address{}, held{}, held_size{};
  bool full{};
} allocator;
}  // namespace

namespace idroid::vm {
uint64_t allocate(uint64_t size, uint64_t hint, uint64_t alignment, bool heap) {
  assert(alignment == kPage && !heap && size == rounded && !(hint % kPage));
  ++allocator.allocations;
  if (allocator.full) return 0;
  assert(!allocator.held);
  allocator.held = allocator.forced_address ? allocator.forced_address : hint;
  allocator.held_size = size;
  return allocator.held;
}

bool claim_if_free(uint64_t address, uint64_t size) {
  ++allocator.claims;
  assert(size == rounded);
  if (allocator.held) return false;
  allocator.held = address;
  allocator.held_size = size;
  return true;
}

void release(uint64_t address, uint64_t size) {
  assert(address && address == allocator.held && size == allocator.held_size);
  ++allocator.releases;
  allocator.held = allocator.held_size = 0;
}
}  // namespace idroid::vm

int main() {
  using idroid::duo::reserve_image_span;
  // Relocatable executable and standalone dyld each own the range returned by
  // allocate() without any subsequent claim. The actual ASLR offset can vary.
  for (bool dylinker : {false, true}) {
    allocator = {};
    uint64_t min = dylinker ? 0 : first;
    uint64_t result = reserve_image_span(min, min + span, dylinker, !dylinker, ceiling);
    assert(result == allocator.held && result >= first && result <= ceiling - rounded);
    assert(allocator.allocations == 1 && !allocator.claims && !allocator.releases);
  }
  allocator = {};
  assert(reserve_image_span(first, first + span, false, false, ceiling) == first);
  assert(allocator.held == first && !allocator.allocations && allocator.claims == 1);
  assert(!reserve_image_span(first, first + span, false, false, ceiling));
  assert(allocator.held == first && allocator.claims == 2 && !allocator.releases);

  // When the allocator can only satisfy the request beyond the stack guard,
  // a failed attempt must release exactly the range it obtained, once.
  allocator = {};
  allocator.forced_address = ceiling - vm::kPage;
  assert(!reserve_image_span(0, span, true, false, ceiling));
  assert(!allocator.held && allocator.allocations == 1 && allocator.releases == 1 && !allocator.claims);

  allocator = {};
  allocator.full = true;
  assert(!reserve_image_span(0, span, true, false, ceiling));
  assert(!allocator.held && allocator.allocations == 1 && !allocator.releases && !allocator.claims);
}
