// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_rebase.h"
#include "duo_segments.h"
#include "duo_pauth.h"

#include <algorithm>
#include <asm/hwcap.h>
#include <ptrauth.h>
#include <sys/auxv.h>
#include <sys/mman.h>

#if !__has_feature(ptrauth_intrinsics)
#error Duo cache fixups require native pointer authentication intrinsics
#endif

namespace idroid::duo {
namespace {
struct SlideHeader {
  uint32_t version, page_size, count, padding;
  uint64_t value_add;
};
static_assert(sizeof(SlideHeader) == 24);

// Only called for relocation recipes read from previously authenticated files.
// The key and diversity semantics are the arm64e shared-cache v5 ABI.
bool sign_slot(uint64_t target, uint64_t slot, uint16_t diversity, bool use_slot, bool data_key,
               uint64_t& value) {
  uintptr_t discriminator = diversity;
  if (use_slot)
    discriminator = ptrauth_blend_discriminator(reinterpret_cast<void*>(slot), diversity);
  void* ptr = reinterpret_cast<void*>(target);
  void* signed_ptr = data_key ? ptrauth_sign_unauthenticated(ptr, ptrauth_key_asda, discriminator)
                              : ptrauth_sign_unauthenticated(ptr, ptrauth_key_asia, discriminator);
  // Keep the installed representation and the independent hardware check observable to LLVM.
  asm volatile("" : "+r"(signed_ptr));
  void* verified = data_key ? __builtin_ptrauth_auth(signed_ptr, ptrauth_key_asda, discriminator)
                            : __builtin_ptrauth_auth(signed_ptr, ptrauth_key_asia, discriminator);
  if (verified != ptr) return false;
  value = reinterpret_cast<uintptr_t>(signed_ptr);
  return true;
}
}  // namespace

bool rebase_segments(const CacheSet& cache, const std::vector<Segment>& segments, std::string& error) {
  if (!address_keys_enabled((getauxval(AT_HWCAP) & HWCAP_PACA) != 0)) {
    error = "Duo relocation requires active address-authentication keys";
    return false;
  }
  auto allowed = [&](uint64_t target, bool instruction) {
    auto it = std::upper_bound(segments.begin(), segments.end(), target,
        [](uint64_t address, const Segment& seg) { return address < seg.address; });
    if (it == segments.begin()) return false;
    const auto& seg = *--it;
    return target - seg.address < seg.size && (!instruction || ((seg.init_prot & PROT_EXEC) && !(target & 3)));
  };
  for (const auto& seg : segments) {
    if (!seg.slide_size) continue;
    if (seg.part_index >= cache.parts.size() || (seg.max_prot & PROT_EXEC) ||
        seg.slide_size < sizeof(SlideHeader)) {
      error = "invalid Duo relocation mapping";
      return false;
    }
    const auto& part = cache.parts[seg.part_index];
    SlideHeader h{};
    if (!part.pages.read(part.fd, seg.slide_offset, {reinterpret_cast<uint8_t*>(&h), sizeof(h)}, error))
      return false;
    if (h.version != 5 || (h.page_size != 4096 && h.page_size != 16384) ||
        !h.count || uint64_t(h.count) * h.page_size != seg.size ||
        h.count > (seg.slide_size - sizeof(h)) / sizeof(uint16_t)) {
      error = "unsupported or incomplete slide info in " + part.name;
      return false;
    }
    std::vector<uint16_t> starts(h.count);
    if (!part.pages.read(part.fd, seg.slide_offset + sizeof(h),
        {reinterpret_cast<uint8_t*>(starts.data()), starts.size() * sizeof(uint16_t)}, error)) return false;
    auto* dest = reinterpret_cast<uint8_t*>(seg.address);
    if (mprotect(dest, seg.size, PROT_READ | PROT_WRITE) != 0) {
      error = "cannot prepare private Duo data mapping";
      return false;
    }
    std::vector<uint8_t> page(h.page_size);
    bool ok = true;
    for (size_t i = 0; i < starts.size(); ++i) {
      if (starts[i] == 0xffff) continue;
      const uint64_t offset = uint64_t(i) * h.page_size;
      // The final guest address, not the scratch allocation, diversifies each pointer.
      if (!part.pages.read(part.fd, seg.file_offset + offset, page, error)) { ok = false; break; }
      if (!rebase_v5_page(page, starts[i], h.value_add, seg.address + offset, allowed, sign_slot)) {
        error = "invalid Duo relocation at page " + std::to_string(i) + " of " + part.name;
        ok = false;
        break;
      }
      memcpy(dest + offset, page.data(), page.size());
    }
    if (mprotect(dest, seg.size, PROT_READ) != 0) {
      error = "cannot seal private Duo data mapping";
      return false;
    }
    if (!ok) return false;
  }
  return true;
}
}  // namespace idroid::duo
