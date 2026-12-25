// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_simd.h"
#include "vm.h"

#include <bit>
#include <cstring>

namespace idroid::duo {
namespace {
using Vector = std::array<uint8_t, 16>;
static_assert(std::endian::native == std::endian::little);

uint64_t sext(unsigned value, unsigned bits) {
  const uint64_t sign = uint64_t{1} << (bits - 1);
  return (value ^ sign) - sign;
}

SimdResult memory_op(uint32_t w, ReturnFrame& f, void* ctx, AccessMemory mem, std::string& err) {
  const bool pair = (w & 0x3e000000) == 0x2c000000;
  const unsigned size = w >> 30, rt = w & 31, rn = (w >> 5) & 31, rt2 = (w >> 10) & 31;
  const bool load = w & (1u << 22);
  uint64_t offset;
  bool update = false, post = false;
  unsigned scale;
  if (pair) {
    unsigned mode = (w >> 23) & 3;
    if (size == 3 || mode == 0) return SimdResult::other;
    if (load && rt == rt2) {
      err = "overlapping SIMD pair load destinations";
      return SimdResult::fault;
    }
    scale = size + 2;
    offset = sext((w >> 15) & 127, 7) << scale;
    update = mode != 2;
    post = mode == 1;
  } else {
    scale = size + ((w & (1u << 23)) ? 4 : 0);
    if (scale > 4) return SimdResult::other;
    if (w & (1u << 24)) {
      offset = uint64_t((w >> 10) & 4095) << scale;
    } else if (w & (1u << 21)) {
      if (((w >> 10) & 3) != 2) return SimdResult::other;
      unsigned rm = (w >> 16) & 31, option = (w >> 13) & 7;
      offset = rm == 31 ? 0 : f.x[rm];
      switch (option) {
        case 2: offset = uint32_t(offset); break;  // UXTW
        case 6: offset = sext(uint32_t(offset), 32); break;  // SXTW
        case 3: case 7: break;  // LSL, SXTX
        default: return SimdResult::other;
      }
      if (w & (1u << 12)) offset <<= scale;
    } else {
      unsigned mode = (w >> 10) & 3;
      if (mode == 2) return SimdResult::other;
      offset = sext((w >> 12) & 511, 9);
      update = mode != 0;
      post = mode == 1;
    }
  }

  uint64_t& base = rn == 31 ? f.sp : f.x[rn];
  if (rn == 31 && (base & 15)) {
    err = "misaligned SIMD stack pointer";
    return SimdResult::fault;
  }
  const uint64_t indexed = base + offset, address = post ? base : indexed;
  const size_t width = size_t{1} << scale, count = pair ? 2 * width : width;
  uint8_t bytes[32]{};
  if (!mem || !vm::range_in_guest(address, count)) {
    err = "SIMD access outside guest memory";
    return SimdResult::fault;
  }
  if (!load) {
    std::memcpy(bytes, f.v[rt].data(), width);
    if (pair) std::memcpy(bytes + width, f.v[rt2].data(), width);
  }
  if (!mem(ctx, address, bytes, count, !load, err)) return SimdResult::fault;
  if (load) {
    f.v[rt] = {};
    std::memcpy(f.v[rt].data(), bytes, width);
    if (pair) {
      f.v[rt2] = {};
      std::memcpy(f.v[rt2].data(), bytes + width, width);
    }
  }
  if (update) base = indexed;
  return SimdResult::retired;
}

void broadcast(Vector& dst, size_t total, size_t width, uint64_t value) {
  dst = {};
  for (size_t i = 0; i < total; i += width) std::memcpy(dst.data() + i, &value, width);
}

// Expand the architectural FP immediate directly into IEEE encoding.
uint64_t fpimm(unsigned imm, unsigned bytes) {
  unsigned exp = bytes == 2 ? 5 : bytes == 4 ? 8 : 11;
  unsigned frac = bytes * 8 - exp - 1;
  unsigned b = (imm >> 6) & 1;
  unsigned exponent = ((1 - b) << (exp - 1)) | (b ? ((1u << (exp - 3)) - 1) << 2 : 0) |
                      ((imm >> 4) & 3);
  return (uint64_t(imm >> 7) << (bytes * 8 - 1)) | (uint64_t(exponent) << frac) |
         (uint64_t(imm & 15) << (frac - 4));
}

bool modified_immediate(uint32_t w, Vector& dst) {
  const unsigned cmode = (w >> 12) & 15, op = (w >> 29) & 1, total = (w >> 30 & 1) ? 16 : 8;
  const bool half = w & (1u << 11);
  const uint64_t imm = (((w >> 16) & 7) << 5) | ((w >> 5) & 31);
  unsigned width;
  uint64_t value;
  if (half && (cmode != 15 || op)) return false;
  if (cmode == 15) {
    width = half ? 2 : op ? 8 : 4;
    if (width == 8 && total == 8) return false;
    value = fpimm(imm, width);
  } else if (cmode == 14 && op) {
    width = 8;
    value = 0;
    for (unsigned i = 0; i < 8; ++i)
      if ((imm >> i) & 1) value |= uint64_t{255} << (i * 8);
  } else {
    if (op) return false;  // MVNI and BIC are separate instructions.
    width = cmode < 8 || cmode == 12 || cmode == 13 ? 4 : cmode < 12 ? 2 : 1;
    unsigned shift = cmode < 8 ? (cmode / 2) * 8 : cmode < 12 ? ((cmode - 8) / 2) * 8 :
                     cmode < 14 ? (cmode - 11) * 8 : 0;
    value = imm << shift;
    if (cmode == 12 || cmode == 13) value |= (uint64_t{1} << shift) - 1;
    if (cmode < 12 && (cmode & 1)) {
      Vector mask;
      broadcast(mask, total, width, value);
      for (unsigned i = 0; i < total; ++i) dst[i] |= mask[i];
      for (unsigned i = total; i < 16; ++i) dst[i] = 0;
      return true;
    }
  }
  broadcast(dst, total, width, value);
  return true;
}

bool move(uint32_t w, ReturnFrame& f) {
  const unsigned rd = w & 31, rn = (w >> 5) & 31, rm = (w >> 16) & 31;
  auto& dst = f.v[rd];
  const unsigned total = (w & (1u << 30)) ? 16 : 8;
  if ((w & 0x9ff80400u) == 0x0f000400u) return modified_immediate(w, dst);
  if ((w & 0xbfe0fc00u) == 0x0ea01c00u) {
    for (unsigned i = 0; i < total; ++i) dst[i] = f.v[rn][i] | f.v[rm][i];
    for (unsigned i = total; i < 16; ++i) dst[i] = 0;
    return true;
  }
  const auto copy = w & 0xbfe0fc00u;
  const bool scalar = (w & 0xffe0fc00u) == 0x5e000400u;
  if (copy == 0x0e000400u || copy == 0x0e000c00u || scalar) {
    const unsigned imm5 = (w >> 16) & 31;
    if (!(imm5 & 15)) return false;
    const unsigned size = std::countr_zero(imm5), width = 1u << size;
    if (!scalar && width == 8 && total == 8) return false;
    uint64_t value = 0;
    if (copy == 0x0e000c00u) value = rn == 31 ? 0 : f.x[rn];
    else std::memcpy(&value, f.v[rn].data() + (imm5 >> (size + 1)) * width, width);
    broadcast(dst, scalar ? width : total, width, value);
    return true;
  }
  unsigned type = (w >> 22) & 3, width = type == 0 ? 4 : type == 1 ? 8 : 2;
  if ((w & 0xff3ffc00u) == 0x1e204000u && type != 2) {
    uint64_t value = 0;
    std::memcpy(&value, f.v[rn].data(), width);
    broadcast(dst, width, width, value);
    return true;
  }
  if ((w & 0xff201fe0u) == 0x1e201000u && type != 2) {
    broadcast(dst, width, width, fpimm((w >> 13) & 255, width));
    return true;
  }
  if ((w & 0x7f26fc00u) == 0x1e260000u) {
    const bool x = w >> 31, high = type == 2;
    const unsigned rmode = (w >> 19) & 3;
    if (high ? (!x || rmode != 1) : (rmode || (type != 3 && (type == 1) != x))) return false;
    if (high) width = 8;
    if ((w >> 16) & 1) {
      const uint64_t value = rn == 31 ? 0 : f.x[rn];
      if (!high) dst = {};
      std::memcpy(dst.data() + (high ? 8 : 0), &value, width);
    } else if (rd != 31) {
      uint64_t value = 0;
      std::memcpy(&value, f.v[rn].data() + (high ? 8 : 0), width);
      f.x[rd] = value;
    }
    return true;
  }
  return false;
}
}  // namespace

SimdResult step_simd(uint32_t w, ReturnFrame& f, void* ctx, AccessMemory mem, std::string& err) {
  if ((w & 0x3e000000u) == 0x3c000000u || (w & 0x3e000000u) == 0x2c000000u)
    return memory_op(w, f, ctx, mem, err);
  return move(w, f) ? SimdResult::retired : SimdResult::other;
}
}  // namespace idroid::duo
