// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_pointer.h"
#include "duo_guest_pac.h"
#include "vm.h"

namespace idroid::duo {
namespace {
uint64_t reg(const ReturnFrame& f, unsigned n) { return n == 31 ? 0 : f.x[n]; }
uint64_t modifier(const ReturnFrame& f, unsigned n) { return n == 31 ? f.sp : f.x[n]; }
uint64_t two_modifiers(uint64_t first, uint64_t second) {
  return uint32_t(first >> 4) | (uint64_t(uint32_t(second >> 5)) << 32);
}
PointerStep fault(std::string& reason, const char* text) {
  reason = text;
  return PointerStep::fault;
}
}

bool valid_indirect_landing(unsigned type, uint32_t w) {
  // Conservatively require a compatible landing pad for indirect transfers.
  if (!type) return true;
  if (type > 3) return false;
  if (w == 0xd50324df) return true;  // BTI jc
  if (w == 0xd503249f) return type != 2;  // BTI j
  if (w == 0xd503245f || w == 0xd503233f || w == 0xd503237f ||
      w == 0xdac1a3fe || w == 0xdac1a7fe) return type != 3;
  return false;
}

PointerStep step_pointer(uint32_t w, ReturnFrame& f, CheckedCallStack* stack, std::string& reason) {
  const GuestPac* keys = f.guest_pac;
  if (!keys || !keys->ready()) return PointerStep::other;
  const unsigned rd = w & 31, rn = (w >> 5) & 31;
  uint64_t value = reg(f, rd), mod = modifier(f, rn);
  unsigned dest = rd;
  bool authenticate = false;
  GuestPac::Key key = GuestPac::IA;
  if ((w & 0xffffc000) == 0xdac10000) {
    const unsigned op = (w >> 10) & 15;
    if ((op & 8) && rn != 31) return PointerStep::other;
    key = static_cast<GuestPac::Key>(op & 3);
    authenticate = op & 4;
    if (op & 8) mod = 0;
  } else if ((w & 0xfffffbe0) == 0xdac143e0 || w == 0xd50320ff) {
    dest = w == 0xd50320ff ? 30 : rd;
    if (dest != 31) f.x[dest] = GuestPac::strip(f.x[dest]);
    f.pc += 4;
    return PointerStep::retired;
  } else if ((w & 0xffe0fc00) == 0x9ac03000) {
    if (rd != 31) f.x[rd] = keys->generic(reg(f, rn), modifier(f, (w >> 16) & 31));
    f.pc += 4;
    return PointerStep::retired;
  } else if ((w & 0xffffff1f) == 0xd503231f || (w & 0xffffff3f) == 0xd503211f) {
    const bool pair = (w & 0x200) == 0;
    const bool sp = !pair && (w & 32);
    key = w & 64 ? GuestPac::IB : GuestPac::IA;
    authenticate = w & 128;
    dest = pair ? 17 : 30;
    value = f.x[dest];
    mod = pair ? f.x[16] : sp ? f.sp : 0;
    if (pair || sp) {
      if (f.pac_mode == PacMode::unknown) return fault(reason, "unknown guest PACM for hint");
      if (f.pac_mode == PacMode::dual) mod = two_modifiers(mod, pair ? f.x[15] : authenticate ? f.x[16] : f.pc);
    }
  } else if ((w & 0xffdffc1fu) == 0xd61f0000u || (w & 0xfedff800) == 0xd61f0800 || (w & 0xfffffbff) == 0xd65f0bff) {
    const bool plain = (w & 0xffdffc1fu) == 0xd61f0000u; // BR or BLR
    const bool ret = (w & 0xfffffbff) == 0xd65f0bff;
    const bool link = !ret && (w & (1u << 21));
    const bool zero = !(w & (1u << 24));
    if (!plain && !ret && zero && rd != 31) return PointerStep::other;
    if (ret && f.pac_mode == PacMode::unknown) return fault(reason, "unknown guest PACM for return");
    value = ret ? f.x[30] : reg(f, rn);
    mod = ret ? f.sp : zero ? 0 : modifier(f, rd);
    if (ret && f.pac_mode == PacMode::dual) mod = two_modifiers(mod, f.x[16]);
    key = w & 1024 ? GuestPac::IB : GuestPac::IA;
    uint64_t target = value;
    if (!plain && !keys->auth(value, mod, key, target)) return fault(reason, "branch pointer authentication fault");
    if ((target & 3) || !vm::range_in_guest(target, 4)) return fault(reason, "invalid indirect target");
    if ((ret || link) && !guard_configured(f.guarded_stack, stack)) return fault(reason, "guarded stack unavailable");
    if (ret && stack && !stack->check_and_pop(target)) return fault(reason, "guarded return record mismatch");
    if (link) {
      if (stack && !stack->push(f.pc + 4)) return fault(reason, "guarded call stack full");
      f.x[30] = f.pc + 4;
    }
    f.btype = ret ? 0 : link ? 2 : (rn == 16 || rn == 17) ? 1 : 3;
    f.pc = target;
    return ret ? PointerStep::returned : PointerStep::retired;
  } else if ((w & 0xffffff3f) == 0xd503241f) {  // BTI/BTI c/j/jc
    f.btype = 0;
    f.pc += 4;
    return PointerStep::retired;
  } else {
    return PointerStep::other;
  }
  uint64_t result;
  if (authenticate) {
    if (!keys->auth(value, mod, key, result)) return fault(reason, "pointer authentication fault");
  } else {
    result = keys->sign(value, mod, key);
  }
  if (dest != 31) f.x[dest] = result;
  f.btype = 0;
  f.pc += 4;
  return PointerStep::retired;
}
}
