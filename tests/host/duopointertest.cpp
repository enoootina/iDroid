// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_pointer.h"
#include "duo_guest_pac.h"
#include <cassert>
using namespace idroid::duo;

int main() {
  GuestPac keys;
  assert(keys.initialize());
  ReturnFrame f{};
  CheckedCallStack stack;
  std::string reason;
  constexpr uint64_t start = 0x104001000, target = start + 0x300;
  f.guest_pac = &keys;
  f.guarded_stack = GuardMode::checked;
  f.pac_mode = PacMode::single;
  f.pc = start;
  f.sp = 0x16fff0000;
  auto step = [&](uint32_t word) { return step_pointer(word, f, &stack, reason); };
  for (unsigned k = 0; k < 4; ++k) {
    for (bool zero : {false, true}) {
      auto word = (zero ? 0xdac123e1u : 0xdac10041u) | (k << 10);
      f.x[1] = target;
      f.x[2] = 77;
      assert(step(word) == PointerStep::retired);
      assert(f.x[1] == keys.sign(target, zero ? 0 : 77, GuestPac::Key(k)));
      auto signed_value = f.x[1];
      f.x[1] ^= 1ull << 40;
      auto pc = f.pc;
      assert(step(word | 0x1000) == PointerStep::fault);
      assert(f.pc == pc && f.x[1] == (signed_value ^ (1ull << 40)));
      f.x[1] = signed_value;
      assert(step(word | 0x1000) == PointerStep::retired && f.x[1] == target);
      f.x[1] = signed_value;
      assert(step(k < 2 ? 0xdac143e1 : 0xdac147e1) == PointerStep::retired && f.x[1] == target);
    }
  }
  f.x[9] = 91;
  f.x[16] = target;
  assert(step(0xdac10130) == PointerStep::retired && f.x[16] == keys.sign(target, 91, GuestPac::IA));
  assert(step(0x9adf3041) == PointerStep::retired && f.x[1] == keys.generic(f.x[2], f.sp));
  for (unsigned k : {0u, 1u}) {
    f.x[30] = target;
    assert(step(0xd503233fu | (k << 6)) == PointerStep::retired);
    auto signed_lr = f.x[30];
    assert(step(0xd50323bfu | (k << 6)) == PointerStep::retired && f.x[30] == target);
    f.x[30] = signed_lr;
    assert(step(0xd50320ff) == PointerStep::retired && f.x[30] == target);
    for (bool link : {false, true}) for (bool zero : {false, true}) {
      f.x[2] = 55;
      f.x[1] = keys.sign(target, zero ? 0 : 55, GuestPac::Key(k));
      auto word = (zero ? 0xd61f083fu : 0xd71f0822u) | (k << 10) | (uint32_t(link) << 21);
      auto pc = f.pc, lr = f.x[30];
      f.x[1] ^= 1ull << 40;
      assert(step(word) == PointerStep::fault && f.pc == pc && f.x[30] == lr && !stack.depth());
      f.x[1] ^= 1ull << 40;
      assert(step(word) == PointerStep::retired && f.pc == target);
      assert(f.btype == (link ? 2 : 3));
      if (link) {
        assert(f.x[30] == pc + 4 && stack.depth() == 1);
        f.x[30] = keys.sign(f.x[30], f.sp, GuestPac::Key(k));
        assert(step(0xd65f0bffu | (k << 10)) == PointerStep::returned && f.pc == pc + 4 && !stack.depth());
      }
    }
  }
  assert(!valid_indirect_landing(3, 0xd503245f) && valid_indirect_landing(2, 0xd503245f));
  for (unsigned rn : {1u, 16u, 17u, 30u}) for (bool link : {false, true}) {
    f.x[rn] = target;
    auto pc = f.pc;
    assert(step(0xd61f0000u | (rn << 5) | (uint32_t(link) << 21)) == PointerStep::retired);
    assert(f.pc == target && f.btype == (link ? 2 : rn == 16 || rn == 17 ? 1 : 3));
    if (link) assert(f.x[30] == pc + 4 && stack.check_and_pop(pc + 4));
  }
  for (unsigned btype : {1u, 2u, 3u}) {
    assert(valid_indirect_landing(btype, 0xd503245f) == (btype != 3));
    assert(valid_indirect_landing(btype, 0xd503249f) == (btype != 2));
    assert(valid_indirect_landing(btype, 0xd50324df));
    assert(!valid_indirect_landing(btype, 0xa9402428));
  }
  assert(step(0xdac12041) == PointerStep::other);
}
