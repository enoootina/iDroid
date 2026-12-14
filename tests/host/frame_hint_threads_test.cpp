// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../gpu/host/frame_hint.hpp"
#include <cassert>
int main() {
  std::vector<int32_t> tids;
  for (int i = 1; i <= 80; ++i) tids.push_back(i);
  auto selected = frame_hint_threads(tids, 77);
  assert(selected.size() == 32);
  assert(std::is_sorted(selected.begin(), selected.end()));
  assert(std::binary_search(selected.begin(), selected.end(), 77));
  assert(frame_hint_threads({4, -1, 0, 4, 3}, 4) == (std::vector<int32_t>{3, 4}));
  assert(frame_hint_threads({}, 99) == (std::vector<int32_t>{99}));
}
