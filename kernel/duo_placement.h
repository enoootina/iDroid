// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace idroid::duo {
// Reserve one non-executable range below the initial stack. Zero means failure.
uint64_t reserve_image_span(uint64_t minimum, uint64_t end, bool dylinker, bool pie,
                            uint64_t stack_guard);
}  // namespace idroid::duo
