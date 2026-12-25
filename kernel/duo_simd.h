// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "duo_dispatch.h"

namespace idroid::duo {
enum class SimdResult { other, retired, fault };
// On retirement the caller advances PC. Faults leave registers unchanged.
SimdResult step_simd(uint32_t word, ReturnFrame& frame, void* context, AccessMemory mem,
                     std::string& error);
}
