// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "duo_dispatch.h"

namespace idroid::duo {
enum class PointerStep { other, retired, returned, fault };
PointerStep step_pointer(uint32_t w, ReturnFrame& f, CheckedCallStack* stack, std::string& reason);
bool valid_indirect_landing(unsigned btype, uint32_t word);
}
