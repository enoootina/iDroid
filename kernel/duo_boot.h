// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "loader.h"

namespace idroid::duo {

// One verified set of backing files per exec, never used by the native mapper.
void reset_boot();
#ifdef IDROID_DUO_SYSTEM_ROOT
int boot_system_volume(int volume, int archive);
#endif
void prepare_boot_cache(const char* guest_dir, loader::SharedCache& metadata);
int open_boot_image(const char* guest_path, uint32_t filetype, loader::Image& result,
                    uint64_t stack_guard, bool initial_kernel_exec);
[[noreturn]] void enter_bootstrap(uint64_t entry_pc, uint64_t sp, uint64_t stack_lo, uint64_t stack_hi);

}  // namespace idroid::duo
