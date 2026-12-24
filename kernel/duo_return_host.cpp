// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_pauth.h"

#include <asm/hwcap.h>
#include <cstdint>
#include <sys/auxv.h>

namespace idroid::duo {

// Test Linux's sanitized CPU registers, which cover every CPU to which the
// scheduler can migrate this thread. Restrict this backend to QARMA5 with
// FPACCOMBINE, the level available to the Fold 7 app. Reject unknown levels.
bool return_keys_available() {
  const unsigned long caps = getauxval(AT_HWCAP);
  if (!(caps & HWCAP_CPUID) || !address_keys_enabled((caps & HWCAP_PACA) != 0)) return false;
  uint64_t isar1, isar2;
  asm volatile("mrs %0, ID_AA64ISAR1_EL1" : "=r"(isar1));
  asm volatile("mrs %0, S3_0_C0_C6_2" : "=r"(isar2));  // ID_AA64ISAR2_EL1
  return ((isar1 >> 4) & 0xff) == 5 && ((isar2 >> 12) & 0xf) == 0;
}
}  // namespace idroid::duo
