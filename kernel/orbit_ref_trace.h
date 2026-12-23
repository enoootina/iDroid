// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "aks.h"
#include "orbit_trace.h"

namespace idroid::orbit_trace {
// Called only after a validated synchronous selector 43 returned Unsupported.
// Classify only the already decoded operation family. No logging of keys,
// request text, or private/unrecognized operation names.
// The non-secret type discriminator is the only integer read. Never
// export arbitrary guest values or the key class, key id, ACL or data.
inline unsigned type_bucket(aks::DerView request) {
  aks::DerView kt{};
  int64_t type = 0;
  if (!aks::dict_find(request, "kt", kt) || !aks::read_int(kt, type)) return 257;
  return type >= 0 && type <= 255 ? static_cast<unsigned>(type) : 256;
}
inline Event unsupported_family(aks::DerView request) {
  aks::DerView op{}, name{};
  if (!aks::dict_find(request, "o", op) || !aks::read_exact_tlv(op, aks::kTagUtf8, name))
    return RefOther;
  if (aks::str_eq(name, "oc")) return RefCreate;
  if (aks::str_eq(name, "ocwe") || aks::str_eq(name, "ocww")) return RefCombined;
  if (aks::str_eq(name, "oe") || aks::str_eq(name, "ow") || aks::str_eq(name, "od") ||
      aks::str_eq(name, "ouw") || aks::str_eq(name, "odel")) return RefBlob;
  return RefOther;
}
}  // namespace idroid::orbit_trace
