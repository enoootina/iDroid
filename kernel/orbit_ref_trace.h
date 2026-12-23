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
// Shape only, never inspect ACL values or infer a cryptographic algorithm.
// 0 absent, 1 empty, 2 dictionary without ACL, 3 ACL dictionary, 4 unknown.
inline unsigned request_profile(aks::DerView request) {
  aks::DerView ed{}, dict{}, acl{};
  if (!aks::find_external_data(request, ed)) return 4;
  if (!ed.data) return 0;
  dict = ed;
  if (ed.len && ed.data[0] == aks::kTagOctet) {
    if (!aks::read_exact_tlv(ed, aks::kTagOctet, dict)) return 4;
    if (!dict.len) return 1;
  }
  if (!aks::dict_validate(dict)) return 4;
  if (!aks::dict_find(dict, "acl", acl)) return 2;
  return aks::dict_validate(acl) ? 3 : 4;
}
inline Event unsupported_family(aks::DerView request) {
  aks::DerView op{}, name{};
  if (!aks::dict_find(request, "o", op) || !aks::read_exact_tlv(op, aks::kTagUtf8, name))
    return RefOther;
  const bool create = aks::str_eq(name, "oc");
  const bool combined = aks::str_eq(name, "ocwe") || aks::str_eq(name, "ocww");
  if (create || combined) {
    if (type_bucket(request) == 4) {
      if (role && !strcmp(role, "ctkd")) kt4_failures.fetch_add(1, std::memory_order_relaxed);
      emit(RefProfile, aks::kReturnUnsupported, request_profile(request));
    }
    return create ? RefCreate : RefCombined;
  }
  if (aks::str_eq(name, "oe") || aks::str_eq(name, "ow") || aks::str_eq(name, "od") ||
      aks::str_eq(name, "ouw") || aks::str_eq(name, "odel")) return RefBlob;
  return RefOther;
}
}  // namespace idroid::orbit_trace
