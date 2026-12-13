// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string_view>

namespace idroid::memory_pressure {
// An .appex is not necessarily a disposable background widget: WebContent,
// Networking, GPU and interactive UI extensions may be actively in use.
// Below the emergency threshold, restrict shedding to recognizable widgets.
// Preserve the existing emergency protection of the whole Android process.
inline bool extension_victim(std::string_view path, bool severe) {
  const size_t end = path.find(".appex/");
  if (end == std::string_view::npos) return false;
  if (severe) return true;
  const size_t slash = path.rfind('/', end);
  const auto name = path.substr(slash == std::string_view::npos ? 0 : slash + 1,
                                end - (slash == std::string_view::npos ? 0 : slash + 1));
  return name.find("Widget") != std::string_view::npos ||
         name.find("widget") != std::string_view::npos;
}
inline constexpr int budget(bool severe) { return severe ? 16 : 2; }
}
