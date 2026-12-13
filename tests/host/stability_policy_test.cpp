// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/memory_pressure_policy.h"
#include <cassert>
#include <cstdio>

int main() {
  using namespace idroid::memory_pressure;
  assert(extension_victim("/Applications/Weather.app/PlugIns/WeatherWidget.appex/WeatherWidget", false));
  assert(extension_victim("/Applications/MobileNotes.app/PlugIns/com.apple.mobilenotes.WidgetExtension.appex/Widget", false));
  assert(!extension_victim("/System/Library/ExtensionKit/Extensions/WebContentExtension.appex/com.apple.WebKit.WebContent", false));
  assert(!extension_victim("/System/Library/ExtensionKit/Extensions/NetworkingExtension.appex/com.apple.WebKit.Networking", false));
  assert(!extension_victim("/System/Library/ExtensionKit/Extensions/GPUExtension.appex/com.apple.WebKit.GPU", false));
  assert(!extension_victim("/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex/MercuryPosterExtension", false));
  assert(!extension_victim("/System/Library/PrivateFrameworks/AuthKitUI.framework/PlugIns/AKAppSSOExtension.appex/AKAppSSOExtension", false));
  assert(!extension_victim("/Applications/Widget.app/Widget", true));
  assert(extension_victim("/System/Library/ExtensionKit/Extensions/WebContentExtension.appex/com.apple.WebKit.WebContent", true));
  assert(budget(false) == 2 && budget(true) == 16);
  std::puts("stability_policy PASS");
}
