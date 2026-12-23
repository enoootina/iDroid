// SPDX-License-Identifier: GPL-3.0-or-later
#include "orbit_trace.h"
#include <cassert>
#include <cstdio>
#include <string>
namespace idroid {
static std::string output;
void logf(const char* fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  output += line;
  errno = EINVAL;
}
}
int main() {
  using namespace idroid;
  using namespace idroid::orbit_trace;
  program("akd");
  assert(output.empty());
  enabled = true;
  program("akd-secret");
  emit(Connect4, 1);
  assert(output.empty());
  errno = EBUSY;
  program("akd");
  int32_t rc = 0;
  { Method m{AKS, 11, rc}; rc = -5; }
  assert(errno == EBUSY);
  assert(output.find("role=akd stage=aks method=11 rc=-5") != std::string::npos);
  output.clear();
  for (int i=0; i<500; ++i) emit(Connect6, 0);
  assert(!output.empty() && output.size() <= 16*128);
  emit(Connect6, 51);
  assert(output.find("rc=51") != std::string::npos);
  output.clear();
  program("unrelated");
  emit(ACM, -1);
  assert(output.empty());
}
