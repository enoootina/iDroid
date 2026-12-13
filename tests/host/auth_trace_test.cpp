// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/auth_trace.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>

static int failures, logs;
namespace idroid {
void logf(const char* format, ...) {
  char line[512]{};
  va_list a;
  va_start(a, format);
  vsnprintf(line, sizeof line, format, a);
  va_end(a);
  ++logs;
  if (strstr(line, "DO_NOT_EXPORT") || strstr(line, "@example.com")) ++failures;
}
}
using namespace idroid::auth_trace;
static void check(bool pass, const char* name) {
  std::printf("NETFIX_AUTH_TRACE_TEST %s %s\n", name, pass?"PASS":"FAIL");
  if (!pass) ++failures;
}
int main() {
  check(role_for_path("/usr/libexec/akd") &&
        !strcmp(role_for_path("/usr/libexec/akd"),"akd"),"system-role");
  check(!role_for_path("/var/containers/Bundle/Application/123/akd") &&
        !role_for_path("/usr/libexec/akd-helper"),"exact-role");
  check(!role_for_path("/usr/libexec/unrelated"),"unknown-role");
  const char request[] = "DO_NOT_EXPORT@example.com\0com.apple.ak.auth.xpc";
  auto d = dependency(request,sizeof request);
  check(d && !strcmp(d,"authkit"),"fixed-dependency");
  check(!dependency("DO_NOT_EXPORT@example.com",25),"no-freeform");
  std::string large(4096,'x');
  large += "com.apple.cdp";
  check(!dependency(large.data(),large.size()),"bounded-input");
  start("/usr/libexec/akd",10);
  int before=logs;
  for(unsigned i=0;i<kLimit+20;++i) event(Stage::Connect,98,36,4);
  check(logs-before==int(kLimit),"bounded-per-stage");
  before=logs;
  event(Stage::Bootstrap,404,0,1,d);
  check(logs==before+1,"independent-stages");
  start("/usr/libexec/unrelated",11);
  before=logs;
  event(Stage::Connect,98,0,4);
  check(logs==before,"unrelated-silent");
  std::printf("NETFIX_AUTH_TRACE_TEST_RESULT %s\n",failures?"FAIL":"PASS");
  return failures?1:0;
}
