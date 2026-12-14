// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/auth_trace.h"
#include "../../kernel/auth_lookup.h"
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
namespace auth_lookup = idroid::auth_lookup;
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
  check(role_for_path("/usr/sbin/bluetoothd") && !strcmp(role_for_path("/usr/sbin/bluetoothd"),"bluetoothd"),"bluetooth-system-role");
  const char* adid = role_for_path("/System/Library/PrivateFrameworks/Example.framework/Support/adid");
  check(adid && !strcmp(adid,"adid"),"adid-system-role");
  check(!role_for_path("/var/containers/Bundle/Application/123/adid"),"adid-excludes-app");
  const char request[] = "DO_NOT_EXPORT@example.com\0com.apple.ak.auth.xpc";
  auto d = dependency(request,sizeof request);
  check(d && !strcmp(d,"authkit"),"fixed-dependency");
  check(!dependency("DO_NOT_EXPORT@example.com",25),"no-freeform");
  for (const char* role : {"transparencyd", "familycircled", "networkserviceproxy", "amsengagementd"}) {
    std::string path=std::string("/usr/libexec/")+role;
    auto found=role_for_path(path);
    check(found && !strcmp(found,role),"extra-service-role");
  }
  const char proxy_service[]="com.apple.networkserviceproxy.fetch-token";
  auto extra=dependency(proxy_service,sizeof proxy_service);
  check(extra && !strcmp(extra,"networkproxy"),"proxy-dependency");
  const char kv_service[]="com.apple.kvsd";
  check(dependency(kv_service,sizeof kv_service) && !strcmp(dependency(kv_service,sizeof kv_service),"kv-sync"),"kv-sync-dependency");
  std::string large(4096,'x');
  large += "com.apple.cdp";
  check(!dependency(large.data(),large.size()),"bounded-input");
  check(auth_lookup::lookup_id(1073742031u),"bootstrap-lookup-routine207");
  check(auth_lookup::lookup_id(1073742628u),"xpc-lookup-routine804");
  check(!auth_lookup::lookup_id(1073742030u) &&
        !auth_lookup::lookup_id(1073742629u) &&
        !auth_lookup::lookup_id(1200u),"lookup-excludes-other-routines");
  // Synthetic little-endian XPC fixtures; no real authentication payloads.
  auth_lookup::catalog = {{"com.apple.ak.auth.xpc",true},{"com.apple.cdp.daemon",false}};
  std::string wire;
  auto put32 = [&](uint32_t v) { wire.append(reinterpret_cast<const char*>(&v),4); };
  put32(0x42133742); put32(5); put32(0xf000); put32(44); put32(1);
  wire.append("name\0\0\0\0",8); put32(0x9000); put32(22);
  wire.append("com.apple.ak.auth.xpc",22);
  wire.append(2,'\0');
  auto service=auth_lookup::match(wire.data(),wire.size());
  check(service && service->configured && service->name=="com.apple.ak.auth.xpc","lookup-static-name");
  check(!auth_lookup::match(wire.data(),wire.size()-3),"lookup-truncated");
  auto name_index=wire.size()-24+10;
  char saved=wire[name_index]; wire[name_index]='z';
  check(!auth_lookup::match(wire.data(),wire.size()),"lookup-unknown-name");
  wire[name_index]=saved;
  wire[0]=0;
  check(!auth_lookup::match(wire.data(),wire.size()),"lookup-no-magic");
  bool ambiguous = false;
  check(auth_lookup::catalog_token(wire.data(),wire.size(),ambiguous)==service &&
        !ambiguous,"lookup-token-format-independent");
  const char partial[] = "com.apple.ak.auth.xpc.extra";
  check(!auth_lookup::catalog_token(partial,sizeof partial,ambiguous),"lookup-token-no-prefix");
  const char embedded[] = "xcom.apple.ak.auth.xpc";
  check(!auth_lookup::catalog_token(embedded,sizeof embedded,ambiguous),"lookup-token-left-boundary");
  const char missing[] = "com.apple.ak.auth.xpc";
  check(!auth_lookup::catalog_token(missing,sizeof missing-1,ambiguous),"lookup-token-needs-terminator");
  const char multiple[] = "com.apple.ak.auth.xpc\0com.apple.cdp.daemon";
  check(!auth_lookup::catalog_token(multiple,sizeof multiple,ambiguous)&&ambiguous,
        "lookup-token-ambiguous");
  ambiguous=false;
  const char repeated[] = "com.apple.ak.auth.xpc\0com.apple.ak.auth.xpc";
  check(auth_lookup::catalog_token(repeated,sizeof repeated,ambiguous)==service &&
        !ambiguous,"lookup-token-repeat");
  const char secret[] = "DO_NOT_EXPORT@example.com";
  check(!auth_lookup::catalog_token(secret,sizeof secret,ambiguous),"lookup-token-not-personal");
  wire.clear(); put32(0x42133742); put32(5); put32(0xf000); put32(24); put32(1);
  wire.append("error\0\0\0",8); put32(0x3000); put32(3); put32(0);
  int64_t err=-1;
  check(auth_lookup::error(wire.data(),wire.size(),err)&&err==3,"lookup-numeric-error");
  check(!auth_lookup::error(wire.data(),wire.size()-1,err),"lookup-error-truncated");
  start("/usr/libexec/akd",10);
  int before=logs;
  auth_lookup::request(1073742031u,7,service,true);
  check(logs==before+1 && auth_lookup::pending.request==1073742031u &&
        auth_lookup::pending.service==service,"lookup207-request");
  before=logs;
  auth_lookup::response(1,8,536870912u,nullptr,0,1);
  check(logs==before && auth_lookup::pending.reply==7,"lookup207-wrong-reply-port");
  auth_lookup::response(1,7,536870912u,nullptr,0,1);
  check(logs==before+1 && auth_lookup::previous.service==service &&
        auth_lookup::pending.reply==0,"lookup207-correlated-reply");
  before=logs;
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
