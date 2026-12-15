// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/auth_trace.h"
#include "../../kernel/auth_origin.h"
#include "../../kernel/auth_lookup.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

static int failures, logs;
static std::string last_line;
namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* format, ...) {
  char line[512]{};
  va_list a;
  va_start(a, format);
  vsnprintf(line, sizeof line, format, a);
  va_end(a);
  ++logs;
  last_line=line;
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
  for (const char* role : {"ctkd", "coreauthd", "mobileactivationd", "imagent"}) {
    std::string path=std::string("/usr/libexec/")+role;
    auto found=role_for_path(path);
    check(found && !strcmp(found,role),"key-service-role");
    path=std::string("/var/containers/Bundle/Application/123/")+role;
    check(!role_for_path(path),"key-service-excludes-app");
  }
  {
    namespace origin = idroid::auth_origin;
    using origin::Channel;
    start("/usr/libexec/adid", 42);
    int prior = logs;
    origin::observe("ADIProvisioningStart succeeded", Channel::Write);
    check(logs == prior, "origin-default-off");
    idroid::g_log_mask = static_cast<uint32_t>(idroid::Log::kAuthOrigin);
    origin::observe("ADIProvisioningStart succeeded DO_NOT_EXPORT@example.com", Channel::Write);
    check(logs == prior+1 && last_line.starts_with("NETFIX AUTH_ORIGIN role=adid pid=42 tid=") &&
          last_line.ends_with("channel=write event=start capped=0"), "origin-fixed-start-summary");
    prior = logs;
    origin::observe("SecKeyCreateRandomKey -262761 -26276X --26275\n-26276", Channel::Other);
    origin::observe("xxADIProvisioningStart succeeded", Channel::Write);
    check(logs == prior, "origin-exact-code-and-line");
    origin::VectorPreview v;
    constexpr std::string_view a = "SecKeyCreateRan", b = "domKey failed -26276 DO_NOT_EXPORT";
    v.append(a.data(), a.size(), false);
    v.append(b.data(), b.size(), false);
    v.finish();
    check(logs == prior+1 && last_line.ends_with("channel=writev event=key_context capped=0"),
          "origin-split-vector-once");
    origin::VectorPreview gap;
    gap.append(a.data(), a.size(), true);
    gap.append(b.data(), b.size(), false);
    gap.finish();
    check(logs == prior+1, "origin-no-join-over-gap");
    prior = logs;
    errno = EAGAIN;
    origin::observe("ADIProvisioningEnd failed -43004 DO_NOT_EXPORT", Channel::Fallback);
    check(errno == EAGAIN && logs == prior+1 && last_line.ends_with("event=end_fail capped=0"),
          "origin-end-error-and-errno");
    origin::observe("ADIProvisioningEnd failed -430045", Channel::Writev);
    check(logs == prior+2 && last_line.ends_with("event=end_other capped=0"), "origin-end-other");
    origin::observe("ADIProvisioningEnd succeeded", Channel::Writev);
    check(logs == prior+3 && last_line.ends_with("event=end_ok capped=0"), "origin-end-ok");
    prior = logs;
    origin::empty_match("AppleCredentialManager-extra", Channel::Match);
    origin::empty_match("com_apple_driver_FairPlayIOKit", Channel::Match);
    check(logs == prior+1 && last_line.ends_with("channel=match event=service_absent capped=0"),
          "origin-service-class-match");
    prior = logs;
    origin::observe("ADIProvisioningStart succeeded\nADIProvisioningEnd -43004", Channel::Write, true);
    check(logs == prior+2 && last_line.ends_with("event=incomplete capped=0"), "origin-cut-end-not-counted");
    origin::observe("unrelated line", Channel::Other, true);
    check(logs == prior+2, "origin-ignore-unrelated-truncation");
    origin::observe("Failed to create reference key: DO_NOT_EXPORT", Channel::Writev, true);
    check(logs == prior+3 && last_line.ends_with("event=ref_prefix capped=0"), "origin-complete-phrase-cut-tail");
    origin::observe("Failed to create reference key", Channel::Writev, true);
    check(logs == prior+4 && last_line.ends_with("event=incomplete capped=0"), "origin-phrase-needs-delimiter");
    origin::observe("Failed to create reference key: ADIProvisioningEnd -43004", Channel::Writev, true);
    check(logs == prior+5 && last_line.ends_with("event=incomplete capped=0"), "origin-cut-boundary-wins");
    origin::observe("Failed to create reference key: SecKeyCreateRandomKey -26276", Channel::Writev, true);
    check(logs == prior+6 && last_line.ends_with("event=incomplete capped=0"), "origin-cut-number-wins");
    start("/usr/libexec/securityd", 43);
    prior = logs;
    origin::observe("SecKeyCreateRandomKey -26276", Channel::Writev);
    check(logs == prior, "origin-role-limit");
    idroid::g_log_mask = 0;
  }
  const char hsa_service[]="com.apple.hsa-authentication-server";
  check(dependency(hsa_service,sizeof hsa_service) &&
        !strcmp(dependency(hsa_service,sizeof hsa_service),"hsa"),"verification-service-dependency");
  const char token_service[]="com.apple.ctkd.token-client";
  check(dependency(token_service,sizeof token_service) &&
        !strcmp(dependency(token_service,sizeof token_service),"cryptotoken"),"token-client-dependency");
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
  // Use explicit monotonic timestamps: the test must not sleep or become
  // flaky if CI happens to straddle a rate-limit window.
  constexpr uint64_t began=2*kWindowMs;
  before=logs;
  for(unsigned i=0;i<kLimit+20;++i) event_at(began,Stage::Connect,98,36,4);
  check(logs-before==int(kLimit) && last_line.ends_with("capped=1"),"bounded-per-stage");
  before=logs;
  event_at(began+kWindowMs-1,Stage::Connect,98,36,4);
  check(logs==before,"full-window-stays-bounded");
  event_at(began+kWindowMs,Stage::Connect,98,36,4);
  check(logs==before+1 && last_line.ends_with("capped=0"),"later-attempt-visible");
  before=logs;
  for(unsigned i=0;i<kLimit+20;++i) event_at(began,Stage::IpcProbe,0,0x10004004u);
  check(logs-before==int(kLimit) && last_line.find("stage=ipc-probe ")!=std::string::npos,
        "queued-size-probes-bounded");
  before=logs;
  event_at(began,Stage::IpcError,1200,0x10000003u);
  check(logs==before+1 && last_line.find("stage=ipc-error ")!=std::string::npos,
        "size-probes-preserve-failure-budget");
  before=logs;
  event_at(began,Stage::Bootstrap,404,0,1,d);
  check(logs==before+1,"independent-stages");
  WindowBudget delayed;
  check(delayed.take(began,2)==1 && delayed.take(began+1,2)==2 &&
        !delayed.take(began+kWindowMs-1,2),"window-exact-limit");
  check(delayed.take(began+kWindowMs,2)==1 && delayed.take(began,2)==2 &&
        !delayed.take(began+kWindowMs,2),"stale-sample-cannot-refill");
  check(!delayed.take(0,2) && !delayed.take(0,2),"failed-clock-cannot-refill");
  delayed.reset();
  check(delayed.take(began,2)==1,"new-process-budget");
  WindowBudget concurrent;
  for(unsigned window=0;window<2;++window) {
    std::atomic<unsigned> admitted{0};
    std::vector<std::thread> writers;
    for(unsigned t=0;t<8;++t) writers.emplace_back([&] {
      for(unsigned i=0;i<kLimit;++i)
        if(concurrent.take(began+window*kWindowMs,kLimit))
          admitted.fetch_add(1,std::memory_order_relaxed);
    });
    for(auto& writer:writers) writer.join();
    check(admitted==kLimit,window?"concurrent-window-renewal":"concurrent-window-limit");
  }
  start("/usr/libexec/adid", 42);
  idroid::g_log_mask = 0;
  before = logs;
  named_semaphore(true);
  check(logs == before, "sem-default-off");
  idroid::g_log_mask = static_cast<uint32_t>(idroid::Log::kAuthStorage);
  named_semaphore(true);
  named_semaphore(true);
  check(logs == before + 1 && last_line == "NETFIX AUTH_SEM role=adid op=post", "sem-post-once");
  named_semaphore(false);
  named_semaphore(false);
  check(logs == before + 2 && last_line == "NETFIX AUTH_SEM role=adid op=wait", "sem-wait-once");
  start("/usr/libexec/akd", 43);
  before = logs;
  named_semaphore(true);
  check(logs == before + 1 && last_line == "NETFIX AUTH_SEM role=akd op=post", "sem-new-process");
  start("/usr/libexec/securityd", 44);
  before = logs;
  named_semaphore(true);
  check(logs == before, "sem-excludes-other-roles");
  idroid::g_log_mask = 0;
  start("/usr/libexec/unrelated",11);
  before=logs;
  event(Stage::Connect,98,0,4);
  check(logs==before,"unrelated-silent");
  std::printf("NETFIX_AUTH_TRACE_TEST_RESULT %s\n",failures?"FAIL":"PASS");
  return failures?1:0;
}
