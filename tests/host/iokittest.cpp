// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of IOKit's registry and property tables (kernel/iokit.cpp): a registry made
// from a small tree answers the registry MIG routines as XNU's IOUserClient does.
//   scripts/test-host.sh
#include <pthread.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "../../kernel/battery.h"
#include "../../kernel/acm_audit.h"
#include "../../kernel/commpage.h"
#include "../../kernel/gpu.h"
#include "../../kernel/hostlink.h"
#include "../../kernel/identity.h"
#include "../../kernel/iokit.h"
#include "../../kernel/ipc.h"
#include "../../kernel/iosurface.h"
#include "../../kernel/mig.h"
#include "../../kernel/log.h"
#include "../../kernel/path.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

// The rest of the kernel is not part of this unit: the host hooks iokit.cpp links against
// are stubbed here; the shared arena and its lock are the real ones (kernel/shm.cpp), and
// so is path resolution (kernel/path.cpp), which finds the registry.
namespace idroid {

int create_host_thread(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*) { return 0; }

namespace vm {
int map_anon(uint64_t*, uint64_t, uint64_t, uint32_t, int) { return 1; }
int deallocate(uint64_t, uint64_t) { return 0; }
}  // namespace vm

namespace identity {
unsigned display_scale() { return 2; }
const Identity& get() {
  static Identity i;
  return i;
}
}  // namespace identity

namespace commpage {
uint64_t absolute_time() { return 0; }
}  // namespace commpage

namespace gpu {
bool present() { return false; }
bool kept_from_here() { return false; }
int32_t open(uint32_t) { return 0; }
void close(uint32_t) {}
int32_t method(uint32_t, uint32_t, const std::vector<uint64_t>&, const std::string&, uint64_t,
               std::vector<uint64_t>&, std::vector<uint8_t>&) { return 0; }
uint64_t event_port_open() { return 0; }
int32_t event_method(uint64_t, uint32_t, const std::vector<uint64_t>&, std::vector<uint64_t>&) { return 0; }
bool event_wait(uint64_t, uint64_t, uint32_t) { return true; }
void event_signal(uint64_t, uint64_t) {}
bool present_surface(uint32_t, bool*, uint64_t, uint64_t) { return false; }
}  // namespace gpu

namespace hostlink {
int g_refresh_hz = 60;
void start() {}
void set_input_sink(InputSink) {}
void power(bool) {}
void sensor_interval(Sensor, uint32_t) {}
void set_scanout(bool (*)(Picture*), void (*)()) {}
void changed(bool) {}
}  // namespace hostlink

namespace battery {
bool current(Report*, int64_t*) { return false; }
uint64_t add_interest(uint32_t, const uint64_t[8], uint64_t) { return 0; }
}  // namespace battery

namespace iosurface {
bool hold(uint32_t, Props*, void**) { return false; }
void unhold(uint32_t) {}
void cpu_reads(uint32_t) {}
int32_t method(uint32_t, const std::vector<uint64_t>&, const std::string&, const Props*,
               std::vector<uint64_t>&, std::vector<uint8_t>&) { return -1; }
uint64_t trap(uint32_t, const uint64_t*) { return 0; }
}  // namespace iosurface

namespace ipc {
mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name >= 0x8000) {
    if (data) *data = name - 0x8000;
    return mig::Kobj::kIoConnect;
  }
  if (name >= 0x4000) {
    if (data) *data = name - 0x4000;
    return mig::Kobj::kIoObject;
  }
  return mig::Kobj::kNone;
}
uint32_t kobject_port(mig::Kobj kind, uint64_t data) {
  return (kind == mig::Kobj::kIoConnect ? 0x8000 : 0x4000) + static_cast<uint32_t>(data);
}
uint64_t kernel_send(uint32_t, uint32_t, const uint8_t*, uint32_t, uint64_t) { return 0; }
}  // namespace ipc

}  // namespace idroid

using namespace idroid;

// ---- a small OSSerializeBinary writer, for the registry file ------------------------------
// The format kernel/iokit.cpp reads (tools/fwprep/registry.go writes it): a 0xd3
// signature, then objects whose tag word is the type, the length and, on the last object
// of a collection, the end bit. A number's payload is always 8 bytes (XNU's
// OSSerializeBinary), a symbol's length counts its NUL, and payloads pad to 4.

struct Val {
  enum Kind { kStr, kNum, kBool, kData, kDict, kArr } kind = kStr;
  std::string s;
  uint64_t n = 0;
  bool b = false;
  std::vector<std::pair<std::string, Val>> dict;
  std::vector<Val> arr;
  Val() = default;
  explicit Val(const char* x) : kind(kStr), s(x) {}
  Val(std::string x) : kind(kStr), s(std::move(x)) {}
  Val(uint64_t x) : kind(kNum), n(x) {}
  Val(int x) : kind(kNum), n(static_cast<uint64_t>(x)) {}
  Val(bool x) : kind(kBool), b(x) {}
  static Val data(std::string x) { Val v; v.kind = kData; v.s = std::move(x); return v; }
  static Val dictOf(std::vector<std::pair<std::string, Val>> x) { Val v; v.kind = kDict; v.dict = std::move(x); return v; }
  static Val arrOf(std::vector<Val> x) { Val v; v.kind = kArr; v.arr = std::move(x); return v; }
};

static void put32(std::string& o, uint32_t w) { o.append(reinterpret_cast<const char*>(&w), 4); }
static void putBytes(std::string& o, const char* p, size_t n) {
  o.append(p, n);
  while (o.size() & 3) o.push_back(0);
}

static void encode(const Val& v, bool last, std::string& o) {
  const uint32_t end = last ? 0x80000000u : 0;
  switch (v.kind) {
    case Val::kStr:
      put32(o, 0x09000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kData:
      put32(o, 0x0a000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kNum:
      put32(o, 0x04000000u | end | 64);
      o.append(reinterpret_cast<const char*>(&v.n), 8);
      break;
    case Val::kBool:
      put32(o, 0x0b000000u | end | (v.b ? 1u : 0u));
      break;
    case Val::kDict:
      // The last value of a collection carries the end bit, and so does a collection
      // that is itself the last object of its parent (XNU OSSerializeBinary).
      put32(o, 0x01000000u | end | static_cast<uint32_t>(v.dict.size()));
      for (size_t i = 0; i < v.dict.size(); ++i) {
        put32(o, 0x08000000u | static_cast<uint32_t>(v.dict[i].first.size() + 1));
        putBytes(o, v.dict[i].first.c_str(), v.dict[i].first.size() + 1);
        encode(v.dict[i].second, i + 1 == v.dict.size(), o);
      }
      break;
    case Val::kArr:
      put32(o, 0x02000000u | end | static_cast<uint32_t>(v.arr.size()));
      for (size_t i = 0; i < v.arr.size(); ++i) encode(v.arr[i], i + 1 == v.arr.size(), o);
      break;
  }
}

// ---- requests -----------------------------------------------------------------------------

static void putCStr(std::string& o, const char* x) {
  put32(o, 0);
  put32(o, static_cast<uint32_t>(strlen(x) + 1));
  o.append(x, strlen(x) + 1);
  while (o.size() & 3) o.push_back(0);
}

static int32_t ask(uint32_t id, uint32_t kobj_data, const std::string& data, std::string* payload = nullptr,
                   mig::Kobj kind = mig::Kobj::kIoObject, std::vector<uint32_t>* ports = nullptr) {
  mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out)) return 0x7fffffff;
  if (payload) payload->assign(out.payload.begin(), out.payload.end());
  if (ports) *ports = out.ports;
  return out.ret;
}

static uint32_t u32At(const std::string& s, size_t at) {
  uint32_t v = 0;
  memcpy(&v, s.data() + at, 4);
  return v;
}

static int failures;

static void expect(const char* what, int32_t got, int32_t want) {
  if (got != want) {
    printf("FAIL %s: %#x, want %#x\n", what, static_cast<uint32_t>(got), static_cast<uint32_t>(want));
    ++failures;
  } else {
    printf("ok   %s: %#x\n", what, static_cast<uint32_t>(got));
  }
}

static constexpr int32_t kIOReturnIPCError = static_cast<int32_t>(0xe00002bf);
static constexpr int32_t kIOReturnNoResources = static_cast<int32_t>(0xe00002be);
static constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xe00002c7);

static uint32_t find_acm() {
  std::string match;
  putCStr(match, "<dict><key>IOProviderClass</key><string>AppleCredentialManager</string></dict>");
  std::vector<uint32_t> ports;
  expect("ACM service lookup", ask(2873, 0, match, nullptr, mig::Kobj::kIoMain, &ports), 0);
  return ports.size() == 1 ? ports[0] : 0;
}

static void capture_error(const char* operation, int error) {
  fprintf(stderr, "FAIL audit capture %s: errno=%d\n", operation, error);
  ++failures;
}

static void check_acm_probe(const char* root) {
  // Runs in a fresh child before the parent's lazy registry load. The parent remains
  // the default-OFF case; the probe changes neither its registry nor registry.bin.
  acm_audit::enabled = true;
  iokit::init();
  // Bionic tmpfile() defaults to /data/local/tmp when TMPDIR is unset, even on a
  // Linux host. Use the writable private root this test has already created.
  std::string capture_path = std::string(root) + "/acm-audit.XXXXXX";
  const int capture_fd = mkstemp(capture_path.data());
  if (capture_fd < 0) {
    capture_error("mkstemp", errno);
    return;
  }
  if (unlink(capture_path.c_str()) != 0) {
    const int error = errno;
    close(capture_fd);
    capture_error("unlink", error);
    return;
  }
  FILE* capture = fdopen(capture_fd, "w+");
  if (!capture) {
    const int error = errno;
    close(capture_fd);
    capture_error("fdopen", error);
    return;
  }
  if (dup2(capture_fd, kLogFd) < 0) {
    const int error = errno;
    fclose(capture);
    capture_error("dup2", error);
    return;
  }
  g_log_mask = static_cast<uint32_t>(Log::kMissing);
  const uint32_t service = find_acm();
  expect("audit-only service published", service >= 0x4000, 1);
  if (service < 0x4000) { fclose(capture); return; }
  std::string open;
  put32(open, 2);  // This must never enter the unrelated HID FastPath client.
  std::vector<uint32_t> ports;
  expect("audit-only service open", ask(2862, service - 0x4000, open, nullptr,
                                       mig::Kobj::kIoObject, &ports), 0);
  if (ports.size() != 1 || ports[0] < 0x8000) {
    ++failures;
    fclose(capture);
    return;
  }
  const uint32_t connection = ports[0] - 0x8000;
  std::string request;
  put32(request, 0);  // selector
  put32(request, 0);  // scalar count
  put32(request, 8);  // inline byte count
  request.append("DRCS\x24\0\0\0", 8);
  request.append(16, '\0');  // out-of-line input address and size
  put32(request, 21);
  put32(request, 0);
  request.append(16, '\0');  // out-of-line output address and size
  std::string payload;
  expect("audit command always unsupported", ask(2865, connection, request, &payload,
                                                mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("audit command has no success payload", payload.empty(), 1);
  expect("malformed audit request unsupported", ask(2865, connection, {}, &payload,
                                                   mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("audit memory mapping unsupported", ask(2863, connection, {}, nullptr,
                                                mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("audit notifications unsupported", ask(2867, connection, {}, nullptr,
                                               mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("audit set-properties unsupported", ask(2821, connection, {}, nullptr,
                                                mig::Kobj::kIoConnect), kIOReturnUnsupported);
  uint64_t trap[8] = {ports[0], 0};
  expect("audit trap unsupported", static_cast<int32_t>(iokit::user_client_trap(trap)), kIOReturnUnsupported);
  expect("audit service close", ask(2816, connection, {}, nullptr, mig::Kobj::kIoConnect), 0);
  rewind(capture);
  char logs[8192]{};
  const size_t n = fread(logs, 1, sizeof logs - 1, capture);
  logs[n] = 0;
  expect("audit metadata present", strstr(logs, "candidate_command=0x24") != nullptr, 1);
  expect("audit raw command omitted", strstr(logs, "DRCS") == nullptr &&
                                     strstr(logs, "io_connect_method body") == nullptr, 1);
  close(kLogFd);
  fclose(capture);
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[path::kMax];
  snprintf(root, sizeof root, "%s/iokittest.XXXXXX", tmp);
  if (!mkdtemp(root)) {
    perror("mkdtemp");
    return 2;
  }
  char dir[path::kMax], file[path::kMax];
  snprintf(dir, sizeof dir, "%s/System/Library/Caches/idroid", root);
  std::string mk = std::string("mkdir -p ") + dir;
  if (system(mk.c_str()) != 0) {
    fprintf(stderr, "mkdir -p failed\n");
    return 2;
  }
  snprintf(file, sizeof file, "%s/registry.bin", dir);

  // A registry of two entries: the root and one service with a number, a bool, a string
  // and data property.
  Val service = Val::dictOf({
      {"name", Val("chosen")},
      {"class", Val("TestService")},
      {"chain", Val::arrOf({Val("TestService"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(2)},
      {"planes", Val(1)},
      {"props", Val::dictOf({
          {"display-scale", Val::data(std::string("\x03\0\0\0", 4))},
          {"Numeric", Val(100)},
          {"Flag", Val(true)},
          {"Text", Val("hello")},
          {"Blob", Val::data(std::string("\x01\x02", 2))},
      })},
      {"children", Val::arrOf({})},
  });
  Val rootVal = Val::dictOf({
      {"name", Val("Root")},
      {"class", Val("IORegistryEntry")},
      {"chain", Val::arrOf({Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(1)},
      {"planes", Val(3)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({service})},
  });
  std::string registry = std::string("\xd3\x00\x00\x00", 4);
  encode(rootVal, true, registry);
  if (FILE* f = fopen(file, "wb")) {
    fwrite(registry.data(), 1, registry.size(), f);
    fclose(f);
  } else {
    fprintf(stderr, "cannot write %s\n", file);
    return 2;
  }

  shm::init();
  iokit::init();
  path::set_root(root);

  const pid_t child = fork();
  if (child == 0) {
    check_acm_probe(root);
    fflush(stdout);
    _exit(failures != 0);
  }
  int child_status = 0;
  pid_t waited = -1;
  if (child < 0) {
    fprintf(stderr, "FAIL audit probe fork: errno=%d\n", errno);
  } else {
    do { waited = waitpid(child, &child_status, 0); } while (waited < 0 && errno == EINTR);
    if (waited < 0) fprintf(stderr, "FAIL audit probe waitpid: errno=%d\n", errno);
    else if (WIFSIGNALED(child_status))
      fprintf(stderr, "FAIL audit probe child: signal=%d\n", WTERMSIG(child_status));
    else if (WIFEXITED(child_status) && WEXITSTATUS(child_status) != 0)
      fprintf(stderr, "FAIL audit probe child: exit=%d\n", WEXITSTATUS(child_status));
  }
  expect("audit probe child", waited == child && child > 0 && WIFEXITED(child_status) &&
                             WEXITSTATUS(child_status) == 0, 1);
  expect("ACM absent with default OFF", find_acm(), 0);

  std::string payload;
  // io_registry_entry_get_property_bytes (2812): a bool is "Yes"/"No", as XNU's
  // is_io_registry_entry_get_property_bytes makes it; a missing property is
  // kIOReturnNoResources; a buffer too small is kIOReturnIPCError, with nothing copied.
  std::string flag;
  putCStr(flag, "Flag");
  put32(flag, 16);
  expect("get_property_bytes bool", ask(2812, 1, flag, &payload), 0);
  if (payload.size() < 4 || u32At(payload, 0) != 4 || payload.substr(4, 4) != std::string("Yes\0", 4)) {
    printf("FAIL get_property_bytes bool: the payload is not Yes\\0\n");
    ++failures;
  }
  std::string scale;
  putCStr(scale, "display-scale");
  put32(scale, 4);
  expect("chosen display-scale", ask(2812, 1, scale, &payload), 0);
  if (payload.size() < 8 || u32At(payload, 0) != 4 || u32At(payload, 4) != 2) {
    printf("FAIL chosen display-scale: expected 2x\n");
    ++failures;
  }
  std::string miss;
  putCStr(miss, "Missing");
  put32(miss, 16);
  expect("get_property_bytes missing", ask(2812, 1, miss), kIOReturnNoResources);
  std::string text;
  putCStr(text, "Text");
  put32(text, 2);
  expect("get_property_bytes short buffer", ask(2812, 1, text), kIOReturnIPCError);

  std::string rm = std::string("rm -rf ") + root;
  system(rm.c_str());

  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
