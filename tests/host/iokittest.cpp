// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of IOKit's registry and property tables (kernel/iokit.cpp): a registry made
// from a small tree answers the registry MIG routines as XNU's IOUserClient does.
//   scripts/test-host.sh
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <cstdint>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "../../kernel/battery.h"
#include "../../kernel/auth_trace.h"
#include "../../kernel/acm_audit.h"
#include "../../kernel/acm_context_bridge.h"
#include "../../kernel/commpage.h"
#include "../../kernel/fp_service_lab.h"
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
static int test_task = 3;
static int32_t test_pid = 100;
static int32_t live_task_pid = 100;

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
static std::vector<uint64_t> connect_objects;
static std::mutex connect_lock;
int current_task() { return test_task; }
int32_t pid_of_task(int task) { return task >= 0 && task < 512 ? live_task_pid : -1; }
mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name >= 0x8000) {
    std::lock_guard<std::mutex> hold(connect_lock);
    const size_t index = name - 0x8000;
    if (index >= connect_objects.size()) return mig::Kobj::kNone;
    if (data) *data = connect_objects[index];
    return mig::Kobj::kIoConnect;
  }
  if (name >= 0x4000) {
    if (data) *data = name - 0x4000;
    return mig::Kobj::kIoObject;
  }
  return mig::Kobj::kNone;
}
uint32_t kobject_port(mig::Kobj kind, uint64_t data) {
  if (kind == mig::Kobj::kIoConnect) {
    std::lock_guard<std::mutex> hold(connect_lock);
    connect_objects.push_back(data);
    return 0x8000 + static_cast<uint32_t>(connect_objects.size() - 1);
  }
  return 0x4000 + static_cast<uint32_t>(data);
}
uint64_t kernel_send(uint32_t, uint32_t, const uint8_t*, uint32_t, uint64_t) { return 0; }
}  // namespace ipc

namespace proc {
int32_t self_pid() { return test_pid; }
}  // namespace proc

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

static int32_t ask(uint32_t id, uint64_t kobj_data, const std::string& data, std::string* payload = nullptr,
                   mig::Kobj kind = mig::Kobj::kIoObject, std::vector<uint32_t>* ports = nullptr,
                   uint32_t bits = 0, uint32_t nports = 0) {
  mig::Request rq{};
  rq.bits = bits;
  rq.nports = nports;
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  rq.body = rq.data;  // A bounded synthetic body, also safe if a regression reaches generic logging.
  rq.size = 24 + rq.data_size;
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

static uint64_t connection_data(uint32_t port) {
  uint64_t data = 0;
  expect("connection port retains full kobject data", ipc::kobject_of(port, &data) == mig::Kobj::kIoConnect, 1);
  return data;
}

static constexpr int32_t kNotFound = static_cast<int32_t>(0xe00002f0);
static constexpr int32_t kNoDevice = static_cast<int32_t>(0xe00002c0);
static constexpr int32_t kBadArgument = static_cast<int32_t>(0xe00002c2);

static std::string matching_request(const char* cls, bool binary) {
  std::string wire;
  if (binary) {
    std::string body;
    put32(body, 0xd3);
    encode(Val::dictOf({{"IOProviderClass", Val(cls)}}), true, body);
    put32(wire, static_cast<uint32_t>(body.size()));
    wire += body;
  } else {
    auto xml = std::string("<dict><key>IOProviderClass</key><string>") + cls + "</string></dict>";
    putCStr(wire, xml.c_str());
  }
  return wire;
}

static void check_matching_contract() {
  using K = mig::Kobj;
  std::vector<uint32_t> ports;
  for (bool binary : {false, true}) {
    const auto one = binary ? 2880u : 2873u;
    const auto many = binary ? 2881u : 2804u;
    const auto missing = matching_request("com_apple_driver_FairPlayIOKit", binary);
    const auto present = matching_request("TestService", binary);
    expect("single missing service", ask(one, 0, missing, nullptr, K::kIoMain, &ports), kNotFound);
    expect("no descriptor for missing service", ports.empty(), 1);
    expect("single existing service", ask(one, 0, present, nullptr, K::kIoMain, &ports), 0);
    expect("existing service port", ports.size() == 1 && ports[0] == 0x4001, 1);
    for (bool populated : {false, true}) {
      expect("multiple lookup status", ask(many, 0, populated ? present : missing, nullptr,
                                           K::kIoMain, &ports), 0);
      if (ports.size() != 1 || ports[0] < 0x4000) { ++failures; continue; }
      const auto iter = ports[0] - 0x4000;
      if (populated) {
        expect("iterator result", ask(2802, iter, "", nullptr, K::kIoIterator, &ports), 0);
        expect("result port", ports.size() == 1 && ports[0] == 0x4001, 1);
      }
      expect("iterator end", ask(2802, iter, "", nullptr, K::kIoIterator, &ports), kNoDevice);
      expect("no descriptor at end", ports.empty(), 1);
      expect("iterator reset", ask(2803, iter, "", nullptr, K::kIoIterator), 0);
      expect("after reset", ask(2802, iter, "", nullptr, K::kIoIterator), populated ? 0 : kNoDevice);
    }
  }
  expect("invalid iterator", ask(2802, 0, "", nullptr, K::kIoObject, &ports), kBadArgument);
  expect("no invalid iterator port", ports.empty(), 1);
  expect("reset of non-iterator", ask(2803, 0, "", nullptr, K::kIoObject), kBadArgument);
  expect("unknown iterator validity", ask(2834, ~uint64_t{0}, "", nullptr, K::kIoIterator), kBadArgument);
  std::string scalar;
  putCStr(scalar, "<string>not-a-dictionary</string>");
  expect("non-dictionary query", ask(2873, 0, scalar, nullptr, K::kIoMain, &ports), kBadArgument);
  expect("no port for non-dictionary", ports.empty(), 1);
}

static uint32_t find_acm(int32_t expected = 0) {
  std::string match;
  putCStr(match, "<dict><key>IOProviderClass</key><string>AppleCredentialManager</string></dict>");
  std::vector<uint32_t> ports;
  expect("ACM service lookup", ask(2873, 0, match, nullptr, mig::Kobj::kIoMain, &ports), expected);
  if (expected) expect("absent ACM has no port descriptor", ports.empty(), 1);
  return ports.size() == 1 ? ports[0] : 0;
}

static void capture_error(const char* operation, int error) {
  fprintf(stderr, "FAIL audit capture %s: errno=%d\n", operation, error);
  ++failures;
}

static FILE* capture_log(const char* root) {
  // Bionic tmpfile() defaults to /data/local/tmp when TMPDIR is unset, even on a
  // Linux host. Use the writable private root this test has already created.
  std::string capture_path = std::string(root) + "/acm-audit.XXXXXX";
  const int capture_fd = mkstemp(capture_path.data());
  if (capture_fd < 0) {
    capture_error("mkstemp", errno);
    return nullptr;
  }
  if (unlink(capture_path.c_str()) != 0) {
    const int error = errno;
    close(capture_fd);
    capture_error("unlink", error);
    return nullptr;
  }
  FILE* capture = fdopen(capture_fd, "w+");
  if (!capture) {
    const int error = errno;
    close(capture_fd);
    capture_error("fdopen", error);
    return nullptr;
  }
  if (dup2(capture_fd, kLogFd) < 0) {
    const int error = errno;
    fclose(capture);
    capture_error("dup2", error);
    return nullptr;
  }
  return capture;
}

static void check_acm_probe(const char* root) {
  // Runs in a fresh child before the parent's lazy registry load. The parent remains
  // the default-OFF case; the probe changes neither its registry nor registry.bin.
  acm_audit::enabled = true;
  iokit::init();
  FILE* capture = capture_log(root);
  if (!capture) return;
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
  const uint64_t connection = connection_data(ports[0]);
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

static std::string context_method(const std::string& input, uint32_t output = 21) {
  std::string request;
  put32(request, 0);
  put32(request, 0);
  put32(request, static_cast<uint32_t>(input.size()));
  request += input;
  while (request.size() & 3) request.push_back(0);
  request.append(16, '\0');
  put32(request, output);
  put32(request, 0);
  request.append(16, '\0');
  return request;
}

static std::string hex_bytes(const std::string& bytes) {
  std::string out;
  for (unsigned char byte : bytes) {
    char part[4];
    snprintf(part, sizeof part, "%02x ", byte);
    out += part;
  }
  return out;
}

static void check_acm_context(const char* root) {
  acm_context_bridge::enabled = true;
  iokit::init();
  FILE* capture = capture_log(root);
  if (!capture) return;
  g_log_mask = static_cast<uint32_t>(Log::kMissing) | static_cast<uint32_t>(Log::kTrap);
  const uint32_t service = find_acm();
  expect("experimental service published", service >= 0x4000, 1);
  if (service < 0x4000) { fclose(capture); return; }
  std::string open;
  put32(open, 0);  // Only this type was observed by native audit.
  std::vector<uint32_t> ports;
  std::string payload;
  expect("experimental service open", ask(2862, service - 0x4000, open, &payload,
                                           mig::Kobj::kIoObject, &ports), 0);
  expect("open has explicit complex reply result", payload.size() == 4 && u32At(payload, 0) == 0, 1);
  if (ports.size() != 1 || ports[0] < 0x8000) { ++failures; fclose(capture); return; }
  const uint32_t connection_port = ports[0];
  const uint64_t connection = connection_data(connection_port);
  const std::string create = context_method(std::string("DRCS\x24\0\0\x02", 8));
  auto denied = [&](const char* label, uint32_t id, const std::string& request,
                    int32_t expected, uint32_t bits = 0, uint32_t nports = 0) {
    const int32_t status = ask(id, connection, request, &payload, mig::Kobj::kIoConnect,
                               nullptr, bits, nports);
    expect(label, status, expected);
    expect("experimental rejection has no payload", payload.empty(), 1);
  };
  denied("complex Create unsupported", 2865, create, kIOReturnUnsupported, 0x80000000u);
  denied("descriptor-bearing Create unsupported", 2865, create, kIOReturnUnsupported, 0, 1);
  denied("async Create unsupported", 2866, create, kIOReturnUnsupported);
  denied("malformed experimental request rejected", 2865, {}, acm_context_bridge::kBadArgument);
  const std::string marker = "ACM_TEST_PRIVATE_BYTES_OMIT";
  denied("context data unsupported", 2865,
         context_method(std::string("DRCS\x28\0\0\x02", 8) + marker), kIOReturnUnsupported);
  std::string changed = create;
  changed[0] = 2;
  denied("experimental selector2 unsupported", 2865, changed, kIOReturnUnsupported);
  changed = create;
  changed[19] = 0;
  denied("unconfirmed header profile unsupported", 2865, changed, kIOReturnUnsupported);
  changed = create;
  changed[16] = 0x34;
  denied("unobserved CreateFlags unsupported", 2865, changed, kIOReturnUnsupported);
  changed = create;
  changed[20] = 1;
  denied("OOL input address is not dereferenced", 2865, changed, kIOReturnUnsupported);
  changed = create;
  changed[44] = 1;
  denied("OOL output address is not dereferenced", 2865, changed, kIOReturnUnsupported);
  changed = create;
  changed[36] = 20;
  denied("short Create capacity rejected", 2865, changed, acm_context_bridge::kBadArgument);

  std::string other_open;
  put32(other_open, 2);
  std::vector<uint32_t> other_ports;
  expect("unconfirmed client type opens only diagnostic connection",
         ask(2862, service - 0x4000, other_open, nullptr, mig::Kobj::kIoObject, &other_ports), 0);
  if (other_ports.size() != 1 || other_ports[0] < 0x8000) { ++failures; fclose(capture); return; }
  expect("type2 Create cannot enter empty-context or HID success",
         ask(2865, connection_data(other_ports[0]), create, &payload, mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("type2 rejection has no payload", payload.empty(), 1);

  expect("experimental Create", ask(2865, connection, create, &payload, mig::Kobj::kIoConnect), 0);
  expect("Create payload is exactly40 bytes", payload.size(), 40);
  std::string handle;
  if (payload.size() == 40) {
    expect("Create inline result is exactly21 bytes", u32At(payload, 0), 21);
    handle = payload.substr(4, 16);
    expect("Create handle is nonzero", handle != std::string(16, '\0'), 1);
    expect("experimental iOS Create tail is five zero bytes", payload.substr(20, 5) == std::string(5, '\0'), 1);
    expect("Create pad and scalar/OOL outputs are zero", payload.substr(25) == std::string(15, '\0'), 1);
    const std::string remove = context_method(std::string("DRCS\x02\0\0\x02", 8) + handle, 0);
    test_pid = live_task_pid = 101;
    denied("foreign owner Delete denied", 2865, remove, acm_context_bridge::kNotFound);
    test_pid = 100;
    denied("invalid live task identity denied", 2865, remove, acm_context_bridge::kNotPrivileged);
    live_task_pid = 100;
    expect("close does not destroy context", ask(2816, connection, {}, nullptr, mig::Kobj::kIoConnect), 0);
    expect("new connection for owner Delete", ask(2862, service - 0x4000, open, nullptr,
                                                  mig::Kobj::kIoObject, &ports), 0);
    if (ports.size() == 1 && ports[0] >= 0x8000) {
      const uint64_t new_connection = connection_data(ports[0]);
      expect("owner Delete after connection close", ask(2865, new_connection, remove,
                                                       &payload, mig::Kobj::kIoConnect), 0);
      expect("Delete has empty MIG outputs", payload == std::string(16, '\0'), 1);
      expect("stale Delete rejected", ask(2865, new_connection, remove,
                                          &payload, mig::Kobj::kIoConnect), acm_context_bridge::kNotFound);
      expect("stale Delete has no payload", payload.empty(), 1);
    } else ++failures;
  }
  for (uint32_t id : {2863u, 2867u, 2821u})
    denied("unimplemented connection operation unsupported", id, {}, kIOReturnUnsupported);
  uint64_t trap[8] = {connection_port, 0};
  expect("experimental trap unsupported", static_cast<int32_t>(iokit::user_client_trap(trap)), kIOReturnUnsupported);

  rewind(capture);
  std::string logs(65536, '\0');
  const size_t n = fread(logs.data(), 1, logs.size(), capture);
  logs.resize(n);
  expect("experimental diagnostic capture stays bounded", fgetc(capture) == EOF, 1);
  expect("experimental success is labelled truthfully",
         logs.find("status=empty-context-only result=0") != std::string::npos, 1);
  expect("experimental rejection is labelled truthfully", logs.find("status=rejected result=") != std::string::npos, 1);
  expect("experimental logs use separate prefix",
         logs.find("ACM_CONTEXT_EXPERIMENT method") != std::string::npos &&
         logs.find("ACM_AUDIT") == std::string::npos, 1);
  expect("raw method input is never logged",
         logs.find("DRCS") == std::string::npos && logs.find("io_connect_method body") == std::string::npos &&
         logs.find(marker) == std::string::npos && logs.find(hex_bytes(marker)) == std::string::npos, 1);
  if (!handle.empty()) expect("context handle is never logged",
                             logs.find(handle) == std::string::npos && logs.find(hex_bytes(handle)) == std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}

static void check_acm_transfer(const char* root) {
  // The real IPC transport preserves shared Port::kobj_data when copying a send
  // right. This unit models that decoded boundary, with two genuinely separate
  // process-local g_conns vectors; it does not claim to run Mach IPC itself.
  acm_context_bridge::enabled = true;
  iokit::init();  // One shared context pool before the sender is forked.
  FILE* capture = capture_log(root);
  if (!capture) return;
  g_log_mask = static_cast<uint32_t>(Log::kMissing) | static_cast<uint32_t>(Log::kTrap);
  struct Transferred { uint64_t data; char handle[16]; } transferred{};
  int channel[2];
  if (pipe(channel) != 0) { capture_error("transfer pipe", errno); fclose(capture); return; }
  fflush(stdout);
  const pid_t sender = fork();
  if (sender == 0) {
    close(channel[0]);
    const uint32_t service = find_acm();
    std::string open;
    put32(open, 0);
    std::vector<uint32_t> ports;
    std::string payload;
    if (service < 0x4000 || ask(2862, service - 0x4000, open, nullptr,
                               mig::Kobj::kIoObject, &ports) != 0 || ports.size() != 1) _exit(2);
    transferred.data = connection_data(ports[0]);
    const auto create = context_method(std::string("DRCS\x24\0\0\x02", 8));
    if (ask(2865, transferred.data, create, &payload, mig::Kobj::kIoConnect) != 0 || payload.size() != 40) _exit(3);
    memcpy(transferred.handle, payload.data() + 4, sizeof transferred.handle);
    ssize_t sent;
    do { sent = write(channel[1], &transferred, sizeof transferred); } while (sent < 0 && errno == EINTR);
    fflush(stdout);
    _exit(sent == sizeof transferred ? 0 : 4);
  }
  close(channel[1]);
  ssize_t got;
  do { got = read(channel[0], &transferred, sizeof transferred); } while (got < 0 && errno == EINTR);
  close(channel[0]);
  int status = 0;
  pid_t waited = -1;
  if (sender > 0) do { waited = waitpid(sender, &status, 0); } while (waited < 0 && errno == EINTR);
  expect("ACM source process created transfer fixture", sender > 0 && waited == sender &&
         WIFEXITED(status) && WEXITSTATUS(status) == 0 && got == sizeof transferred, 1);
  if (sender <= 0 || waited != sender || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || got != sizeof transferred) {
    fclose(capture);
    return;
  }

  test_task = 4;
  test_pid = live_task_pid = 200;
  std::string open;
  put32(open, 2);
  std::vector<uint32_t> ports;
  expect("receiver creates unrelated type2 at local index0",
         ask(2862, 1, open, nullptr, mig::Kobj::kIoObject, &ports), 0);
  if (ports.size() != 1) { ++failures; fclose(capture); return; }
  expect("receiver local index0 is occupied", connection_data(ports[0]) == 0, 1);
  const std::string handle(transferred.handle, sizeof transferred.handle);
  const auto remove = context_method(std::string("DRCS\x02\0\0\x02", 8) + handle, 0);
  std::string payload;
  expect("transferred ACM Delete cannot alias receiver local index0",
         ask(2865, transferred.data, remove, &payload, mig::Kobj::kIoConnect), acm_context_bridge::kNotFound);
  expect("transferred foreign Delete has no payload", payload.empty(), 1);
  const auto import = context_method(std::string("DRCS\x25\0\0\x02", 8) + handle, 9);
  expect("transferred ACM import remains unsupported",
         ask(2865, transferred.data, import, &payload, mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("transferred import has no payload", payload.empty(), 1);
  const uint32_t imported_port = ipc::kobject_port(mig::Kobj::kIoConnect, transferred.data);
  uint64_t trap[8] = {imported_port, 0};
  expect("transferred ACM trap cannot reach foreign client",
         static_cast<int32_t>(iokit::user_client_trap(trap)), kIOReturnUnsupported);

  const auto create = context_method(std::string("DRCS\x24\0\0\x02", 8));
  expect("receiver may create only its own empty context",
         ask(2865, transferred.data, create, &payload, mig::Kobj::kIoConnect), 0);
  if (payload.size() == 40) {
    const std::string own_handle = payload.substr(4, 16);
    expect("receiver context is distinct", own_handle != handle && own_handle != std::string(16, '\0'), 1);
    const auto own_remove = context_method(std::string("DRCS\x02\0\0\x02", 8) + own_handle, 0);
    expect("receiver may delete its own context", ask(2865, transferred.data, own_remove,
                                                     &payload, mig::Kobj::kIoConnect), 0);
  } else { ++failures; }
  test_task = 3;
  test_pid = live_task_pid = 100;
  expect("foreign requests preserved source owner's context",
         ask(2865, transferred.data, remove, &payload, mig::Kobj::kIoConnect), 0);

  rewind(capture);
  std::string logs(65536, '\0');
  const size_t n = fread(logs.data(), 1, logs.size(), capture);
  logs.resize(n);
  expect("transferred ACM commands never reach generic body logging",
         logs.find("io_connect_method body") == std::string::npos &&
         logs.find(handle) == std::string::npos && logs.find(hex_bytes(handle)) == std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}

static void check_acm_conflict(const char*) {
  acm_audit::enabled = acm_context_bridge::enabled = true;
  iokit::init();
  expect("conflicting modes publish no ACM endpoint", find_acm(kNotFound), 0);
}

static uint32_t open_trace_service(const char* cls, uint32_t type = 0) {
  std::string match;
  const std::string xml = std::string("<dict><key>IOProviderClass</key><string>") + cls + "</string></dict>";
  putCStr(match, xml.c_str());
  std::vector<uint32_t> services, connections;
  expect("trace service lookup", ask(2873, 0, match, nullptr, mig::Kobj::kIoMain, &services), 0);
  if (services.size() != 1 || services[0] < 0x4000) { ++failures; return 0; }
  std::string open;
  put32(open, type);
  expect("trace service open", ask(2862, services[0] - 0x4000, open, nullptr,
                                    mig::Kobj::kIoObject, &connections), 0);
  if (connections.size() != 1 || connections[0] < 0x8000) { ++failures; return 0; }
  return connections[0];
}

static std::string trace_method(uint32_t selector, const std::string& input,
                                uint32_t output = 0, uint32_t scalars_out = 0,
                                const std::vector<uint64_t>& scalars = {}, bool async = false,
                                uint64_t ool_in = 0, uint64_t ool_in_size = 0,
                                uint64_t ool_out = 0, uint64_t ool_out_size = 0) {
  std::string request;
  const auto put64 = [&](uint64_t value) { request.append(reinterpret_cast<const char*>(&value), 8); };
  if (async) { put32(request, 1); put64(0x8877665544332211ull); }
  put32(request, selector);
  put32(request, static_cast<uint32_t>(scalars.size()));
  for (uint64_t value : scalars) put64(value);
  put32(request, static_cast<uint32_t>(input.size()));
  putBytes(request, input.data(), input.size());
  put64(ool_in); put64(ool_in_size);
  put32(request, output); put32(request, scalars_out);
  put64(ool_out); put64(ool_out_size);
  return request;
}

static std::string captured_log(FILE* capture) {
  fflush(capture);
  if (fseek(capture, 0, SEEK_END) != 0) { ++failures; return {}; }
  const long length = ftell(capture);
  if (length < 0 || length > 256000) { ++failures; return {}; }
  rewind(capture);
  std::string logs(static_cast<size_t>(length), '\0');
  if (fread(logs.data(), 1, logs.size(), capture) != logs.size()) ++failures;
  return logs;
}

static void check_aks_wrap_sizes(uint64_t connection) {
  std::string payload;
  for (const unsigned size : {0u, 1u, 64u, 65u}) {
    const bool valid = size == 1 || size == 64;
    const auto request = trace_method(10, std::string(size, 's'), 72, 1, {1, 7});
    expect("AKS wrap input boundary", ask(2865, connection, request, &payload, mig::Kobj::kIoConnect),
           valid ? 0 : acm_context_bridge::kBadArgument);
    expect("AKS wrap output boundary", valid ? payload.size() >= 4 && u32At(payload, 0) == size + 8
                                             : payload.empty(), 1);
  }
  expect("oversized AKS wrap rejected before OOL read", ask(2865, connection,
         trace_method(10, {}, 72, 1, {1, 7}, false, 1, 65), &payload, mig::Kobj::kIoConnect),
         acm_context_bridge::kBadArgument);
  expect("AKS wrap short output buffer", ask(2865, connection,
         trace_method(10, "s", 8, 1, {1, 7}), &payload, mig::Kobj::kIoConnect),
         static_cast<int32_t>(0xe00002db));
}

static void check_auth_io_legacy(const char* root) {
  FILE* capture = capture_log(root);
  if (!capture) return;
  g_log_mask = static_cast<uint32_t>(Log::kMissing);
  const uint32_t port = open_trace_service("AppleKeyStore");
  if (!port) { fclose(capture); return; }
  const uint64_t connection = connection_data(port);
  const std::string request = trace_method(199, "SYNTHETIC_LEGACY_ONLY", 8, 1);
  std::string payload;
  expect("default-off accepting result unchanged", ask(2865, connection, request, &payload,
                                                        mig::Kobj::kIoConnect), 0);
  expect("default-off zero reply shape unchanged", payload.size() == 32 && u32At(payload, 0) == 8 &&
         u32At(payload, 12) == 1 && payload.substr(16) == std::string(16, '\0'), 1);
  const uint32_t sep = open_trace_service("AppleSEPManager");
  const uint32_t type1 = open_trace_service("AppleKeyStore", 1);
  if (!sep || !type1) { fclose(capture); return; }
  expect("default SEP status unchanged", ask(2865, connection_data(sep), request, nullptr,
         mig::Kobj::kIoConnect), 0);
  expect("default AKS type 1 wrap fallback unchanged", ask(2865, connection_data(type1),
         trace_method(10, {}, 72, 1), nullptr, mig::Kobj::kIoConnect), 0);
  check_aks_wrap_sizes(connection);
  std::string output(32768, 'x');
  const auto method43 = trace_method(43, std::string(132, 's'), 0, 0, {1}, false, 0, 0,
                                     reinterpret_cast<uint64_t>(output.data()), output.size());
  expect("default AKS 43 unsupported", ask(2865, connection, method43, &payload,
         mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("default AKS 43 no output", payload.empty() && output == std::string(32768, 'x'), 1);
  expect("default async AKS 43 rejects before OOL", ask(2866, connection,
         trace_method(43, {}, 0, 0, {}, true, 1, 16, 1, 32768), &payload, mig::Kobj::kIoConnect),
         kIOReturnUnsupported);
  expect("default truncated AKS request", ask(2865, connection, method43.substr(0, method43.size() - 1),
         &payload, mig::Kobj::kIoConnect), acm_context_bridge::kBadArgument);
  acm_audit::enabled = true;
  expect("audit-only AKS 43 unsupported", ask(2865, connection, method43, &payload,
         mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("audit-only AKS 43 no output", payload.empty() && output == std::string(32768, 'x'), 1);
  expect("audit-only accepting result unchanged", ask(2866, connection,
         trace_method(199, "SYNTHETIC_LEGACY_ONLY", 8, 1, {}, true), nullptr, mig::Kobj::kIoConnect), 0);
  const std::string logs = captured_log(capture);
  expect("default security methods retain sizes", logs.find("IOConnectCall AppleKeyStore") != std::string::npos &&
         logs.find("IOConnectCall AppleSEPManager") != std::string::npos, 1);
  expect("security services suppress raw bodies", logs.find("io_connect_method body") == std::string::npos &&
         logs.find(hex_bytes("SYNTHETIC_LEGACY_ONLY")) == std::string::npos, 1);
  expect("legacy modes emit no auth IOKit metadata", logs.find("AUTH_IOKIT") == std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}

static void check_auth_io_metadata(const char* root) {
  acm_context_bridge::enabled = true;
  iokit::init();
  FILE* capture = capture_log(root);
  if (!capture) return;
  g_log_mask = static_cast<uint32_t>(Log::kMissing) | static_cast<uint32_t>(Log::kTrap);
  const uint32_t aks_port = open_trace_service("AppleKeyStore");
  const uint32_t sep_port = open_trace_service("AppleSEPManager");
  const uint32_t other_port = open_trace_service("TestService");
  const uint32_t type1_port = open_trace_service("AppleKeyStore", 1);
  const uint32_t odd_port = open_trace_service("AppleKeyStore", 2);
  if (!aks_port || !sep_port || !other_port || !type1_port || !odd_port) { fclose(capture); return; }
  const uint64_t aks = connection_data(aks_port), sep = connection_data(sep_port);
  const uint64_t other = connection_data(other_port), odd = connection_data(odd_port);
  check_aks_wrap_sizes(aks);
  // Only synthetic sentinels. Both printable and hexadecimal forms must stay out.
  const std::string secret = "DO_NOT_EXPORT@example.com_1234567";
  const std::vector<uint64_t> scalars{0x1122334455667788ull, 7};
  std::string payload;
  expect("metadata keeps lock-state result", ask(2865, aks, trace_method(7, secret, 0, 1, scalars),
         &payload, mig::Kobj::kIoConnect), 0);
  expect("metadata keeps lock-state output", payload.size() == 24 && u32At(payload, 8) == 6, 1);
  expect("metadata keeps wrap result", ask(2865, aks, trace_method(10, secret, 64, 1, scalars),
         &payload, mig::Kobj::kIoConnect), 0);
  expect("metadata keeps wrapped bytes", payload.size() >= 12 + secret.size() &&
         u32At(payload, 0) == secret.size() + 8 && payload.substr(12, secret.size()) == secret, 1);
  const std::string wrapped = payload.substr(4, secret.size() + 8);
  expect("metadata keeps unwrap result", ask(2865, aks, trace_method(11, wrapped, 64, 0, scalars),
         &payload, mig::Kobj::kIoConnect), 0);
  expect("metadata keeps unwrapped bytes", payload.size() >= 4 + secret.size() &&
         payload.substr(4, secret.size()) == secret, 1);
  expect("metadata preserves early capacity error", ask(2865, aks, trace_method(10, secret, 1, 1, scalars),
         nullptr, mig::Kobj::kIoConnect), static_cast<int32_t>(0xe00002db));
  expect("metadata preserves early unwrap error", ask(2865, aks, trace_method(11, secret, 64, 0, scalars),
         nullptr, mig::Kobj::kIoConnect), static_cast<int32_t>(0xe00002c2));
  const std::string fallback = trace_method(199, secret, 16, 2, scalars);
  expect("metadata keeps AKS fallback status", ask(2865, aks, fallback, nullptr, mig::Kobj::kIoConnect), 0);
  expect("metadata keeps SEP fallback status", ask(2865, sep, fallback, nullptr, mig::Kobj::kIoConnect), 0);
  expect("metadata keeps async fallback status", ask(2866, sep,
         trace_method(200, secret, 16, 2, scalars, true), nullptr, mig::Kobj::kIoConnect), 0);
  expect("AKS type 0 rejects malformed selector 199", ask(2865, aks, fallback + "x", &payload,
         mig::Kobj::kIoConnect), acm_context_bridge::kBadArgument);
  expect("malformed selector 199 empty error", payload.empty(), 1);
  // SEP still ignores surplus framing bytes. Tracing itself does not change dispatch.
  expect("metadata does not validate malformed calls", ask(2865, sep, fallback + "x", nullptr,
         mig::Kobj::kIoConnect), 0);
  std::string output(64, 'x');
  expect("metadata leaves OOL behavior unchanged", ask(2865, sep,
         trace_method(201, {}, 0, 0, {}, false, reinterpret_cast<uint64_t>(secret.data()), secret.size(),
                      reinterpret_cast<uint64_t>(output.data()), output.size()), nullptr, mig::Kobj::kIoConnect), 0);
  std::string native_output(32768, 'x');
  const auto native = trace_method(43, std::string(132, 's'), 0, 0, {0x1122334455667788ull}, false, 0, 0,
                                   reinterpret_cast<uint64_t>(native_output.data()), native_output.size());
  expect("observed AKS 43 unsupported", ask(2865, aks, native, &payload, mig::Kobj::kIoConnect),
         kIOReturnUnsupported);
  expect("AKS 43 empty error and untouched OOL", payload.empty() && native_output == std::string(32768, 'x'), 1);
  const auto inaccessible = trace_method(43, {}, 0, 0, {}, false, 1, 16, 1, 32768);
  expect("AKS 43 never accesses either OOL address", ask(2865, aks, inaccessible, &payload,
         mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("AKS 43 async also rejects before OOL", ask(2866, aks, trace_method(43, {}, 0, 0, {}, true,
         1, 16, 1, 32768), &payload, mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("empty AKS envelope rejected", ask(2865, aks, {}, &payload, mig::Kobj::kIoConnect),
         acm_context_bridge::kBadArgument);
  expect("AKS 43 truncated before OOL size", ask(2865, aks, inaccessible.substr(0, inaccessible.size() - 1),
         &payload, mig::Kobj::kIoConnect), acm_context_bridge::kBadArgument);
  expect("malformed AKS empty error", payload.empty(), 1);
  expect("AKS 43 trailing byte rejected", ask(2865, aks, inaccessible + "x", &payload,
         mig::Kobj::kIoConnect), acm_context_bridge::kBadArgument);
  expect("SEP 43 unchanged", ask(2865, sep, native, &payload, mig::Kobj::kIoConnect), 0);
  expect("AKS type 1 retains legacy dispatch", ask(2865, connection_data(type1_port), native, &payload,
         mig::Kobj::kIoConnect), 0);
  expect("AKS type 1 empty success shape", payload == std::string(16, '\0'), 1);
  expect("metadata keeps unrelated unsupported status", ask(2865, other, fallback,
         nullptr, mig::Kobj::kIoConnect), kIOReturnUnsupported);
  expect("metadata keeps unexpected client type unsupported", ask(2865, odd, trace_method(3, secret),
         nullptr, mig::Kobj::kIoConnect), kIOReturnUnsupported);
  uint64_t trap[8] = {aks_port, 3, 0x1122334455667788ull};
  expect("metadata keeps trap unsupported", static_cast<int32_t>(iokit::user_client_trap(trap)), kIOReturnUnsupported);
  trap[0] = 0;
  expect("metadata keeps invalid trap argument", static_cast<int32_t>(iokit::user_client_trap(trap)),
         static_cast<int32_t>(0xe00002c2));
  bool unchanged = true;
  for (unsigned i = 0; i < 300; ++i)
    unchanged &= ask(2865, aks, fallback, nullptr, mig::Kobj::kIoConnect) == 0;
  expect("metadata cap cannot alter status", unchanged, 1);
  expect("AKS 43 independent of trace cap", ask(2865, aks, inaccessible, nullptr,
         mig::Kobj::kIoConnect), kIOReturnUnsupported);
  const std::string logs = captured_log(capture);
  expect("AKS selected handler labelled", logs.find("dispatch=AppleKeyStore type=0 async=0 selector=10") != std::string::npos, 1);
  expect("AKS type 1 trace distinguished", logs.find("dispatch=AppleKeyStore type=1 async=0 selector=43") !=
         std::string::npos, 1);
  expect("SEP async metadata labelled", logs.find("dispatch=AppleSEPManager type=0 async=1 selector=200") != std::string::npos, 1);
  expect("zero fallback explicitly labelled", logs.find("handler=accepting-zero-fallback status=0") != std::string::npos, 1);
  expect("early capacity return recorded", logs.find("handler=implemented status=0xe00002db") != std::string::npos, 1);
  expect("early argument return recorded", logs.find("handler=implemented status=0xe00002c2") != std::string::npos, 1);
  expect("unsupported return recorded", logs.find("handler=unsupported status=0xe00002c7") != std::string::npos, 1);
  expect("malformed metadata contains no partial decode", logs.find(" shape=malformed status=0\n") != std::string::npos, 1);
  expect("trap does not claim transferred class", logs.find(" dispatch=unknown index=3") != std::string::npos, 1);
  expect("observed selector43 metadata keeps all sizes", logs.find(
         "dispatch=AppleKeyStore type=0 async=0 selector=43 scalar_in=1 inline_in=132 ool_in=0 scalar_out=0 inline_out=0 ool_out=32768 handler=unsupported status=0xe00002c7") != std::string::npos, 1);
  const std::string pid_field = std::string("host_pid=") + std::to_string(getpid());
  expect("auth metadata records explicit host pid", logs.find("AUTH_IOKIT method " + pid_field) != std::string::npos &&
         logs.find("AUTH_IOKIT trap " + pid_field) != std::string::npos, 1);
  expect("experiment suppresses all generic raw bodies", logs.find("io_connect_method body") == std::string::npos &&
         logs.find("IOConnectCall ") == std::string::npos, 1);
  expect("experiment never logs synthetic input bytes", logs.find(secret) == std::string::npos &&
         logs.find(hex_bytes(secret)) == std::string::npos && logs.find("1122334455667788") == std::string::npos &&
         logs.find("8877665544332211") == std::string::npos, 1);
  char address[32];
  snprintf(address, sizeof address, "%llx", static_cast<unsigned long long>(reinterpret_cast<uint64_t>(secret.data())));
  expect("experiment never logs OOL address", logs.find(address) == std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}

static void check_lookup_trace(const char* root) {
  FILE* capture = capture_log(root);
  if (!capture) return;
  const auto query = matching_request("com_apple_driver_FairPlayIOKit", true);
  auth_trace::start("/usr/libexec/adid", 1);
  g_log_mask = 0;
  expect("miss without diagnostics", ask(2880, 0, query, nullptr, mig::Kobj::kIoMain), kNotFound);
  g_log_mask = static_cast<uint32_t>(Log::kAuthOrigin);
  expect("miss with diagnostics", ask(2880, 0, query, nullptr, mig::Kobj::kIoMain), kNotFound);
  std::vector<uint32_t> ports;
  expect("empty set with diagnostics", ask(2881, 0, query, nullptr, mig::Kobj::kIoMain, &ports), 0);
  if (ports.size() == 1 && ports.front() >= 0x4000) {
    const auto iter = ports.front() - 0x4000;
    expect("trace the exhausted lookup", ask(2802, iter, "", nullptr, mig::Kobj::kIoIterator), kNoDevice);
    std::string valid;
    expect("exhausted iterator is valid", ask(2834, iter, "", &valid, mig::Kobj::kIoIterator), 0);
    expect("validity bit", valid.size() == 4 && u32At(valid, 0) == 1, 1);
    expect("trace the reset", ask(2803, iter, "", nullptr, mig::Kobj::kIoIterator), 0);
  } else ++failures;
  const auto ordinary = matching_request("MissingService", true);
  expect("ordinary empty set", ask(2881, 0, ordinary, nullptr, mig::Kobj::kIoMain, &ports), 0);
  if (ports.size() == 1 && ports[0] >= 0x4000)
    expect("ordinary end", ask(2802, ports[0] - 0x4000, "", nullptr, mig::Kobj::kIoIterator), kNoDevice);
  else ++failures;
  auth_trace::start("/usr/libexec/akd", 2);
  expect("unrelated role still gets a miss", ask(2880, 0, query, nullptr, mig::Kobj::kIoMain), kNotFound);
  const auto logs = captured_log(capture);
  const std::string prefix = "NETFIX_IO_MATCH role=adid method=";
  const std::string single = prefix + "2880 field=IOProviderClass service=0 tree=0 result=not-found capped=0";
  const std::string many = prefix + "2881 field=IOProviderClass service=0 tree=0 result=empty-iterator capped=0";
  const std::string end = "channel=iterator event=iter_end capped=0";
  expect("only the requested family marks an end",
         logs.find(end) != std::string::npos && logs.find(end) == logs.rfind(end), 1);
  expect("reset and validity trace", logs.find("channel=iterator event=iter_reset") != std::string::npos &&
         logs.find("channel=iterator event=iter_valid") != std::string::npos, 1);
  expect("no item from empty iterator", logs.find("event=iter_item") == std::string::npos, 1);
  expect("missing class status", logs.find(single) != std::string::npos, 1);
  expect("empty collection status", logs.find(many) != std::string::npos, 1);
  expect("trace only for enabled adid", logs.find(single) == logs.rfind(single), 1);
  expect("no raw class in match trace", logs.find("com_apple_driver_FairPlayIOKit") == std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}

// Exercise the lookup/open overlap from tiann/iDroid #1541 using this fork's
// separate connection handles. Only the mock IPC name table is serialized.
struct ParallelMatch {
  std::atomic<int> ready{}, missing{}, wrong{}, bad_end{};
  std::atomic<bool> go{};
};
struct Worker { ParallelMatch* state; int number; };
static constexpr int kWorkers = 8, kRounds = 4000;

static void* match_worker(void* raw) {
  using K = mig::Kobj;
  auto& w = *static_cast<Worker*>(raw);
  const bool want_empty = (w.number & 1) != 0;
  auto query = matching_request(want_empty ? "MissingService" : "TestService", true);
  std::string open;
  put32(open, 0);
  std::vector<uint32_t> ports;
  const unsigned node = want_empty ? 0 : 1;
  ++w.state->ready;
  while (!w.state->go.load()) sched_yield();
  for (int i = 0; i < kRounds; ++i) {
    if (ask(2881, 0, query, nullptr, K::kIoMain, &ports) || ports.size() != 1 || ports[0] < 0x4000) {
      ++w.state->missing;
      continue;
    }
    const auto iter = ports.front() - 0x4000;
    if (!want_empty && (ask(2802, iter, "", nullptr, K::kIoIterator, &ports) ||
                        ports.size() != 1 || ports.front() != 0x4001)) ++w.state->missing;
    if (ask(2802, iter, "", nullptr, K::kIoIterator, &ports) != kNoDevice || !ports.empty())
      ++w.state->bad_end;
    if (ask(2862, node, open, nullptr, K::kIoObject, &ports) || ports.size() != 1 || ports.front() < 0x8000) {
      ++w.state->wrong;
      continue;
    }
    uint64_t index = 0;
    if (ipc::kobject_of(ports.front(), &index) != K::kIoConnect ||
        ask(2817, index, "", nullptr, K::kIoConnect, &ports) || ports.size() != 1 ||
        ports.front() != 0x4000 + node) ++w.state->wrong;
  }
  return nullptr;
}

static void check_parallel_registry(const char*) {
  ParallelMatch shared;
  Worker worker[kWorkers];
  pthread_t threads[kWorkers];
  int created = 0;
  for (; created < kWorkers; ++created) {
    worker[created] = {&shared, created};
    if (pthread_create(&threads[created], nullptr, match_worker, &worker[created]) != 0) break;
  }
  while (shared.ready.load() < created) sched_yield();
  shared.go.store(true);
  for (int i = 0; i < created; ++i)
    if (pthread_join(threads[i], nullptr)) ++failures;
  expect("parallel workers", created, kWorkers);
  expect("parallel mismatched iterators", shared.missing.load(), 0);
  expect("parallel exhausted iterator errors", shared.bad_end.load(), 0);
  expect("parallel mismatched connections", shared.wrong.load(), 0);
}

// All clients share the same one-element cursor. Only one can consume the item.
static void check_shared_cursor(const char*) {
  using K = mig::Kobj;
  std::vector<uint32_t> ports;
  if (ask(2881, 0, matching_request("TestService", true), nullptr, K::kIoMain, &ports) ||
      ports.size() != 1 || ports[0] < 0x4000) { ++failures; return; }
  struct Cursor {
    uint64_t index;
    std::atomic<int> ready{}, found{}, end{};
    std::atomic<bool> go{};
  } cursor{ports[0] - 0x4000u};
  auto consume = [](void* arg) -> void* {
    auto& c = *static_cast<Cursor*>(arg);
    std::vector<uint32_t> items;
    ++c.ready;
    while (!c.go.load()) sched_yield();
    const auto status = ask(2802, c.index, "", nullptr, K::kIoIterator, &items);
    if (!status && items.size() == 1 && items[0] == 0x4001) ++c.found;
    if (status == kNoDevice && items.empty()) ++c.end;
    return nullptr;
  };
  pthread_t t[kWorkers];
  int created = 0;
  while (created < kWorkers && !pthread_create(&t[created], nullptr, consume, &cursor)) ++created;
  while (cursor.ready.load() < created) sched_yield();
  cursor.go.store(true);
  for (int i = 0; i < created; ++i)
    if (pthread_join(t[i], nullptr)) ++failures;
  expect("one shared cursor winner", cursor.found.load(), 1);
  expect("all other callers see end", cursor.end.load(), kWorkers - 1);
}

#ifdef IDROID_IOKIT_LAB
static void check_lab_service(const char* root, bool client) {
  using K = mig::Kobj;
  expect("lab refuses unknown mode", fp_lab::select("invalid"), 0);
  expect("lab explicit mode", fp_lab::select(client ? "read-only" : "registry"), 1);
  expect("lab forbids second mode", fp_lab::select("registry"), 0);
  fp_lab::init();
  FILE* capture = capture_log(root);
  if (!capture) return;
  auth_trace::start("/usr/libexec/adid", 1);
  g_log_mask = static_cast<uint32_t>(Log::kAuthOrigin);
  std::vector<uint32_t> ports;
  std::string payload, open;
  put32(open, 0);
  expect("lab enumerate family", ask(2881, 0, matching_request(fp_lab::kFamily, true),
                                      nullptr, K::kIoMain, &ports), 0);
  if (ports.size() != 1 || ports[0] < 0x4000) { ++failures; fclose(capture); return; }
  const auto iter = ports.front() - 0x4000;
  expect("lab consume service", ask(2802, iter, "", nullptr, K::kIoIterator, &ports), 0);
  if (ports.size() != 1 || ports[0] < 0x4000) { ++failures; fclose(capture); return; }
  const auto service = ports.front();
  const auto node = service - 0x4000;
  expect("lab exactly one service", ask(2802, iter, "", nullptr, K::kIoIterator), kNoDevice);
  expect("lab concrete class", ask(2800, node, "", &payload), 0);
  expect("lab own class name", payload.size() > 8 && payload.find(fp_lab::kClass) == 8, 1);
  std::string property;
  putCStr(property, "iDroidProtectedOperations");
  put32(property, 32);
  expect("lab read capabilities", ask(2812, node, property, &payload), 0);
  expect("lab protected capabilities disabled", payload.size() >= 7 && payload.substr(4, 2) == "No", 1);
  expect("lab read-only properties", ask(2828, node, ""), kIOReturnUnsupported);
  expect("lab invalid open shape", ask(2862, node, "", nullptr, K::kIoObject, &ports), kBadArgument);
  expect("lab invalid open no port", ports.empty(), 1);
  std::string other;
  put32(other, 123);
  expect("lab unknown type", ask(2862, node, other, nullptr, K::kIoObject, &ports), kIOReturnUnsupported);
  expect("lab unknown type no port", ports.empty(), 1);
  const auto status = ask(2862, node, open, &payload, K::kIoObject, &ports);
  if (!client) {
    expect("lab enumeration only", status, kIOReturnUnsupported);
    expect("lab no connection advertised", ports.empty() && payload.empty(), 1);
  } else {
    expect("lab metadata open", status, 0);
    if (ports.size() != 1 || ports[0] < 0x8000) { ++failures; fclose(capture); return; }
    const auto port = ports[0];
    const uint64_t id = connection_data(port);
    expect("lab independent routing", fp_lab::routed(id) && !acm_context_bridge::is_connection(id)
           && !(id & gpu::kEventPortTag), 1);
    expect("lab client reference", ask(2817, id, "", nullptr, K::kIoConnect, &ports), 0);
    expect("lab same service", ports.size() == 1 && ports[0] == service, 1);
    expect("lab client class", ask(2800, id, "", &payload, K::kIoConnect), 0);
    expect("lab own client name", payload.size() > 8 && payload.find(fp_lab::kClient) == 8, 1);
    for (uint32_t method : {2865u, 2866u, 2821u, 2863u, 2867u, 2899u}) {
      expect("lab unavailable operation", ask(method, id, "NEVER_COPY_TEST_BODY", &payload,
             K::kIoConnect, &ports), kIOReturnUnsupported);
      expect("lab no data or descriptor", payload.empty() && ports.empty(), 1);
    }
    uint64_t trap[8] = {port, 0};
    expect("lab denies direct traps", static_cast<int32_t>(iokit::user_client_trap(trap)), kIOReturnUnsupported);
    expect("lab close", ask(2816, id, "", nullptr, K::kIoConnect), 0);
    expect("lab closed reference", ask(2817, id, "", nullptr, K::kIoConnect, &ports), kBadArgument);
    expect("lab closed no port", ports.empty(), 1);
    expect("lab repeated close", ask(2816, id, "", nullptr, K::kIoConnect), kBadArgument);
    expect("lab reopen", ask(2862, node, open, nullptr, K::kIoObject, &ports), 0);
    if (ports.size() == 1) {
      auto second = connection_data(ports[0]);
      fp_lab::last_right(id);
      expect("lab new generation survives old close", second != id && fp_lab::handles->contains(second), 1);
      fp_lab::last_right(second);
      expect("lab last right released", !fp_lab::handles->contains(second), 1);
    } else ++failures;
    std::vector<uint64_t> all;
    for (unsigned i = 0; i < fp_lab::kCapacity; ++i) all.push_back(fp_lab::handles->acquire());
    expect("lab finite capacity", all.back() && !fp_lab::handles->acquire(), 1);
    expect("lab fails closed when full", ask(2862, node, open, &payload, K::kIoObject, &ports),
           kIOReturnNoResources);
    expect("lab full returns nothing", payload.empty() && ports.empty(), 1);
    for (auto live : all) fp_lab::last_right(live);
  }
  const auto logs = captured_log(capture);
  expect("lab only fixed categories", logs.find("NEVER_COPY_TEST_BODY") == std::string::npos &&
         logs.find(fp_lab::kFamily) == std::string::npos && logs.find("event=fp_publish ") != std::string::npos, 1);
  if (client) expect("lab method rejected marker", logs.find("event=fp_method_denied ") != std::string::npos, 1);
  close(kLogFd);
  fclose(capture);
}
#endif

static void run_child(const char* label, void (*check)(const char*), const char* root) {
  fflush(stdout);
  const pid_t child = fork();
  if (child == 0) {
    failures = 0;  // Only failures of this child affect its exit status.
    check(root);
    fflush(stdout);
    _exit(failures != 0);
  }
  int status = 0;
  pid_t waited = -1;
  if (child < 0) {
    fprintf(stderr, "FAIL %s fork: errno=%d\n", label, errno);
  } else {
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited < 0) fprintf(stderr, "FAIL %s waitpid: errno=%d\n", label, errno);
    else if (WIFSIGNALED(status)) fprintf(stderr, "FAIL %s child: signal=%d\n", label, WTERMSIG(status));
    else if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
      fprintf(stderr, "FAIL %s child: exit=%d\n", label, WEXITSTATUS(status));
  }
  expect(label, waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0, 1);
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

  // A property fixture and two authentication IOKit dispatch fixtures. No firmware.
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
      {"children", Val::arrOf({service,
#ifdef IDROID_IOKIT_LAB
          Val::dictOf({{"name", Val("IOResources")}, {"class", Val("IOResources")},
              {"chain", Val::arrOf({Val("IOResources"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
              {"id", Val(5)}, {"planes", Val(1)}, {"props", Val::dictOf({})}, {"children", Val::arrOf({})}}),
#endif
          Val::dictOf({{"name", Val("AppleKeyStore")}, {"class", Val("AppleKeyStore")},
              {"chain", Val::arrOf({Val("AppleKeyStore"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
              {"id", Val(3)}, {"planes", Val(1)}, {"props", Val::dictOf({})}, {"children", Val::arrOf({})}}),
          Val::dictOf({{"name", Val("AppleSEPManager")}, {"class", Val("AppleSEPManager")},
              {"chain", Val::arrOf({Val("AppleSEPManager"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
              {"id", Val(4)}, {"planes", Val(1)}, {"props", Val::dictOf({})}, {"children", Val::arrOf({})}})})},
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

  expect("ACM modes default OFF", !acm_audit::enabled && !acm_context_bridge::enabled, 1);
#ifdef IDROID_IOKIT_LAB
  expect("lab off by default", fp_lab::mode == fp_lab::Mode::Off && fp_lab::handles == nullptr, 1);
  run_child("lab enumeration", [](const char* r){ check_lab_service(r, false); }, root);
  run_child("lab read-only", [](const char* r){ check_lab_service(r, true); }, root);
#endif
  run_child("parallel first registry load", check_parallel_registry, root);
  run_child("shared iterator cursor", check_shared_cursor, root);
  run_child("audit probe child", check_acm_probe, root);
  run_child("experimental context child", check_acm_context, root);
  run_child("transferred context child", check_acm_transfer, root);
  run_child("conflicting modes child", check_acm_conflict, root);
  run_child("auth IOKit legacy behavior child", check_auth_io_legacy, root);
  run_child("auth IOKit safe metadata child", check_auth_io_metadata, root);
  expect("ACM absent with default OFF", find_acm(kNotFound), 0);
  check_matching_contract();
  run_child("matching diagnostic", check_lookup_trace, root);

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
