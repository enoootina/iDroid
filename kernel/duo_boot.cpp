// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_boot.h"
#include "duo_cache.h"
#include "duo_dispatch.h"
#include "duo_image.h"
#include "duo_open.h"
#include "duo_placement.h"
#ifdef IDROID_DUO_SYSTEM_ROOT
#include "identity.h"
#include "commpage.h"
#include "duo_guest_pac.h"
#include "ipc.h"
#include "mig.h"
#include "proc.h"
#include "shm.h"
#endif
#include "duo_segments.h"
#include "darwin.h"
#include "fileport.h"
#include "log.h"
#include "path.h"
#include "trap.h"
#include "vm.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <span>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::duo {
namespace {
struct PlacedImage {
  BootImage image;
  uint64_t base = 0;
  bool logged_entry = false;
  std::string path;
  uint64_t size() const { return image.end_address() - image.min_address(); }
  bool covers(uint64_t pc) const { return base && pc >= base && pc - base < size(); }
  uint64_t relocated(uint64_t address) const { return base + (address - image.min_address()); }
  uint64_t unslid(uint64_t address) const { return image.min_address() + (address - base); }
};

struct BootSession {
#ifdef IDROID_DUO_SYSTEM_ROOT
  GuestPac pac;
  std::unique_ptr<SystemRoot> system_root;
#endif
  int root_fd = -1;
  ~BootSession() { if (root_fd >= 0) close(root_fd); }
  SystemTrustCache trust, executable_trust;
  CacheSet cache;
  std::vector<Segment> mappings;
  PlacedImage program, linker;
  bool logged_return = false;
  bool logged_clock_trap = false;
  uint64_t stack_lo = 0, stack_hi = 0;
};
std::unique_ptr<BootSession> session;

template <class T> T get_field(const uint8_t* bytes, size_t offset) {
  T value;
  memcpy(&value, bytes + offset, sizeof value);
  return value;
}

// Retain the same open file description, in the range reserved to ikernel.
int private_fd(int fd) {
  if (fd < 0 || fd >= fileport::kPrivate) return fd;
  int result = fcntl(fd, F_DUPFD_CLOEXEC, fileport::kPrivate);
  int saved = errno;
  close(fd);
  if (result < 0) errno = saved;
  return result;
}

bool fetch(void* cookie, uint64_t pc, uint32_t& word, std::string& error) {
  const auto& boot = *static_cast<const BootSession*>(cookie);
  for (const PlacedImage* file : {&boot.linker, &boot.program}) {
    if (file->covers(pc))
      return file->image.fetch(file->unslid(pc), word, error);
  }
  const Segment* seg = segment_containing(boot.mappings, pc, sizeof word);
  if (seg && seg->init_prot == (PROT_READ | PROT_EXEC) && !(pc & 3) &&
      seg->part_index < boot.cache.parts.size()) {
    const auto& part = boot.cache.parts[seg->part_index];
    return part.pages.read(part.fd, seg->file_offset + (pc - seg->address),
                           {reinterpret_cast<uint8_t*>(&word), sizeof word}, error);
  }
  error = "no verified executable file backing at guest address";
  return false;
}

// Mapped files, fetched opcodes and creation of a PID are not witnesses that
// an image has started executing. Record the signed entry only after retire.
void note_retired(void* cookie, uint64_t pc) {
  auto& boot = *static_cast<BootSession*>(cookie);
  for (PlacedImage* file : {&boot.linker, &boot.program}) {
    if (file->logged_entry || !file->image.has_entry() || !file->covers(pc) ||
        pc != file->relocated(file->image.entry_address())) continue;
    file->logged_entry = true;
    if (file == &boot.program && file->path == "/sbin/launchd") logf("LAUNCHD_EXECUTED=1");
    const auto& id = file->image.cdhash();
    char hex[2 * sizeof(CdHash) + 1];
    constexpr char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < id.size(); ++i) {
      hex[2*i] = digits[id[i] >> 4];
      hex[2*i + 1] = digits[id[i] & 15];
    }
    hex[2 * id.size()] = 0;
    logf("ikernel: Duo retired entry instruction: image=%s pc=%#llx cdhash=%s",
         file->path.c_str(), static_cast<unsigned long long>(pc), hex);
  }
}

bool access_memory(void* cookie, uint64_t address, void* bytes, size_t count, bool write,
                   std::string& error) {
  const auto& boot = *static_cast<const BootSession*>(cookie);
  if (count && address >= boot.stack_lo && address < boot.stack_hi && count <= boot.stack_hi - address) {
    // build_stack owns this untagged RW range throughout single-threaded bootstrap.
    auto* slot = reinterpret_cast<void*>(address);
    if (write) memcpy(slot, bytes, count);
    else memcpy(bytes, slot, count);
    return true;
  }
  if (write) {
    error = "bootstrap data write outside the mapped main stack";
    return false;
  }
#ifdef IDROID_DUO_SYSTEM_ROOT
  if (boot.system_root && address >= vm::kCommpage && address - vm::kCommpage < vm::kPage &&
      count <= vm::kPage - (address - vm::kCommpage)) {
    memcpy(bytes, reinterpret_cast<const void*>(address), count);
    return true;
  }
#endif
  std::span<uint8_t> out(static_cast<uint8_t*>(bytes), count);
  for (const PlacedImage* file : {&boot.linker, &boot.program})
    if (file->covers(address)) return file->image.read_data(file->unslid(address), out, error);
  return read_staged_data(boot.mappings, address, out, error);
}

}  // namespace

void reset_boot() { session.reset(); }

#ifdef IDROID_DUO_SYSTEM_ROOT
int boot_system_volume(int volume, int archive) {
  log_init();
  auto boot = std::make_unique<BootSession>();
  boot->system_root = std::make_unique<SystemRoot>(volume, archive);
  if (!*boot->system_root) {
    logf("DUO_STOP_STAGE=system_volume LAUNCHD_EXECUTED=0 PAUTH_LR_RETURN_RETIRED=0");
    return 1;
  }
  int fd = boot->system_root->open("StaticTrustCache");
  if (fd < 0) return 1;
  bool trusted = boot->executable_trust.load(fd, TrustDomain::system_volume);
  close(fd);
  if (!trusted) { logf("DUO_STOP_REASON=STATIC_TRUST_CACHE"); return 1; }
  identity::use_release_duo();
  path::set_root(".");
  vm::reserve_all();
  // The interpreted CPU obtains its virtual timebase through the Mach clock trap.
  commpage::install(false);
  shm::init();
  ipc::init(1);
  proc::init_first(1);
  const uint32_t main_thread_port = ipc::kobject_port(mig::Kobj::kThread, 0);
  if (!main_thread_port) { logf("DUO_STOP_REASON=THREAD_PORT"); return 1; }
  loader::Image exe{};
  for (bool linker : {false, true}) {
    auto& file = linker ? boot->linker : boot->program;
    file.path = linker ? "/usr/lib/dyld" : "/sbin/launchd";
    std::string error;
    if (!file.image.open_system(*boot->system_root, linker, boot->executable_trust, error)) {
      logf("DUO_STOP_STAGE=image file=%s error=%s LAUNCHD_EXECUTED=0 PAUTH_LR_RETURN_RETIRED=0",
           file.path.c_str(), error.c_str());
      return 1;
    }
    file.base = reserve_image_span(file.image.min_address(), file.image.end_address(), linker,
                                   file.image.position_independent(), loader::main_stack_guard());
    if (!file.base) { logf("DUO_STOP_REASON=IMAGE_PLACEMENT file=%s", file.path.c_str()); return 1; }
    if (!linker) {
      exe.mh = file.relocated(file.image.header_address());
      exe.ino = 0x0fffffff0008574aULL;
      exe.has_cdhash = true;
      memcpy(exe.cdhash, file.image.cdhash().data(), sizeof exe.cdhash);
    }
  }
  if (!boot->pac.initialize()) {
    logf("DUO_STOP_STAGE=guest_key_initialization errno=%d", errno);
    return 1;
  }
  session = std::move(boot);
  const char* argv[] = {"/sbin/launchd", nullptr};
  const char* envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", nullptr};
  uint64_t lo, hi;
  const uint64_t sp = loader::build_stack(exe, argv[0], 1, argv, envp, &lo, &hi, main_thread_port);
  const auto& linker = session->linker;
  const uint64_t entry = linker.relocated(linker.image.entry_address());
  logf("DUO_START_IMAGE=/usr/lib/dyld PC=%#llx SP=%#llx", (unsigned long long)entry, (unsigned long long)sp);
  enter_bootstrap(entry, sp, lo, hi);
}
#endif

void prepare_boot_cache(const char* guest_dir, loader::SharedCache& metadata) {
  auto next = std::make_unique<BootSession>();
  char host[path::kMax], trust_path[path::kMax];
  if (path::resolve(guest_dir, true, host) || path::resolve(system_trust_path, true, trust_path))
    fatal("Duo: cannot resolve cache or release trust metadata");
  int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
  next->root_fd = private_fd(open(path::root(), flags | O_DIRECTORY));
  if (next->root_fd < 0) fatal("Duo system root directory: %s", strerror(errno));
  int trust_fd = open(trust_path, flags);
  if (trust_fd < 0) fatal("Duo system trust cache: %s", strerror(errno));
  bool pinned = next->trust.load(trust_fd);
  close(trust_fd);
  if (!pinned) fatal("Duo system trust cache: release digest mismatch or invalid format");
  if (path::resolve(static_trust_path, true, trust_path)) fatal("Duo: missing system volume trust metadata");
  int static_fd = open(trust_path, flags);
  if (static_fd < 0) fatal("Duo static trust cache: %s", strerror(errno));
  pinned = next->executable_trust.load(static_fd, TrustDomain::system_volume);
  close(static_fd);
  if (!pinned) fatal("Duo static trust cache: release digest mismatch or invalid format");
  int dir = open(host, flags | O_DIRECTORY);
  if (dir < 0) fatal("Duo cache directory: %s", strerror(errno));
  std::string error;
  bool opened = open_verified_cache_set(dir, next->trust, next->cache, error);
  close(dir);
  if (!opened) fatal("Duo shared cache: %s", error.c_str());
  for (auto& part : next->cache.parts) {
    part.fd = private_fd(part.fd);
    if (part.fd < 0) fatal("Duo: cannot retain verified cache descriptor: %s", strerror(errno));
    if (!part.pages.check_all(part.fd, error)) fatal("Duo cache %s: %s", part.name.c_str(), error.c_str());
  }
  const auto& main = next->cache.parts.front();
  std::array<uint8_t, 0xf0> header{};
  struct stat st{};
  if (!main.pages.read(main.fd, 0, header, error)) fatal("Duo cache header: %s", error.c_str());
  if (fstat(main.fd, &st)) fatal("Duo cache descriptor: %s", strerror(errno));
  if (!stage_segments(next->cache, next->mappings, error)) fatal("Duo cache mappings: %s", error.c_str());
  if (!rebase_segments(next->cache, next->mappings, error)) {
    for (const auto& seg : next->mappings) vm::release(seg.address, seg.size);
    fatal("Duo cache relocations: %s", error.c_str());
  }
  metadata = {};
  metadata.base = get_field<uint64_t>(header.data(), 0xe0);
  metadata.size = get_field<uint64_t>(header.data(), 0xe8);
  metadata.dyld_mh = get_field<uint64_t>(header.data(), 0x78);
  metadata.dyld_entry = get_field<uint64_t>(header.data(), 0x80);
  memcpy(metadata.uuid, main.uuid.data(), main.uuid.size());
  metadata.dev = static_cast<uint32_t>(trap::volume_dev(main.fd));
  metadata.ino = st.st_ino;
  session = std::move(next);
}

int open_boot_image(const char* guest_path, uint32_t filetype, loader::Image& result,
                    uint64_t stack_guard, bool initial_kernel_exec) {
  result = {};
  constexpr int bad_image = 8;  // Darwin ENOEXEC
  if (!session || (filetype != 2 && filetype != 7)) return bad_image;
  bool dylinker = filetype == 7;
  auto& file = dylinker ? session->linker : session->program;
  if (file.base) return darwin::EBUSY_;
  char host[path::kMax], canonical[path::kMax];
  if (int err = path::resolve(guest_path, true, host, canonical)) return err;
  trap::VolumeAccess opening(host);
  if (!opening) return darwin::EBUSY_;
  const char* boot_name = dylinker ? "/usr/lib/dyld" : "/sbin/launchd";
  bool fixed_name = !strcmp(guest_path, boot_name);
  if (fixed_name && strcmp(canonical, boot_name)) return bad_image;
  int fd = private_fd(fixed_name ? open_system_boot_file(session->root_fd, dylinker)
                                 : open(host, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  if (fd < 0) return darwin::err(errno);
  struct stat st{};
  if (fstat(fd, &st)) { int err = darwin::err(errno); close(fd); return err; }
  uint32_t dev = static_cast<uint32_t>(trap::volume_dev(fd));
  std::string error;
  if (!file.image.load(fd, filetype, session->executable_trust, error, initial_kernel_exec && fixed_name && !dylinker)) {
    logf("ikernel: Duo %s: %s", guest_path, error.c_str());
    return bad_image;
  }
  file.base = reserve_image_span(file.image.min_address(), file.image.end_address(), dylinker,
                                 file.image.position_independent(), stack_guard);
  if (!file.base) return darwin::ENOMEM_;
  file.path = canonical;
  result.mh = file.relocated(file.image.header_address());
  if (dylinker) result.entry = file.relocated(file.image.entry_address());
  result.dev = dev;
  result.ino = st.st_ino;
  result.has_cdhash = true;
  memcpy(result.cdhash, file.image.cdhash().data(), sizeof result.cdhash);
  loader::register_file(result.dev, result.ino, canonical);
  return 0;
}

[[noreturn]] void enter_bootstrap(uint64_t entry_pc, uint64_t sp, uint64_t stack_lo, uint64_t stack_hi) {
  if (!session || !session->program.base || !session->linker.base ||
      entry_pc != session->linker.relocated(session->linker.image.entry_address()))
    fatal("Duo: missing verified startup images or incorrect dyld entry");
  if (stack_lo >= stack_hi || !vm::range_in_guest(stack_lo, stack_hi - stack_lo) ||
      sp < stack_lo || sp >= stack_hi || (sp & 15)) fatal("Duo: invalid initial guest stack");
  session->stack_lo = stack_lo;
  session->stack_hi = stack_hi;
  // exec creates a new main thread. Its checked call stack starts empty. The
  // verified Mach-O provides BTYPE; the native PAC context is independent.
  BootstrapThread thread(entry_pc, sp, session->linker.image.initial_btype());
  std::string error;
#ifdef IDROID_DUO_SYSTEM_ROOT
  if (session->system_root) {
    thread.frame.guest_pac = &session->pac;
    thread.frame.pac_mode = PacMode::single;  // Fresh virtual EL0 exec, PSTATE.PACM clear.
    logf("DUO_GUEST_PAC=QARMA5 keys=5 code_va_bits=39");
  }
#endif
  run_bootstrap(thread.frame, session.get(), fetch, error, access_memory, note_retired, &thread.call_stack,
      [](void* cookie, uint64_t pc) {
        auto& boot = *static_cast<BootSession*>(cookie);
        if (!boot.logged_return) {
          boot.logged_return = true;
          logf("PAUTH_LR_RETURN_RETIRED=1 pc=%#llx", static_cast<unsigned long long>(pc));
        }
      }
#ifdef IDROID_DUO_SYSTEM_ROOT
      , [](void* cookie, uint64_t pc, uint64_t x16) -> uint64_t {
        auto& boot = *static_cast<BootSession*>(cookie);
        if (!boot.logged_clock_trap) {
          logf("DUO_SVC PC=%#llx immediate=0x80 x16=%#llx", (unsigned long long)pc, (unsigned long long)x16);
          boot.logged_clock_trap = true;
        }
        return commpage::absolute_time();
      }
#endif
      );
  logf("DUO_STOP_STAGE=guest PC=%#llx LAUNCHD_EXECUTED=%u PAUTH_LR_RETURN_RETIRED=%u",
       static_cast<unsigned long long>(thread.frame.pc),
       static_cast<unsigned>(session->program.logged_entry), static_cast<unsigned>(session->logged_return));
#ifdef IDROID_DUO_SYSTEM_ROOT
  logf("DUO_GUEST_STOP=%s", error.c_str());
  _exit(79);
#else
  fatal("Duo bootstrap stopped: %s", error.c_str());
#endif
}
}  // namespace idroid::duo
