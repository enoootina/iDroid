// SPDX-License-Identifier: GPL-3.0-or-later
#include "duo_boot.h"
#include "duo_cache.h"
#include "duo_dispatch.h"
#include "duo_image.h"
#include "duo_placement.h"
#include "duo_segments.h"
#include "darwin.h"
#include "fileport.h"
#include "log.h"
#include "path.h"
#include "trap.h"
#include "vm.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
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
};

struct BootSession {
  SystemTrustCache trust;
  CacheSet cache;
  std::vector<Segment> mappings;
  PlacedImage program, linker;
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
      return file->image.fetch(file->image.min_address() + (pc - file->base), word, error);
  }
  const auto& maps = boot.mappings;
  auto it = std::upper_bound(maps.begin(), maps.end(), pc,
      [](uint64_t address, const Segment& seg) { return address < seg.address; });
  if (it != maps.begin()) {
    const Segment& seg = *--it;
    uint64_t offset = pc - seg.address;
    if (seg.init_prot == (PROT_READ | PROT_EXEC) && seg.size >= sizeof word &&
        !(pc & 3) && offset <= seg.size - sizeof word && seg.part_index < boot.cache.parts.size()) {
      const auto& part = boot.cache.parts[seg.part_index];
      return part.pages.read(part.fd, seg.file_offset + offset,
                             {reinterpret_cast<uint8_t*>(&word), sizeof word}, error);
    }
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

bool access_stack(void* cookie, uint64_t address, void* bytes, size_t count, bool write,
                  std::string& error) {
  const auto& boot = *static_cast<const BootSession*>(cookie);
  if (!count || address < boot.stack_lo || address >= boot.stack_hi || count > boot.stack_hi - address) {
    error = "bootstrap data access outside the mapped main stack";
    return false;
  }
  // build_stack owns this entire private RW range for the duration of this
  // single-threaded bootstrap. Only untagged addresses in that new untagged
  // mapping are accepted. The bootstrap cannot retag or remap it.
  auto* slot = reinterpret_cast<void*>(address);
  if (write) memcpy(slot, bytes, count);
  else memcpy(bytes, slot, count);
  return true;
}

}  // namespace

void reset_boot() { session.reset(); }

void prepare_boot_cache(const char* guest_dir, loader::SharedCache& metadata) {
  auto next = std::make_unique<BootSession>();
  char host[path::kMax], trust_path[path::kMax];
  if (path::resolve(guest_dir, true, host) || path::resolve(system_trust_path, true, trust_path))
    fatal("Duo: cannot resolve cache or release trust metadata");
  int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
  int trust_fd = open(trust_path, flags);
  if (trust_fd < 0) fatal("Duo system trust cache: %s", strerror(errno));
  bool pinned = next->trust.load(trust_fd);
  close(trust_fd);
  if (!pinned) fatal("Duo system trust cache: release digest mismatch or invalid format");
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
                    uint64_t stack_guard) {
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
  int fd = private_fd(open(host, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  if (fd < 0) return darwin::err(errno);
  struct stat st{};
  if (fstat(fd, &st)) { int err = darwin::err(errno); close(fd); return err; }
  uint32_t dev = static_cast<uint32_t>(trap::volume_dev(fd));
  std::string error;
  if (!file.image.load(fd, filetype, session->trust, error)) {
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
  ReturnFrame frame{};
  frame.pc = entry_pc;
  frame.sp = sp;
  // Use only the branch type from the verified initial thread state. The
  // executable does not establish a guest GCS policy or PAC key/address format.
  frame.btype = session->linker.image.initial_btype();
  std::string error;
  run_bootstrap(frame, session.get(), fetch, error, access_stack, note_retired);
  fatal("Duo bootstrap stopped: %s", error.c_str());
}
}  // namespace idroid::duo
