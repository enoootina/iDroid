// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "duo_pages.h"
#include "duo_system_root.h"

namespace idroid::duo {

// Signed Mach-O file backing for the unmodified bootstrap executables. All
// addresses are preferred (before slide). No host executable mapping exists.
bool identify_boot_volume(int fd);
inline constexpr char kMissingVolumeProvenance[] =
    "Duo category 2: system or authorized authenticated APFS volume provenance unavailable";

class BootImage {
 public:
  BootImage() = default;
  BootImage(const BootImage&) = delete;
  BootImage& operator=(const BootImage&) = delete;
  ~BootImage();

  // Takes ownership of the descriptor, including on failure. A failed load
  // leaves the image empty. Only MH_EXECUTE and MH_DYLINKER are accepted.
  bool load(int owned_fd, uint32_t filetype, const SystemTrustCache& trust, std::string& error, bool kernel_parent = false);
#ifdef IDROID_DUO_SYSTEM_ROOT
  bool open_system(const SystemRoot& root, bool linker, const SystemTrustCache& trust, std::string& error);
#endif
  uint64_t header_address() const { return header_; }
  bool has_entry() const { return has_entry_; }
  uint64_t entry_address() const { return entry_; }
  uint64_t min_address() const { return minimum_; }
  uint64_t end_address() const { return end_; }
  const CdHash& cdhash() const { return cdhash_; }
  bool position_independent() const { return pie_; }
  // BTYPE recorded in the verified linker's ARM_THREAD_STATE64 initial CPSR.
  // 0xff means no such thread state was established by this loader.
  uint8_t initial_btype() const { return initial_btype_; }
  bool fetch(uint64_t unslid_pc, uint32_t& word, std::string& error) const;
  // Read within one immutable, readable segment. The destination is updated
  // only after verification of every requested file-backed byte.
  bool read_data(uint64_t unslid_address, std::span<uint8_t> out, std::string& error) const;

 private:
  struct Mapping {
    uint64_t address, size, offset, file_size;
    bool executable, immutable_readable;
  };
  const Mapping* mapping_at(uint64_t address) const;
  void clear();
  bool parse(uint32_t filetype, const SystemTrustCache& trust, std::string& error, bool kernel_parent);
#ifdef IDROID_DUO_SYSTEM_ROOT
  const SystemRoot* system_root_ = nullptr;
#endif
  int fd_ = -1;
  CodePages pages_;
  CdHash cdhash_{};
  bool pie_ = false;
  bool has_entry_ = false;
  uint8_t initial_btype_ = 0xff;
  uint64_t header_ = 0, entry_ = 0, minimum_ = 0, end_ = 0;
  std::vector<Mapping> mappings_;
};

}  // namespace idroid::duo
