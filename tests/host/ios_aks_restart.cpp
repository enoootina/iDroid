// SPDX-License-Identifier: GPL-3.0-or-later
#include <fstream>
#include <iterator>
#ifdef BASELINE
#include "aks.h"
#else
#include "ios_aks.h"
#endif
using namespace idroid::aks;
int main(int argc, char** argv) {
  if (argc != 4) return 2;
  const std::string mode = argv[1], root = argv[2];
#ifdef BASELINE
  if (!init_master_key(root.c_str())) return 3;
#else
  uint64_t handle = 123;
  if (ios_system_handle({}, handle) != kReturnError || handle != 123) return 20;
  const auto status = init_ios_store(root.c_str());
  puts(status);
  if (mode == "refuse") return master_key_ready() ? 4 : 0;
  if (!master_key_ready()) return 5;
  if (ios_system_handle({},handle) || handle != 0) return 21;
  handle = 123;
  if (ios_system_handle({0},handle) || handle != 0) return 22;
  if (ios_system_handle({501},handle) != kReturnNotFound ||
      ios_system_handle({0,0},handle) != kReturnBadArgument) return 23;
  if (mode == "reload" && strcmp(status, "verified")) return 6;
  if (mode == "upgrade" && strcmp(status, "enrolled existing key")) return 7;
#endif
  const uint8_t sample[32] = "synthetic iOS restart test";
  std::vector<uint8_t> data, result;
  if (mode == "write") {
    if (wrap_key(0, 6, sample, sizeof sample, data) != kReturnSuccess) return 8;
    std::ofstream out(argv[3], std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
    out.close();
    return out ? 0 : 9;
  }
  std::ifstream in(argv[3], std::ios::binary);
  data.assign(std::istreambuf_iterator<char>(in), {});
  if (unwrap_key(0, 6, data.data(), data.size(), result) != kReturnSuccess)
    return mode == "isolated" ? 0 : 10;
  return mode == "isolated" || result.size() != sizeof sample ||
         memcmp(result.data(), sample, sizeof sample) != 0;
}
