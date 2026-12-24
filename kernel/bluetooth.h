// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstring>
#include <cstdint>

namespace idroid::bluetooth {

// Set once before launchd, only for a boot with the optional Bluetooth link.
inline const char* socket_path = nullptr;
inline std::atomic<bool> wireless_iap{false};
inline bool daemon(const char* path) { return !strcmp(path, "/usr/sbin/bluetoothd"); }
bool supported(const char* machine, const char* build, const char* socket);

// bluetoothd's VIRT transport on 24B156 opens two paths derived from this
// prefix. See the transport observations in tiann/iDroid#1684.
inline constexpr char kTransport[] = "BT_HCI_TRANSPORT=VIRT:VIRT:/dev/idroid-hci";
inline constexpr char kCommands[] = "/dev/idroid-hci-in";
inline constexpr char kEvents[] = "/dev/idroid-hci-out";

inline constexpr char kMacTty[] = "/dev/cu.BLTH";
inline bool mac_tty_client(const char* exe) {
  return daemon(exe) || !strcmp(exe, "/usr/sbin/BlueTool");
}
bool is_mac_tty(int fd);
int mac_modem_lines(unsigned set, unsigned clear);
int open_mac_tty(int flags, const uint8_t address[6]);
int open_endpoint(bool commands, int flags);

}  // namespace idroid::bluetooth
