// SPDX-License-Identifier: GPL-3.0-or-later
// Translate Linux UAPI TCP_INFO to XNU bsd/netinet/tcp.h and tcp_private.h.
// Linux has extended this record over time. Only read fields present in the
// returned length; unavailable Darwin metrics stay zero. Never interpret a
// Linux struct as a Darwin struct, or invent successful TCP connections.
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::tcp_info {
struct Host {
  const uint8_t* data;
  size_t size;
  template<class T> T at(size_t offset) const {
    T value{};
    if (offset <= size && sizeof(T) <= size-offset)
      memcpy(&value, data+offset, sizeof value);
    return value;
  }
  uint8_t byte(size_t offset) const { return at<uint8_t>(offset); }
  uint32_t u32(size_t offset) const { return at<uint32_t>(offset); }
  uint64_t u64(size_t offset) const { return at<uint64_t>(offset); }
};
inline uint8_t state(uint8_t linux_state) {
  constexpr uint8_t states[] = {0,4,2,3,6,9,10,0,5,8,1,7,3};
  return linux_state < sizeof states ? states[linux_state] : 0;
}
inline uint32_t segments_bytes(uint32_t segments, uint32_t mss) {
  return static_cast<uint32_t>(std::min(uint64_t(segments)*mss, uint64_t(UINT32_MAX)));
}
// XNU public connection-info is 112 bytes. The private tcp_info is 440
// bytes in the inspected XNU header; earlier callers receive a prefix, as
// in sooptcopyout. All offsets are from LP64 XNU layout, not Linux layout.
inline constexpr size_t kPublicSize = 112, kPrivateSize = 440;
inline void translate(const Host& h, uint32_t send_queue, bool private_info, uint8_t* out) {
  memset(out, 0, private_info ? kPrivateSize : kPublicSize);
  auto put32 = [&](size_t off,uint32_t v){memcpy(out+off,&v,sizeof v);};
  auto put64 = [&](size_t off,uint64_t v){memcpy(out+off,&v,sizeof v);};
  const uint8_t options=h.byte(5)&0xf, scales=h.byte(6);
  const uint32_t flags=(h.byte(1)==3 || h.byte(1)==4)?1u:0u;
  const uint32_t mss=h.u32(16), cwnd=segments_bytes(h.u32(80),mss);
  const uint32_t threshold=segments_bytes(h.u32(76),mss);
  out[0]=state(h.byte(0));
  if (private_info) {
    out[1]=options; out[2]=scales&15; out[3]=scales>>4;
    put32(4,flags); put32(8,h.u32(8)/1000);
    put32(12,mss); put32(16,h.u32(20));
    put32(24,h.u32(68)/1000); put32(28,h.u32(72)/1000);
    put32(32,h.u32(148)/1000);
    put32(36,threshold); put32(40,cwnd); put32(44,h.u32(96));
    put32(48,h.u32(228)); put32(64,send_queue);
    put64(72,h.u32(136)); put64(80,h.u64(200)); put64(88,h.u64(208));
    put64(104,h.u32(140)); put64(112,h.u64(128));
    put32(264,h.u32(224)); put32(276,h.u32(220));
    put64(296,h.u32(100)); put32(304,h.u32(92)/1000);
    put64(424,h.u64(104)); put64(432,h.u64(112));
  } else {
    out[1]=scales&15; out[2]=scales>>4;
    put32(4,options); put32(8,flags); put32(12,h.u32(8)/1000);
    put32(16,mss); put32(20,threshold); put32(24,cwnd);
    put32(28,h.u32(228)); put32(32,send_queue);
    // Linux's newer tcpi_rcv_wnd (when present), not tcpi_rcv_space.
    put32(36,h.u32(232)); put32(44,h.u32(68)/1000); put32(48,h.u32(72)/1000);
    put64(56,h.u32(136)); put64(64,h.u64(200)); put64(72,h.u64(208));
    put64(80,h.u32(140)); put64(88,h.u64(128)); put64(104,h.u32(100));
  }
}
} // namespace idroid::tcp_info
