// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../kernel/duo_segments.h"
#include "../../kernel/codesign_parse.h"
#include "../../kernel/vm.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace vm = idroid::vm;
using namespace idroid::duo;

namespace {
constexpr uint64_t page = vm::kPage, base = vm::kSharedRegionBase, limit = 2*page;
uint64_t busy = 0;
int mappings = 0;

template<class T> void put(std::vector<uint8_t>& bytes, size_t i, T value) {
  memcpy(bytes.data()+i, &value, sizeof value);
}
void be(std::vector<uint8_t>& bytes, size_t i, uint32_t v) {
  for (size_t j=0; j<4; ++j) bytes[i+j] = v >> (24-8*j);
}
void sign_fixture(std::vector<uint8_t>& bytes) {
  size_t cd = limit+20;
  be(bytes,limit,0xfade0cc0); be(bytes,limit+4,bytes.size()-limit);
  be(bytes,limit+8,1); be(bytes,limit+16,20);
  be(bytes,cd,0xfade0c02); be(bytes,cd+4,bytes.size()-cd); be(bytes,cd+8,0x20400);
  be(bytes,cd+16,88); be(bytes,cd+28,2); be(bytes,cd+32,limit);
  bytes[cd+36]=32; bytes[cd+37]=2; bytes[cd+39]=14;
  for (size_t i=0; i<2; ++i)
    idroid::trap::codesign_parse::sha256(bytes.data()+i*page,page,bytes.data()+cd+88+i*32);
}
std::vector<uint8_t> fixture() {
  std::vector<uint8_t> bytes(limit+20+88+64);
  put(bytes,0x10,0x200u); put(bytes,0x14,2u);
  put(bytes,0xe0,base); put(bytes,0xe8,limit);
  put(bytes,0x138,0x300u); put(bytes,0x13c,2u);
  for(unsigned i=0;i<2;++i){
    size_t b=0x200+32*i, e=0x300+56*i;
    put(bytes,b,base+i*page); put(bytes,b+8,page); put(bytes,b+16,i*page);
    put(bytes,b+24,i?3u:5u); put(bytes,b+28,i?3u:5u);
    memcpy(bytes.data()+e,bytes.data()+b,24);
    memcpy(bytes.data()+e+48,bytes.data()+b+24,8);
  }
  bytes[page]=42;
  sign_fixture(bytes);
  return bytes;
}
void store_bytes(int fd,const std::vector<uint8_t>& bytes) {
  assert(pwrite(fd,bytes.data(),bytes.size(),0)==static_cast<ssize_t>(bytes.size()));
}
bool read_only_private(uint64_t a) {
  FILE* f=fopen("/proc/self/maps","r");
  assert(f);
  char line[1024], prot[5];
  unsigned long long lo,hi;
  bool found=false;
  while (fgets(line,sizeof line,f)) {
    if (sscanf(line,"%llx-%llx %4s",&lo,&hi,prot)==3 && lo<=a && a<hi) {
      found=strcmp(prot,"r--p")==0;
      break;
    }
  }
  fclose(f);
  return found;
}
}

// Exercise the production preparation callback and mremap onto an exclusively
// reserved address. Stand in only for the process-wide guest allocator.
namespace idroid::vm {
int map_prepared(uint64_t* addr,uint64_t size,uint64_t mask,uint32_t flags,int prot,
                 PrepareMapping prepare,void* context) {
  assert(!mask && !flags && prot==PROT_READ);
  if (*addr==busy) return 3;
  void* at=reinterpret_cast<void*>(*addr);
  assert(mmap(at,size,PROT_NONE,MAP_FIXED_NOREPLACE|MAP_ANONYMOUS|MAP_PRIVATE,-1,0)==at);
  void* tmp=nullptr;
  if (int kr=prepare(context,&tmp)) { assert(munmap(at,size)==0); return kr; }
  assert(mremap(tmp,size,size,MREMAP_FIXED|MREMAP_MAYMOVE,at)==at);
  ++mappings;
  return 0;
}
void release(uint64_t addr,uint64_t size) {
  assert(munmap(reinterpret_cast<void*>(addr),size)==0);
  --mappings;
}
}

int main() {
  char name[]="/tmp/duosegments-XXXXXX";
  CacheSet cache;
  auto& part=cache.parts.emplace_back();
  part.fd=mkstemp(name);
  assert(part.fd>=0 && unlink(name)==0);
  part.signature_offset=limit;
  auto bytes=fixture();
  part.signature_size=bytes.size()-limit;
  store_bytes(part.fd,bytes);
  std::string err;
  CdHash id;
  assert(part.pages.load(part,id,err));
  std::vector<Segment> output;
  busy=base+page;
  assert(!stage_segments(cache,output,err) && !mappings && output.empty());
  busy=0;
  assert(stage_segments(cache,output,err) && mappings==2 && output.size()==2);
  assert(read_only_private(base) && read_only_private(base+page));
  // The text mapping is already a private copy. Data reads must see exactly
  // that immutable version even if another writer later modifies its file.
  std::array<uint8_t, 4> expected{1, 2, 3, 4}, data = expected;
  assert(read_staged_data(output, base + 0x10, data, err));
  assert(memcmp(data.data(), bytes.data() + 0x10, data.size()) == 0);
  bytes[0x10] ^= 0xff;
  store_bytes(part.fd, bytes);
  data = expected;
  assert(read_staged_data(output, base + 0x10, data, err) && data[0] != bytes[0x10]);
  // Refuse the adjacent writable mapping, crossing transfers and unmapped
  // addresses. No failure can leave a partially read pointer.
  for (uint64_t at : {base - 1, base + page - 2, base + page, base + limit, uint64_t(-1)}) {
    data = expected;
    assert(!read_staged_data(output, at, data, err) && data == expected);
  }
  auto* content=reinterpret_cast<const uint8_t*>(base+page);
  assert(content[0]==42);
  bytes[page]=43;
  store_bytes(part.fd,bytes);
  assert(content[0]==42); // the mapped bytes no longer depend on the input fd
  for(const auto& s:output) vm::release(s.address,s.size);
  output.clear();
  assert(!stage_segments(cache,output,err) && !mappings && output.empty());
  assert(err.find("mismatch")!=err.npos);
  bytes=fixture();
  put(bytes,0x200+32,base); put(bytes,0x300+56,base);
  sign_fixture(bytes); store_bytes(part.fd,bytes);
  assert(part.pages.load(part,id,err));
  assert(!stage_segments(cache,output,err) && !mappings && output.empty());
  assert(err.find("overlapping")!=err.npos);
}
