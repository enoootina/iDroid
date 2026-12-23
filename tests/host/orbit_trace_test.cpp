// SPDX-License-Identifier: GPL-3.0-or-later
#include "orbit_ref_trace.h"
#include "orbit_error_hint.h"
#include "orbit_route.h"
#include <cassert>
#include <cstdio>
#include <string>
namespace idroid {
static std::string output;
void logf(const char* fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  output += line;
  errno = EINVAL;
}
}
int main() {
  using namespace idroid;
  using namespace idroid::orbit_trace;
  {
    // Synthetic plistlib fixtures: a direct error and an archived UID domain.
    const std::vector<uint8_t> direct{98,112,108,105,115,116,48,48,210,1,2,3,4,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,19,255,255,255,255,255,255,228,165,93,65,75,69,114,114,111,114,68,111,109,97,105,110,8,13,20,29,38,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,52};
    const std::vector<uint8_t> keyed{98,112,108,105,115,116,48,48,210,1,2,3,4,89,36,97,114,99,104,105,118,101,114,88,36,111,98,106,101,99,116,115,95,16,15,78,83,75,101,121,101,100,65,114,99,104,105,118,101,114,163,5,6,7,85,36,110,117,108,108,95,16,16,78,83,85,82,76,69,114,114,111,114,68,111,109,97,105,110,210,8,9,10,11,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,19,255,255,255,255,255,255,252,23,128,1,8,13,23,32,50,54,60,79,84,91,100,109,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,111};
    auto read = [](const std::vector<uint8_t>& v) {
      return error_hint("akd", peer("Preferences"), v.data(), v.size());
    };
    // Synthetic bplist17 fixtures; all offsets are relative to the header.
    const std::vector<uint8_t> basic17{98,112,108,105,115,116,49,55,208,52,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0};
    const std::vector<uint8_t> nested17{98,112,108,105,115,116,49,55,160,172,0,0,0,0,0,0,0,208,172,0,0,0,0,0,0,0,118,101,114,114,111,114,0,208,172,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,123,78,83,85,115,101,114,73,110,102,111,0,208,172,0,0,0,0,0,0,0,127,17,18,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,0,208,172,0,0,0,0,0,0,0,130,42,0,18,15,252,130,53,0,111,17,16,78,0,83,0,85,0,82,0,76,0,69,0,114,0,114,0,111,0,114,0,68,0,111,0,109,0,97,0,105,0,110,0};
    const std::vector<uint8_t> mixed17{98,112,108,105,115,116,49,55,160,82,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,208,82,0,0,0,0,0,0,0,130,26,0,18,162,228,130,37,0,130,47,0};
    const std::vector<uint8_t> private17{98,112,108,105,115,116,49,55,208,64,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,6,18,15,0,0,0,0,0,121,78,83,68,111,109,97,105,110,0,127,17,18,85,110,107,110,111,119,110,84,101,115,116,68,111,109,97,105,110,0};
    const std::vector<uint8_t> text17{98,112,108,105,115,116,49,55,160,43,0,0,0,0,0,0,0,120,78,83,69,114,114,111,114,0,119,78,83,67,111,100,101,0,121,78,83,68,111,109,97,105,110,0};
    const std::vector<uint8_t> deep17{98,112,108,105,115,116,49,55,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,160,232,0,0,0,0,0,0,0,208,232,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0};
    assert(read(basic17).code == -7005 && read(basic17).domains == 2);
    auto n17 = read(nested17);
    assert(n17.primary && n17.plist17 == 4 && n17.code == -7005);
    assert(n17.cause_domain == 8 && n17.cause_code == -1009);
    // Synthetic diagnostic tuples, including two distinct device statuses.
    const std::vector<uint8_t> repeat17{98,112,108,105,115,116,49,55,160,82,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,208,82,0,0,0,0,0,0,0,130,26,0,18,163,228,130,37,0,130,47,0};
    const std::vector<uint8_t> device17{98,112,108,105,115,116,49,55,160,86,0,0,0,0,0,0,0,208,65,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,253,79,255,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,124,79,116,104,101,114,68,111,109,97,105,110,0,208,86,0,0,0,0,0,0,0,130,26,0,18,92,153,130,43,0,130,53,0};
    const std::vector<uint8_t> chain17{98,112,108,105,115,116,49,55,208,118,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,127,17,18,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,0,208,118,0,0,0,0,0,0,0,130,17,0,18,23,252,130,28,0,130,38,0,130,53,0,208,118,0,0,0,0,0,0,0,130,17,0,18,15,252,130,28,0,130,38,0};
    const std::vector<uint8_t> filtered17{98,112,108,105,115,116,49,55,160,88,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,208,88,0,0,0,0,0,0,0,130,26,0,24,6,18,15,0,0,0,0,0,130,37,0,130,47,0};
    const std::vector<uint8_t> different17{98,112,108,105,115,116,49,55,160,114,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,163,228,121,78,83,68,111,109,97,105,110,0,126,65,75,69,114,114,111,114,68,111,109,97,105,110,0,208,114,0,0,0,0,0,0,0,130,26,0,18,163,228,130,37,0,111,17,16,78,0,83,0,85,0,82,0,76,0,69,0,114,0,114,0,111,0,114,0,68,0,111,0,109,0,97,0,105,0,110,0};
    const std::vector<uint8_t> unique26{98,112,108,105,115,116,49,55,160,121,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,111,160,254,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,120,84,101,115,116,79,110,101,0,208,94,0,0,0,0,0,0,0,130,26,0,24,110,160,254,255,255,255,255,255,130,43,0,120,84,101,115,116,84,119,111,0,208,121,0,0,0,0,0,0,0,130,26,0,24,109,160,254,255,255,255,255,255,130,43,0,130,53,0};
    const std::vector<uint8_t> repeat26{98,112,108,105,115,116,49,55,160,115,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,111,160,254,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,120,84,101,115,116,79,110,101,0,208,88,0,0,0,0,0,0,0,130,26,0,24,111,160,254,255,255,255,255,255,130,43,0,130,53,0,208,115,0,0,0,0,0,0,0,130,26,0,24,111,160,254,255,255,255,255,255,130,43,0,130,53,0};
    const std::vector<uint8_t> domains26{98,112,108,105,115,116,49,55,160,94,0,0,0,0,0,0,0,208,61,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,111,160,254,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,120,84,101,115,116,79,110,101,0,208,94,0,0,0,0,0,0,0,130,26,0,24,111,160,254,255,255,255,255,255,130,43,0,120,84,101,115,116,84,119,111,0};
    const std::vector<uint8_t> extra27{98,112,108,105,115,116,49,55,160,134,0,0,0,0,0,0,0,208,67,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,146,228,121,78,83,68,111,109,97,105,110,0,127,17,18,99,111,109,46,97,112,112,108,101,46,65,117,116,104,75,105,116,0,208,113,0,0,0,0,0,0,0,130,26,0,18,248,255,130,37,0,127,17,25,99,111,109,46,97,112,112,108,101,46,67,114,121,112,116,111,84,111,107,101,110,75,105,116,0,208,134,0,0,0,0,0,0,0,130,26,0,18,145,1,130,37,0,130,86,0};
    const std::vector<uint8_t> end30{98,112,108,105,115,116,49,55,208,242,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,150,228,121,78,83,68,111,109,97,105,110,0,127,17,22,65,75,65,117,116,104,101,110,116,105,99,97,116,105,111,110,69,114,114,111,114,0,127,17,18,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,0,208,165,0,0,0,0,0,0,0,130,17,0,18,188,224,130,28,0,127,17,16,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,0,130,63,0,208,165,0,0,0,0,0,0,0,130,17,0,24,4,88,255,255,255,255,255,255,130,28,0,127,17,15,65,68,73,69,114,114,111,114,68,111,109,97,105,110,0,127,17,15,72,84,84,80,83,116,97,116,117,115,67,111,100,101,0,18,200,0,122,111,112,101,114,97,116,105,111,110,0,127,17,19,65,68,73,80,114,111,118,105,115,105,111,110,105,110,103,69,110,100,0,125,65,68,73,69,114,114,111,114,67,111,100,101,0,24,4,88,255,255,255,255,255,255};
    const std::vector<uint8_t> unavailable30{98,112,108,105,115,116,49,55,208,77,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,185,224,121,78,83,68,111,109,97,105,110,0,127,17,16,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,0,127,17,15,104,116,116,112,83,116,97,116,117,115,67,111,100,101,0,18,247,1};
    const std::vector<uint8_t> unrelated30{98,112,108,105,115,116,49,55,208,83,0,0,0,0,0,0,0,119,115,116,97,116,117,115,0,18,247,1,119,78,83,67,111,100,101,0,18,247,1,121,78,83,68,111,109,97,105,110,0,118,79,116,104,101,114,0,117,110,111,116,101,0,127,17,19,65,68,73,80,114,111,118,105,115,105,111,110,105,110,103,69,110,100,0};
    const std::vector<uint8_t> conflict30{98,112,108,105,115,116,49,55,160,76,0,0,0,0,0,0,0,208,46,0,0,0,0,0,0,0,127,17,15,72,84,84,80,83,116,97,116,117,115,67,111,100,101,0,18,200,0,208,76,0,0,0,0,0,0,0,127,17,15,104,116,116,112,83,116,97,116,117,115,67,111,100,101,0,18,247,1};
    const std::vector<uint8_t> start30{98,112,108,105,115,116,49,55,208,51,0,0,0,0,0,0,0,122,111,112,101,114,97,116,105,111,110,0,127,17,21,65,68,73,80,114,111,118,105,115,105,111,110,105,110,103,83,116,97,114,116,0};
    const std::vector<uint8_t> adi31_0{98,112,108,105,115,116,49,55,208,214,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,150,228,121,78,83,68,111,109,97,105,110,0,127,17,22,65,75,65,117,116,104,101,110,116,105,99,97,116,105,111,110,69,114,114,111,114,0,127,17,18,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,0,208,214,0,0,0,0,0,0,0,130,17,0,18,188,224,130,28,0,127,17,16,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,0,123,78,83,85,115,101,114,73,110,102,111,0,208,214,0,0,0,0,0,0,0,127,17,21,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,75,101,121,0,208,214,0,0,0,0,0,0,0,130,17,0,24,4,88,255,255,255,255,255,255,130,28,0,127,17,22,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,0};
    const std::vector<uint8_t> adi31_1{98,112,108,105,115,116,49,55,160,114,0,0,0,0,0,0,0,208,65,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,188,224,121,78,83,68,111,109,97,105,110,0,127,17,16,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,0,208,114,0,0,0,0,0,0,0,130,26,0,24,4,88,255,255,255,255,255,255,130,37,0,127,17,22,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,0};
    const std::vector<uint8_t> adi31_2{98,112,108,105,115,116,49,55,208,108,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,18,188,224,121,78,83,68,111,109,97,105,110,0,127,17,16,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,0,127,17,18,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,0,208,108,0,0,0,0,0,0,0,130,17,0,24,4,88,255,255,255,255,255,255,130,28,0,118,79,116,104,101,114,0};
    const std::vector<uint8_t> adi31_3{98,112,108,105,115,116,49,55,208,134,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,4,88,255,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,127,17,22,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,0,127,17,19,78,83,68,101,98,117,103,68,101,115,99,114,105,112,116,105,111,110,0,127,17,41,65,68,73,80,114,111,118,105,115,105,111,110,105,110,103,69,110,100,32,102,97,105,108,101,100,46,32,69,114,114,111,114,58,32,45,52,51,48,48,52,0};
    const std::vector<uint8_t> adi31_4{98,112,108,105,115,116,48,48,211,1,2,3,4,5,6,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,95,16,17,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,19,255,255,255,255,255,255,228,150,95,16,21,65,75,65,117,116,104,101,110,116,105,99,97,116,105,111,110,69,114,114,111,114,211,1,2,7,8,9,10,90,78,83,85,115,101,114,73,110,102,111,19,255,255,255,255,255,255,224,188,95,16,15,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,209,11,12,95,16,20,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,75,101,121,210,1,2,13,14,19,255,255,255,255,255,255,88,4,95,16,21,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,8,15,22,31,51,60,84,91,102,111,129,132,155,160,169,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,15,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,193};
    const std::vector<uint8_t> adi31_5{98,112,108,105,115,116,48,48,162,1,6,210,2,3,4,5,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,19,255,255,255,255,255,255,224,188,95,16,15,65,75,65,110,105,115,101,116,116,101,69,114,114,111,114,210,2,3,7,8,19,255,255,255,255,255,255,88,4,95,16,21,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,8,11,16,23,32,41,59,64,73,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,97};
    const std::vector<uint8_t> adi31_6{98,112,108,105,115,116,49,55,208,142,0,0,0,0,0,0,0,119,78,83,67,111,100,101,0,24,4,88,255,255,255,255,255,255,121,78,83,68,111,109,97,105,110,0,127,17,22,65,75,85,110,100,101,114,108,121,105,110,103,65,68,73,69,114,114,111,114,115,0,127,17,19,78,83,68,101,98,117,103,68,101,115,99,114,105,112,116,105,111,110,0,127,17,49,112,114,105,118,97,116,101,32,65,68,73,80,114,111,118,105,115,105,111,110,105,110,103,69,110,100,32,102,97,105,108,101,100,46,32,69,114,114,111,114,58,32,45,52,51,48,48,52,0};
    for (const auto* data : {&adi31_0,&adi31_4}) {
      auto chain31=read(*data);
      assert(chain31.used==3 && chain31.fields.adi_domain && chain31.fields.adi_link);
      assert(chain31.details[2].code==-43004 && chain31.details[2].level==3);
      assert(!strcmp(domain_labels[chain31.details[2].label],"AKUnderlyingADIErrors"));
      assert(!chain31.fields.phases && !chain31.fields.http);
      for (size_t j=0; j<data->size(); ++j) {
        auto partial31=error_hint("akd",peer("Preferences"),data->data(),j);
        assert(!partial31.fields.adi_link && !partial31.fields.adi_domain);
      }
    }
    for (const auto* data : {&adi31_1,&adi31_5}) {
      auto flat=read(*data);
      assert(flat.fields.adi_domain && !flat.fields.adi_link);
    }
    assert(!read(adi31_2).fields.adi_domain && !read(adi31_2).fields.adi_link);
    assert((read(adi31_3).fields.flags() & 32u) && !(read(adi31_6).fields.flags() & 32u));
    assert(read(adi31_3).fields.phases==2 && !read(adi31_6).fields.phases);
    auto end = read(end30);
    assert(end.used==3 && end.code==-7018 && end.cause_code==-8004);
    assert(end.details[2].code==-43004 && end.details[2].level==3);
    assert(!strcmp(domain_labels[end.details[1].label],"AKAnisetteError"));
    assert(end.fields.http==200 && end.fields.phases==2 && end.fields.adi_error);
    assert(read(unavailable30).fields.http==503 && read(unavailable30).code==-8007);
    assert(!read(unrelated30).fields.http && !read(unrelated30).fields.phases);
    assert(read(conflict30).fields.http==600 && read(start30).fields.phases==1);
    for (size_t j=0;j<end30.size();++j) {
      auto cut = error_hint("adid",peer("akd"),end30.data(),j);
      assert(!cut.fields.http && !cut.fields.phases && !cut.fields.adi_error);
    }
    assert(reply_route("akd",peer("adid")) && reply_route("adid",peer("akd")));
    assert(reply_route("akd",peer("nsurlsessiond")));
    auto hit = read(extra27);
    assert(hit.used == 3 && hit.ambiguous && !hit.code);
    assert(hit.details[0].code == -7022 && hit.details[1].code == -8 && hit.details[2].code == 401);
    assert(hit.details[0].label && hit.details[1].label != hit.details[0].label);
    assert(hit.details[1].label == hit.details[2].label);
    assert(!strcmp(domain_labels[hit.details[0].label],"com.apple.AuthKit"));
    assert(!label_for(65536,"com.apple.AuthKit.extra"));
    assert(!label_for(65536,std::string_view("com.apple.AuthKit\0extra",23)));
    assert(!read(private17).details[0].code && !read(private17).details[0].label);
    auto separate = read(unique26);
    assert(separate.used == 3 && !separate.code && !separate.details[0].code);
    assert(separate.details[0].tag && separate.details[0].tag == separate.details[2].tag);
    assert(separate.details[0].tag != separate.details[1].tag);
    assert(read(domains26).used == 2);
    assert(read(repeat26).used == 1 && read(repeat26).details[0].repeats == 3);
    auto duplicate = read(repeat17);
    assert(duplicate.code == -7005 && !duplicate.ambiguous && duplicate.used == 1);
    assert(duplicate.details[0].repeats == 2);
    auto device = read(device17);
    assert(device.ambiguous && !device.code && device.used == 2);
    assert(device.details[0].code == -45059 && device.details[1].code == -26276);
    auto chain = read(chain17);
    assert(chain.primary && chain.cause_code == -1001 && chain.used == 3);
    assert(chain.details[2].level == 3 && chain.details[2].code == -1009);
    auto safe = read(filtered17);
    assert(safe.used == 2 && safe.details[0].code == -7005 && !safe.details[1].code);
    assert(read(different17).ambiguous && read(different17).used == 2);
    assert(read(mixed17).details[0].code == -7005 && read(mixed17).details[1].code == -7006);
    assert(read(mixed17).ambiguous && !read(mixed17).code);
    assert(read(private17).filtered && !read(private17).code);
    assert(!read(text17).domains && read(text17).plist17 == 1);
    assert(read(deep17).plist17 == 3 && !read(deep17).code);
    for (size_t j = 0; j < nested17.size(); ++j)
      assert(!error_hint("akd",peer("Preferences"),nested17.data(),j).code);
    auto bad17 = basic17;
    bad17[16] = 255;
    assert(read(bad17).plist17 == 2 && !read(bad17).code);
    auto prefixed = nested17;
    prefixed.insert(prefixed.begin(), 13, 0);
    prefixed.push_back(0);
    assert(read(prefixed).cause_code == -1009);
    auto fake = nested17;
    for (size_t k = 17; k+2 < fake.size(); ++k) {
      if (fake[k] != 0x82) continue;
      fake[k+1] = 1;
      fake[k+2] = 0;
      break;
    }
    assert(read(fake).plist17 == 2 && !read(fake).code);
    assert(read(direct).code == -7003 && read(keyed).code == -1001);
    const std::vector<uint8_t> nested{98,112,108,105,115,116,48,48,210,1,2,3,20,88,36,111,98,106,101,99,116,115,84,36,116,111,112,166,4,5,12,13,16,19,85,36,110,117,108,108,211,6,7,8,9,10,11,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,90,78,83,85,115,101,114,73,110,102,111,19,255,255,255,255,255,255,228,163,128,2,128,3,94,85,110,108,105,115,116,101,100,68,111,109,97,105,110,209,14,15,95,16,17,78,83,85,110,100,101,114,108,121,105,110,103,69,114,114,111,114,128,4,210,6,7,17,18,19,255,255,255,255,255,255,252,15,128,5,95,16,16,78,83,85,82,76,69,114,114,111,114,68,111,109,97,105,110,209,21,22,84,114,111,111,116,128,1,8,13,22,27,34,40,47,54,63,74,83,85,87,102,105,125,127,132,141,143,162,165,170,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,23,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,172};
    const std::vector<uint8_t> hidden{98,112,108,105,115,116,48,48,210,1,2,3,4,86,78,83,67,111,100,101,88,78,83,68,111,109,97,105,110,18,0,1,226,64,91,79,116,104,101,114,68,111,109,97,105,110,8,13,20,29,34,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,46};
    auto outer = read(nested);
    assert(outer.primary && outer.code == -7005 && outer.domains == 65536);
    assert(outer.cause_domain == 8 && outer.cause_code == -1009);
    assert(read(hidden).filtered && !read(hidden).code);
    assert(read(direct).primary && !read(keyed).primary);
    const uint8_t tag[] = "bplist16";
    assert(account_shape(tag,8) == 67);
    assert(reply_route("accountsd", peer("appleaccountd")));
    assert(reply_route("appleaccountd", peer("accountsd")));
    assert(account_shape(keyed.data(), keyed.size()) == 31);
    assert(!account_shape(nullptr,0));
    assert(account_shape(direct.data(),32769) == 32);
    for (size_t i = 0; i < direct.size(); ++i)
      assert(!error_hint("akd",peer("Preferences"),direct.data(),i).code);
    auto broken = keyed;
    broken.back() = 255;
    assert(!read(broken).code);
    std::vector<uint8_t> framed(16);
    uint32_t len = direct.size();
    memcpy(framed.data()+12,&len,4);
    framed.insert(framed.end(),direct.begin(),direct.end());
    assert(read(framed).code == -7003);
    auto wide = framed;
    wide.insert(wide.begin()+16, 4, 0);
    assert(read(wide).code == -7003);
    auto multiple = framed;
    multiple.insert(multiple.end(),framed.begin(),framed.end());
    assert(!read(multiple).ambiguous && read(multiple).code == -7003 && read(multiple).details[0].repeats == 2);
    framed[15] = 255;
    assert(!read(framed).code);
  }
  {
    using namespace idroid::trap;
    using namespace idroid::trap::orbit_route;
    NetworkRoute route{};
    uint8_t peer4[16]{16,2,1,187,192,0,2,5}, local[32]{};
    assert(select_address(peer4, 16, false, route, local) == Selection::NoRoute);
    assert(!stats(route).flags);
    const uint8_t ip[4]{192,0,2,99};
    memcpy(&route.addr, ip, 4);
    assert(stats(route).flags == 1);
    route.gateway = 1;
    assert(stats(route).flags == 3);
    local[16] = 17;
    assert(select_address(peer4, 16, false, route, local) == Selection::Ok);
    assert(local[16] == 17 && !local[2] && !local[3] && !memcmp(local+4,ip,4));
    for (size_t i = 0; i < 16; ++i)
      assert(select_address(peer4, i, false, route, local) == Selection::Invalid);
    peer4[4] = 127;
    assert(select_address(peer4, 16, false, route, local) == Selection::NoRoute);
    assert(select_address(peer4, 16, true, route, local) == Selection::Ok && local[7] == 1);
    uint8_t peer6[28]{28,30};
    peer6[23] = 1;
    assert(select_address(peer6, 28, true, route, local) == Selection::Ok && local[23] == 1);
    assert(select_address(peer6, 28, false, route, local) == Selection::NoRoute);
    peer6[1] = 33;
    assert(select_address(peer6, 28, true, route, local) == Selection::Unsupported);
    std::string archive = "bplist00";
    for (char ch : std::string("AKErrorDomain")) { archive += char(0); archive += ch; }
    auto h = error_hint("akd", peer("Preferences"), reinterpret_cast<const uint8_t*>(archive.data()), archive.size());
    assert(h.domains == 2 && h.event() == MissingCode);
  }
  {
    std::vector<uint8_t> bytes(64);
    memcpy(bytes.data(), "NSCode", 7);
    uint32_t type = 0x3000;
    int64_t value = -25308;
    memcpy(bytes.data()+8, &type, 4);
    memcpy(bytes.data()+12, &value, 8);
    memcpy(bytes.data()+20, "NSOSStatusErrorDomain", 22);
    auto hint = [&](size_t n) { return error_hint("akd", peer("Preferences"), bytes.data(), n); };
    assert(hint(64).domains == 4 && hint(64).code == -25308);
    struct Segment { int type; size_t size; uint8_t* data; };
    struct Message { uint8_t* body; size_t body_len; unsigned ndesc; Segment descs[2]; };
    Message msg{nullptr, 0, 1, {{1, 64, bytes.data()}, {3, 64, bytes.data()}}};
    uint8_t typed[28]{};
    memcpy(typed,"HTTPStatusCode",15);
    uint32_t intType = 0x3000;
    uint64_t value30 = 503;
    memcpy(typed+16,&intType,4);
    memcpy(typed+20,&value30,8);
    Message reply30{typed,28,0,{}};
    Event complete{};
    assert(message_hint("adid",peer("akd"),reply30,complete).fields.http==503);
    reply30.ndesc=1;
    reply30.descs[0]={1,99,nullptr};
    assert(!message_hint("adid",peer("akd"),reply30,complete).fields.http && complete==ReplyPartial);
    typed[17]=0;
    assert(!error_hint("adid",peer("akd"),typed,28).fields.http);
    uint8_t opbuf[48]{};
    memcpy(opbuf, "operation", 10);
    uint32_t wire = 0x4000;
    memcpy(opbuf + 12, &wire, 4);
    Message req{opbuf, 24, 0, {}};
    for (uint64_t op = 0; op < 5; ++op) {
      memcpy(opbuf + 16, &op, 8);
      assert(key_operation(req) == (op < 4 ? op + 1 : 0));
    }
    opbuf[16] = 1;
    req.body_len = 23;
    assert(!key_operation(req));
    req.body_len = 0;
    req.ndesc = 1;
    req.descs[0] = {1, 24, opbuf};
    assert(key_operation(req) == 2);
    req.body_len = 24;
    assert(!key_operation(req));
    req.body_len = 0;
    req.descs[0].size = SIZE_MAX;
    assert(!key_operation(req));
    req.descs[0].size = 24;
    opbuf[13] = 0x30;
    assert(!key_operation(req));
    assert(key_result(ErrorHint{4, -25300}) == KeyMiss);
    assert(key_result(ErrorHint{4, -25308}) == KeyError);
    assert(key_result(ErrorHint{4, -25300, true}) == KeyUnknown);
    assert(key_result(ErrorHint{8, -25300}) == KeyUnknown);
    assert(key_result(ErrorHint{}) == KeyUnknown);
    Event coverage = Count;
    auto classify = [&] { return message_hint("akd", peer("Preferences"), msg, coverage); };
    assert(classify().code == -25308 && coverage == ReplyExternal);
    for (auto sender : {"accountsd", "appleaccountd"}) {
      assert(message_hint(sender, peer("Preferences"), msg, coverage).code == -25308);
      assert(coverage == ReplyExternal);
    }
    assert(message_hint("securityd", peer("akd"), msg, coverage).code == -25308);
    for (auto target : {"AuthKitUIService", "AuthenticationServicesAgent", "AppleAccountUIService"}) {
      assert(peer(target) && message_hint("akd", peer(target), msg, coverage).code == -25308);
    }
    assert(peer("AuthKitUIServic") == peer("AuthKitUIService"));
    assert(!peer("AuthKitUIServiceX"));
    int64_t tls = -1201;
    memcpy(bytes.data()+12, &tls, 8);
    assert(message_hint("nsurlsessiond", peer("akd"), msg, coverage).code == -1201);
    memcpy(bytes.data()+12, &value, 8);
    Message partial{bytes.data(), 64, 1, {{1, 32768, nullptr}, {}}};
    assert(!message_hint("akd", peer("Preferences"), partial, coverage).domains);
    assert(coverage == ReplyPartial);
    uint32_t unsignedType = 0x4000;
    memcpy(bytes.data()+8, &unsignedType, 4);
    assert(hint(64).code == -25308);
    memcpy(bytes.data()+8, &type, 4);
    msg.ndesc = 2;
    assert(classify().code == -25308 && classify().details[0].repeats == 2);
    msg.descs[0].size = SIZE_MAX;
    assert(!classify().domains && coverage == ReplyPartial);
    msg.descs[0].type = 2;
    assert(classify().code == -25308 && coverage == ReplyExternal);
    assert(!message_hint("unrelated", peer("akd"), msg, coverage).domains && coverage == Count);
    msg.ndesc = 0;
    assert(!classify().domains && coverage == ReplyInline);
    msg.ndesc = 9;
    assert(!classify().domains && coverage == ReplyPartial);
    for (size_t n = 0; n < 41; ++n) assert(!hint(n).domains);
    assert(!hint(32769).domains);
    assert(!error_hint("akd", peer("ctkd"), bytes.data(), 64).domains);
    assert(!error_hint("Preferences", peer("akd"), bytes.data(), 64).domains);
    int64_t unrelated = 123456;
    memcpy(bytes.data()+12, &unrelated, 8);
    assert(!hint(64).code && hint(64).event() == HiddenCode);
    enabled = true;
    program("securityd");
    output.clear();
    emit(ErrorDetail, -45059, 65536u | (1u << 17) | (2u << 23));
    assert(output.find("depth=1 domains=65536 repeats=2 rc=-45059") != std::string::npos);
    output.clear();
    emit(ErrorDetail, 0, 8u | (2u << 17) | (1u << 23));
    assert(output.find("depth=2 domains=8 repeats=1 code=filtered") != std::string::npos);
    output.clear();
    uint8_t status[16] = {'s','t','a','t','u','s',0,0,0,32,0,0,1};
    Message external{nullptr,0,1,{{1,16,status},{3,16,status}}};
    assert(message_status(external,ReplyExternal)==1);
    assert(!message_status(external,ReplyPartial));
    external.ndesc=2;
    assert(!message_status(external,ReplyExternal));
    emit(FlowEnd,8,(3u<<5)|17,0,4);
    assert(output.find("ticket=3 peer=17 window=8 aks-calls=0 adid-sends=4")!=std::string::npos);
    output.clear();
    emit(AccountFieldsEvent,0,17,28,0,31);
    assert(output.find("adi-domain-43004=1 linked-8004-43004=1")!=std::string::npos);
    output.clear();
    emit(AccountFieldsEvent,200,2,6,0,42);
    assert(output.find("ticket=42 phase=end http=200 http-conflict=0 adi-43004=1")!=std::string::npos);
    output.clear();
    emit(AccountFieldsEvent,600,2,0);
    assert(output.find("http=0 http-conflict=1")!=std::string::npos);
    output.clear();
    emit(KeyRequest,0,(2u<<6) | 1,42);
    assert(output.find("op=add class-hint=unknown result=pending ticket=42")!=std::string::npos);
    output.clear();
    emit(ErrorDetail,-8,65536u|(1u<<17)|(1u<<23),1,label_for(65536,"com.apple.CryptoTokenKit"),23);
    assert(output.find("rc=-8 tag=1 domain=com.apple.CryptoTokenKit ticket=23")!=std::string::npos);
    output.clear();
    assert(key_status(status,16) == 1 && !key_status(status,15));
    status[12] = 0;
    assert(key_status(status,16) == 2);
    status[12] = 2;
    assert(!key_status(status,16));
    const uint8_t item[] = "\x0c\x05" "class" "\x0c\x04" "genp";
    assert(item_class_hint(item,13) == 1 && !item_class_hint(item,12));
    emit(KeyOutcome,4,(2u<<6) | (1u<<3) | 2);
    assert(output.find("peer=2 op=copy-matching class-hint=genp result=missing") != std::string::npos);
    output.clear();
    emit(KeyMiss, -25300, 2);
    assert(output.find("op=copy-matching rc=-25300") != std::string::npos);
    output.clear();
    emit(KeyUnknown, 0, 100);
    assert(output.find("op=unknown") != std::string::npos && output.find("rc=") == std::string::npos);
    output.clear();
    emit(hint(64).event(), hint(64).code, hint(64).domains);
    assert(output.find("error-code-filtered domains=4") != std::string::npos);
    assert(output.find(" rc=") == std::string::npos);
    enabled = false;
    program("securityd");
    output.clear();
    memset(bytes.data(), 0, 8);
    assert(hint(64).event() == MissingCode);
    memcpy(bytes.data(), "code", 5);
    memcpy(bytes.data()+12, &value, 8);
    assert(hint(64).event() == ErrorDomainHint && hint(64).code == -25308);
    assert(error_hint("akd", peer("accountsd"), bytes.data(), 64).code == -25308);
    assert(error_hint("akd", peer("appleaccountd"), bytes.data(), 64).code == -25308);
    memcpy(bytes.data()+44, "code", 5);
    memcpy(bytes.data()+52, &type, 4);
    memcpy(bytes.data()+56, &unrelated, 8);
    assert(hint(64).event() == MixedCode && !hint(64).code);
    memset(bytes.data()+44, 0, 20);
    memcpy(bytes.data()+12, &value, 8);
    memcpy(bytes.data()+44, "AKErrorDomain", 14);
    assert(hint(64).domains == 6 && !hint(64).code);
    assert(!error_hint(nullptr, 0, nullptr, 0).domains);
  }
  auto family = [](const char* op) {
    std::vector<uint8_t> body, item, req;
    aks::write_tlv(item, aks::kTagUtf8, reinterpret_cast<const uint8_t*>("o"), 1);
    aks::write_tlv(item, aks::kTagUtf8, reinterpret_cast<const uint8_t*>(op), strlen(op));
    aks::write_tlv(body, aks::kTagSeq, item.data(), item.size());
    aks::write_tlv(req, aks::kTagSet, body.data(), body.size());
    return unsupported_family({req.data(), req.size()});
  };
  assert(family("oc") == RefCreate && family("ocwe") == RefCombined);
  assert(family("od") == RefBlob && family("unknown-private") == RefOther);
  for (int type : {0, 1, 2, 255, 256, 4096}) {
    std::vector<uint8_t> v, req;
    aks::write_int(v, type);
    aks::write_dict(req, {aks::make_dict_entry("kt", v.data(), v.size())});
    assert(type_bucket({req.data(), req.size()}) == (type > 255 ? 256u : unsigned(type)));
  }
  std::vector<uint8_t> empty;
  aks::write_dict(empty, {});
  assert(type_bucket({empty.data(), empty.size()}) == 257);
  {
    using namespace aks;
    using Bytes = std::vector<uint8_t>;
    Bytes op, kt, bc, acl, ext;
    write_tlv(op, kTagUtf8, reinterpret_cast<const uint8_t*>("oc"), 2);
    write_int(kt, 4);
    write_int(bc, 10);
    write_dict(acl, {});
    write_dict(ext, {make_dict_entry("acl", acl.data(), acl.size())});
    auto test = [&](const Bytes& data, unsigned shape, bool wrap) {
      Bytes req, field, out{1};
      std::vector<Bytes> entries{make_dict_entry("o",op.data(),op.size()),
          make_dict_entry("kt",kt.data(),kt.size()), make_dict_entry("bc",bc.data(),bc.size())};
      if (wrap) write_octet(field, data.empty() ? kt.data() : data.data(), data.size());
      else field = data;
      if (!field.empty()) entries.push_back(make_dict_entry("ed",field.data(),field.size()));
      write_dict(req, entries);
      DerView v{req.data(),req.size()};
      assert(request_profile(v) == shape);
      assert(ref_key_method(0,req.data(),req.size(),out) == kReturnUnsupported && out.empty());
      assert(unsupported_family(v) == RefCreate);
    };
    role = "ctkd";
    const auto calls = aks_calls.load();
    int32_t rc27 = 0;
    { Method method{AKS,43,rc27}; }
    assert(aks_calls.load() == calls+1);
    const auto before = kt4_failures.load();
    test({},0,false);
    test({},1,true);
    test(acl,2,false);
    test(ext,3,true);
    test(ext,3,false);
    test({0xff},4,true);
    assert(kt4_failures.load() == before+6);
    for (const char* combined : {"ocwe","ocww"}) {
      op.clear();
      write_tlv(op,kTagUtf8,reinterpret_cast<const uint8_t*>(combined),4);
      Bytes req, data, out{1};
      write_octet(data,kt.data(),kt.size());
      write_dict(req,{make_dict_entry("o",op.data(),op.size()),
          make_dict_entry("bc",bc.data(),bc.size()),make_dict_entry("kt",kt.data(),kt.size()),
          make_dict_entry("d",data.data(),data.size())});
      assert(ref_key_method(0,req.data(),req.size(),out)==kReturnUnsupported && out.empty());
      assert(unsupported_family({req.data(),req.size()})==RefCombined);
    }
    assert(kt4_failures.load()==before+8);
    role = nullptr;
    output.clear();
  }
  program("akd");
  assert(output.empty());
  enabled = true;
  program("akd-secret");
  emit(Connect4, 1);
  assert(output.empty());
  errno = EBUSY;
  program("akd");
  int32_t rc = 0;
  { Method m{AKS, 11, rc}; rc = -5; }
  assert(errno == EBUSY);
  assert(output.find("role=akd stage=aks method=11 rc=-5") != std::string::npos);
  output.clear();
  for (int i=0; i<500; ++i) emit(Connect6, 0);
  assert(!output.empty() && output.size() <= 16*128);
  emit(Connect6, 51);
  assert(output.find("rc=51") != std::string::npos);
  output.clear();
  assert(peer("akd") == 2 && !peer("akd-secret"));
  for (int i = 0; i < 12; ++i) emit(Ipc, 0, 13);
  assert(output.find("stage=ipc-limit") == std::string::npos);
  for (int i = 0; i < 66; ++i) emit(Ipc, 0, 13);
  assert(output.find("stage=ipc-limit method=13 rc=0") != std::string::npos);
  emit(Ipc, 268435459, 13);
  assert(output.find("stage=ipc method=13 rc=268435459") != std::string::npos);
  emit(Ipc, 0, 20);
  assert(output.find("stage=ipc method=20 rc=0") != std::string::npos);
  output.clear();
  for (int i = 0; i < 50; ++i) {
    emit(ErrorDomainHint, -25300, 4);
    emit(SysFailure, 45, 38);
  }
  output.clear();
  emit(ErrorDomainHint, -1201, 8);
  emit(SysFailure, 13, 10);
  assert(output.find("rc=-1201") != std::string::npos && output.find("rc=13") != std::string::npos);
  output.clear();
  emit(NetworkAction, 45, 14);
  assert(output.find("stage=necp-action method=14 rc=45") != std::string::npos);
  output.clear();
  assert(!begin(-1) && !begin(1024));
  unsigned first = begin(3);
  assert(first && active(3) == first);
  transfer_event(3, true, 35, false);
  assert(output.empty());
  transfer_event(3, false, 0, false);
  transfer_event(3, true, 0, false);
  auto size = output.size();
  assert(output.find("stage=rx") != std::string::npos && output.find("stage=tx") != std::string::npos);
  transfer_event(3, true, 0, false);
  assert(output.size() == size);
  output.clear();
  transfer_event(3, false, 0, false);
  transfer_event(3, false, 0, false);
  transfer_event(3, true, 0, false);
  assert(output.find("stage=tx method=1 rc=0") != std::string::npos);
  assert(output.find("stage=rx method=1 rc=0") != std::string::npos);
  assert(output.find("stage=tx") == output.rfind("stage=tx"));
  assert(active(3) == first);
  for (int i = 0; i < 66; ++i) emit(RefType, -536870201, 4);
  assert(output.find("stage=ref-type-limit method=4") != std::string::npos);
  transfer_event(3, true, 54, false);
  assert(output.find("rc=54") != std::string::npos);
  assert(forget(3) == first && !active(3));
  assert(begin(3) != first);
  forget(3);
  output.clear();
  program("unrelated");
  emit(ACM, -1);
  assert(output.empty());
}
