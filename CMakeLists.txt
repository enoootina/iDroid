# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.22)
project(idroid LANGUAGES CXX ASM)

# Android arm64 only: configure with the NDK toolchain (scripts/build.sh).
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -fno-exceptions -fno-rtti
                    -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)

# Guest callbacks execute host text with the guest's TLS and reserved x18.
# Atomic operations must not call host runtime dispatch helpers either.
set_source_files_properties(kernel/avc.cpp PROPERTIES COMPILE_OPTIONS "-ffixed-x18;-mno-outline-atomics")

add_executable(ikernel
  kernel/main.cpp
  kernel/avc.cpp
  kernel/log.cpp
  kernel/darwin.cpp
  kernel/diskimage.cpp
  kernel/cred.cpp
  kernel/vm.cpp
  kernel/loader.cpp
  kernel/duo_boot.cpp
  kernel/duo_image.cpp
  kernel/duo_placement.cpp
  kernel/duo_dispatch.cpp
  kernel/duo_pointer.cpp
  kernel/duo_simd.cpp
  kernel/duo_rebase.cpp
  kernel/duo_return.cpp
  kernel/duo_return_host.cpp
  kernel/duo_segments.cpp
  kernel/duo_pages.cpp
  kernel/duo_cache.cpp
  kernel/pacga.cpp
  kernel/commpage.cpp
  kernel/counter.cpp
  kernel/path.cpp
  kernel/device_id.cpp
  kernel/rlimit.cpp
  kernel/identity.cpp
  kernel/signals.cpp
  kernel/isa_compat.cpp
  kernel/entry.S
  kernel/trap.cpp
  kernel/bsd.cpp
  kernel/bsd_aio.cpp
  kernel/bsd_lock.cpp
  kernel/bsd_fd.cpp
  kernel/bsd_sysctl.cpp
  kernel/bsd_proc.cpp
  kernel/bsd_fs.cpp
  kernel/sysv_sem.cpp
  kernel/bsd_net.cpp
  kernel/bsd_if.cpp
  kernel/bsd_misc.cpp
  kernel/fileport.cpp
  kernel/codesign.cpp
  kernel/mach.cpp
  kernel/mig.cpp
  kernel/ipc.cpp
  kernel/iosurface.cpp
  kernel/scaler.cpp
  kernel/gpu.cpp
  kernel/shm.cpp
  kernel/sandbox.cpp
  kernel/sem.cpp
  kernel/proc.cpp
  kernel/memobj.cpp
  kernel/iokit.cpp
  kernel/battery.cpp
  kernel/bluetooth.cpp
  kernel/bluetooth_audio.cpp
  kernel/sensors.cpp
  kernel/torch.cpp
  kernel/wifi.cpp
  kernel/hostlink.cpp
  kernel/threads.cpp
  kernel/kevent.cpp
)
target_include_directories(ikernel PRIVATE kernel)
target_link_options(ikernel PRIVATE -static)

set_source_files_properties(kernel/duo_rebase.cpp kernel/duo_return.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8.3-a;-fptrauth-intrinsics")

# Separate executable so loading Go's APFS reader cannot change the address space
# or signal handling of regular iOS and macOS guests.
if(DUO_ROOT_LIBRARY)
  get_target_property(kernel_sources ikernel SOURCES)
  add_executable(ikernelduo ${kernel_sources})
  target_compile_definitions(ikernelduo PRIVATE IDROID_DUO_SYSTEM_ROOT)
  target_include_directories(ikernelduo PRIVATE kernel)
  add_library(duoroot SHARED IMPORTED)
  set_target_properties(duoroot PROPERTIES IMPORTED_LOCATION "${DUO_ROOT_LIBRARY}" IMPORTED_NO_SONAME TRUE)
  target_link_libraries(ikernelduo PRIVATE duoroot)
endif()
