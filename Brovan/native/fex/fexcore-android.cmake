# Initial cache (cmake -C) for FEXCore built on its own for the Android FEX backend. This file keys the FEX source tree
# in Brovan.Fex.targets, so a change here gives a new FEXCore build.
set(BROVAN_FEX_NDK_REVISION "30.0.16248370" CACHE STRING "NDK that FEXCore and the shim are built with")

set(CMAKE_BUILD_TYPE Release CACHE STRING "")
set(ANDROID_STL c++_static CACHE STRING "")
set(BUILD_FEXCORE_ONLY ON CACHE BOOL "")
set(CMAKE_C_FLAGS "-mcpu=generic" CACHE STRING "")
set(CMAKE_CXX_FLAGS "-mcpu=generic" CACHE STRING "")
# preserve_all with clang 21 makes the x87 helpers 46% slower.
set(HAS_CLANG_PRESERVE_ALL FALSE CACHE BOOL "")
set(ENABLE_LTO OFF CACHE BOOL "")
set(ENABLE_CCACHE OFF CACHE BOOL "")
set(BUILD_TESTING OFF CACHE BOOL "")
set(BUILD_FEXCONFIG OFF CACHE BOOL "")
set(BUILD_THUNKS OFF CACHE BOOL "")
set(ENABLE_FEX_ALLOCATOR OFF CACHE BOOL "")
set(ENABLE_JEMALLOC_GLIBC_ALLOC OFF CACHE BOOL "")
set(ENABLE_OFFLINE_TELEMETRY OFF CACHE BOOL "")
set(ENABLE_GDB_SYMBOLS OFF CACHE BOOL "")
set(CMAKE_CXX_SCAN_FOR_MODULES OFF CACHE BOOL "")
