cmake_minimum_required(VERSION 3.22)
project(brovanfex C CXX)

# FEX's CMake reads CMAKE_SOURCE_DIR, so FEXCore is built on its own (BUILD_FEXCORE_ONLY) and linked from its build tree.
set(FEX_SOURCE_DIR "" CACHE PATH "FEX source tree")
set(FEX_BUILD_DIR "" CACHE PATH "FEXCore build tree")
if(NOT FEX_SOURCE_DIR OR NOT FEX_BUILD_DIR)
    message(FATAL_ERROR "FEX_SOURCE_DIR and FEX_BUILD_DIR must be set")
endif()

set(BROVAN_GUESTMEM_LIB "" CACHE FILEPATH "libbrovanmem.so to link")
if(NOT BROVAN_GUESTMEM_LIB)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../guestmem ${CMAKE_CURRENT_BINARY_DIR}/guestmem)
    set(BROVAN_GUESTMEM_LIB brovanmem)
endif()

add_library(brovanfex SHARED brovfex.cpp)
set_target_properties(brovanfex PROPERTIES
    CXX_STANDARD 20
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_compile_definitions(brovanfex PRIVATE ARCHITECTURE_arm64=1)
target_compile_options(brovanfex PRIVATE -O2 -Wall -fno-exceptions)
target_include_directories(brovanfex PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../guestmem
    ${FEX_SOURCE_DIR}/FEXCore/include
    ${FEX_BUILD_DIR}/include
    ${FEX_SOURCE_DIR}/External/fmt/include
    ${FEX_SOURCE_DIR}/FEXHeaderUtils
    ${FEX_SOURCE_DIR}/External/unordered_dense/include
)
target_link_libraries(brovanfex PRIVATE
    ${BROVAN_GUESTMEM_LIB}
    ${FEX_BUILD_DIR}/FEXCore/Source/libFEXCore.a
    ${FEX_BUILD_DIR}/FEXCore/Source/libFEXCore_Base.a
    ${FEX_BUILD_DIR}/FEXCore/Source/libJemallocDummy.a
    ${FEX_BUILD_DIR}/External/fmt/libfmt.a
    ${FEX_BUILD_DIR}/External/xxhash/cmake_unofficial/libxxhash.a
    ${FEX_BUILD_DIR}/External/SoftFloat-3e/libsoftfloat_3e.a
    ${FEX_BUILD_DIR}/External/cephes/libcephes_128bit.a
    log
)
target_link_options(brovanfex PRIVATE
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/brovfex.map"
    "-Wl,--exclude-libs,ALL"
    "-Wl,-z,defs"
    "-static-libstdc++"
)
