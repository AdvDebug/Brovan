cmake_minimum_required(VERSION 3.13)
project(brovanmem C)

add_library(brovanmem SHARED brovmem.c)
set_target_properties(brovanmem PROPERTIES
    C_STANDARD 11
    C_VISIBILITY_PRESET hidden
)
target_compile_options(brovanmem PRIVATE -O2 -Wall)
target_link_options(brovanmem PRIVATE "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/brovmem.map")
