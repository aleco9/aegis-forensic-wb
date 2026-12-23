cmake_minimum_required(VERSION 3.20)
project(aegis_forensic_native VERSION 1.0.3 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(HAL_SOURCES
    common/command_classifier.cpp
)

if(APPLE)
    list(APPEND HAL_SOURCES macos/diskarb_hal.cpp)
elseif(WIN32)
    list(APPEND HAL_SOURCES windows/vds_ioctl_hal.cpp)
else()
    list(APPEND HAL_SOURCES linux/blockdev_hal.cpp)
endif()

add_library(aegis_hal STATIC ${HAL_SOURCES})
target_include_directories(aegis_hal PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(APPLE)
    target_link_libraries(aegis_hal PUBLIC
        "-framework DiskArbitration"
        "-framework CoreFoundation"
        "-framework IOKit"
    )
elseif(WIN32)
    target_link_libraries(aegis_hal PUBLIC
        wbemuuid
        ole32
        oleaut32
        advapi32
    )
endif()

add_library(aegis_kmdf_policy STATIC windows/kmdf_filter/aegis_diskflt.c)
target_include_directories(aegis_kmdf_policy PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/windows/kmdf_filter)

enable_testing()

add_executable(test_command_classifier tests/test_command_classifier.cpp)
target_link_libraries(test_command_classifier PRIVATE aegis_hal)
add_test(NAME test_command_classifier COMMAND test_command_classifier)

add_executable(test_kmdf_filter_logic tests/test_kmdf_filter_logic.cpp)
target_link_libraries(test_kmdf_filter_logic PRIVATE aegis_kmdf_policy)
add_test(NAME test_kmdf_filter_logic COMMAND test_kmdf_filter_logic)
