cmake_minimum_required(VERSION 3.20)
project(l2pcap_bus LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(NPCAP_SDK_DIR "C:/npcap-sdk-1.17" CACHE PATH "Path to Npcap SDK root directory")

add_library(l2p_proto STATIC
    common/l2p_proto.h
    common/l2p_proto.cpp
)
target_include_directories(l2p_proto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_library(l2p_net STATIC
    net/net_link.h
    net/net_link.cpp
)
target_link_libraries(l2p_net PUBLIC l2p_proto)

if(WIN32)
    if(NPCAP_SDK_DIR STREQUAL "" AND DEFINED ENV{NPCAP_SDK_DIR})
        set(NPCAP_SDK_DIR "$ENV{NPCAP_SDK_DIR}")
    endif()

    if(NPCAP_SDK_DIR STREQUAL "")
        message(FATAL_ERROR "Set NPCAP_SDK_DIR to the Npcap SDK path on Windows")
    endif()

    target_include_directories(l2p_net PUBLIC "${NPCAP_SDK_DIR}/Include")

    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        target_link_directories(l2p_net PUBLIC "${NPCAP_SDK_DIR}/Lib/x64")
    else()
        target_link_directories(l2p_net PUBLIC "${NPCAP_SDK_DIR}/Lib")
    endif()

    target_link_libraries(l2p_net PUBLIC wpcap Packet ws2_32)
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(PCAP REQUIRED libpcap)
        target_include_directories(l2p_net PUBLIC ${PCAP_INCLUDE_DIRS})
        target_link_libraries(l2p_net PUBLIC ${PCAP_LIBRARIES})
    else()
        find_path(PCAP_INCLUDE_DIR pcap.h)
        find_library(PCAP_LIBRARY pcap)
        if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
            message(FATAL_ERROR "libpcap development headers/library not found")
        endif()
        target_include_directories(l2p_net PUBLIC ${PCAP_INCLUDE_DIR})
        target_link_libraries(l2p_net PUBLIC ${PCAP_LIBRARY})
    endif()
endif()

add_library(l2p_transfer STATIC
    transfer/file_sender.h
    transfer/file_sender.cpp
    transfer/file_receiver.h
    transfer/file_receiver.cpp
)
target_include_directories(l2p_transfer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(l2p_transfer PUBLIC l2p_net l2p_proto)

add_executable(test_transfer
    tests/test_transfer.cpp
)
target_link_libraries(test_transfer PRIVATE l2p_transfer l2p_net l2p_proto)