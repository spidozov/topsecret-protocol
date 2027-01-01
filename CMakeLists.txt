cmake_minimum_required(VERSION 3.16)
project(topsecret_proxy VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(_tsp_local_openssl "${CMAKE_CURRENT_SOURCE_DIR}/third_party/openssl")
set(_tsp_local_boost "${CMAKE_CURRENT_SOURCE_DIR}/third_party/boost")
set(_tsp_openssl_bin_dir "")
set(TSP_BOOST_HEADER_ONLY FALSE)

# Prefer local third_party OpenSSL if provisioned
if(EXISTS "${_tsp_local_openssl}/include/openssl/ssl.h")
    set(OPENSSL_ROOT_DIR "${_tsp_local_openssl}")
    list(PREPEND CMAKE_PREFIX_PATH "${_tsp_local_openssl}")
    if(EXISTS "${_tsp_local_openssl}/bin")
        set(_tsp_openssl_bin_dir "${_tsp_local_openssl}/bin")
    endif()
endif()

# Hint common Windows OpenSSL / Boost / vcpkg locations if not explicitly provided
if(WIN32)
    set(_tsp_prefix_hints "")

    if(DEFINED ENV{VCPKG_ROOT} AND EXISTS "$ENV{VCPKG_ROOT}/installed/x64-windows")
        list(APPEND _tsp_prefix_hints "$ENV{VCPKG_ROOT}/installed/x64-windows")
    endif()
    foreach(_vcpkg_dir
        "${CMAKE_BINARY_DIR}/vcpkg_installed/x64-windows"
        "${CMAKE_BINARY_DIR}/vcpkg_installed/x64-windows-static"
        "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg_installed/x64-windows"
        "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg_installed/x64-windows-static"
        "C:/vcpkg/installed/x64-windows"
        "C:/vcpkg/installed/x64-windows-static"
    )
        if(EXISTS "${_vcpkg_dir}")
            list(APPEND _tsp_prefix_hints "${_vcpkg_dir}")
        endif()
    endforeach()

    if(NOT OPENSSL_ROOT_DIR AND NOT DEFINED ENV{OPENSSL_ROOT_DIR})
        foreach(_ssl_dir
            "C:/Program Files/OpenSSL-Win64"
            "C:/Program Files/OpenSSL"
            "C:/OpenSSL-Win64"
            "C:/OpenSSL"
            "C:/Program Files (x86)/OpenSSL-Win64"
            "$ENV{USERPROFILE}/scoop/apps/openssl/current"
        )
            if(EXISTS "${_ssl_dir}/include/openssl/ssl.h")
                set(OPENSSL_ROOT_DIR "${_ssl_dir}")
                list(APPEND _tsp_prefix_hints "${_ssl_dir}")
                if(EXISTS "${_ssl_dir}/bin")
                    set(_tsp_openssl_bin_dir "${_ssl_dir}/bin")
                endif()
                break()
            endif()
        endforeach()
    endif()

    if(NOT EXISTS "${_tsp_local_boost}/include/boost/asio.hpp" AND
       NOT Boost_DIR AND NOT BOOST_ROOT AND NOT DEFINED ENV{BOOST_ROOT} AND NOT DEFINED ENV{Boost_DIR})
        file(GLOB _boost_local_dirs LIST_DIRECTORIES true "C:/local/boost_*")
        if(_boost_local_dirs)
            list(SORT _boost_local_dirs ORDER DESCENDING)
        endif()
        foreach(_boost_dir
            ${_boost_local_dirs}
            "C:/Boost"
            "D:/Boost"
            "C:/Program Files/Boost"
            "$ENV{USERPROFILE}/scoop/apps/boost/current"
        )
            if(EXISTS "${_boost_dir}/boost/asio.hpp" OR EXISTS "${_boost_dir}/include/boost/asio.hpp")
                set(BOOST_ROOT "${_boost_dir}")
                list(APPEND _tsp_prefix_hints "${_boost_dir}")
                break()
            endif()
        endforeach()
    endif()

    if(_tsp_prefix_hints)
        list(APPEND CMAKE_PREFIX_PATH ${_tsp_prefix_hints})
    endif()
endif()

# Find OpenSSL
find_package(OpenSSL REQUIRED COMPONENTS Crypto SSL)

# Find Boost (prefer local header-only third_party/boost if present, else BoostConfig / FindBoost)
set(TSP_BOOST_TARGETS "")
if(EXISTS "${_tsp_local_boost}/include/boost/asio.hpp")
    set(Boost_FOUND TRUE)
    set(Boost_INCLUDE_DIRS "${_tsp_local_boost}/include")
    set(TSP_BOOST_HEADER_ONLY TRUE)
    message(STATUS "Using bundled header-only Boost from: ${Boost_INCLUDE_DIRS}")
else()
    find_package(Boost 1.75 QUIET CONFIG COMPONENTS system)
    if(NOT Boost_FOUND)
        find_package(Boost 1.75 QUIET CONFIG)
    endif()
    if(NOT Boost_FOUND)
        if(POLICY CMP0167)
            cmake_policy(PUSH)
            cmake_policy(SET CMP0167 OLD)
        endif()
        find_package(Boost 1.75 QUIET COMPONENTS system)
        if(NOT Boost_FOUND)
            find_package(Boost 1.75 REQUIRED)
            set(TSP_BOOST_HEADER_ONLY TRUE)
        endif()
        if(POLICY CMP0167)
            cmake_policy(POP)
        endif()
    endif()

    if(TARGET Boost::system)
        list(APPEND TSP_BOOST_TARGETS Boost::system)
    endif()
    if(TARGET Boost::headers)
        list(APPEND TSP_BOOST_TARGETS Boost::headers)
    elseif(TARGET Boost::boost)
        list(APPEND TSP_BOOST_TARGETS Boost::boost)
    endif()
    if(NOT TSP_BOOST_TARGETS AND Boost_LIBRARIES)
        set(TSP_BOOST_TARGETS ${Boost_LIBRARIES})
    endif()
endif()

find_package(Threads REQUIRED)

set(TSP_CORE_SOURCES
    src/config.cpp
    src/smart_router.cpp
    src/ts_core.cpp
    src/ts_client.cpp
    src/ts_server.cpp
)

function(tsp_configure_target target_name)
    target_include_directories(${target_name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${OPENSSL_INCLUDE_DIR}
        ${Boost_INCLUDE_DIRS}
    )

    target_link_libraries(${target_name} PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        ${TSP_BOOST_TARGETS}
        Threads::Threads
    )

    if(TSP_BOOST_HEADER_ONLY)
        target_compile_definitions(${target_name} PRIVATE
            BOOST_ERROR_CODE_HEADER_ONLY
            BOOST_ALL_NO_LIB
        )
    endif()

    if(WIN32)
        target_link_libraries(${target_name} PRIVATE ws2_32 wsock32 crypt32 bcrypt)
        target_compile_definitions(${target_name} PRIVATE
            _WIN32_WINNT=0x0A00
            WIN32_LEAN_AND_MEAN
            NOMINMAX
            NOGDI
        )

        if(_tsp_openssl_bin_dir)
            foreach(_dll_name libssl-3-x64.dll libcrypto-3-x64.dll)
                if(EXISTS "${_tsp_openssl_bin_dir}/${_dll_name}")
                    add_custom_command(TARGET ${target_name} POST_BUILD
                        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                            "${_tsp_openssl_bin_dir}/${_dll_name}"
                            "$<TARGET_FILE_DIR:${target_name}>/${_dll_name}"
                        COMMENT "Copying ${_dll_name} for ${target_name}"
                    )
                endif()
            endforeach()
        endif()
    endif()

    if(MSVC)
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(${target_name} PRIVATE /utf-8 /W3 /EHsc)
    endif()
endfunction()

add_executable(tsp
    src/main.cpp
    ${TSP_CORE_SOURCES}
)
tsp_configure_target(tsp)

enable_testing()

if(WIN32)
    find_program(TSP_WINDOWS_POWERSHELL NAMES powershell.exe)
    if(TSP_WINDOWS_POWERSHELL)
        add_test(
            NAME windows_tun
            COMMAND "${TSP_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive -File
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_windows_tun.ps1"
        )
        add_test(
            NAME windows_child_job
            COMMAND "${TSP_WINDOWS_POWERSHELL}" -NoProfile -NonInteractive -File
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_windows_child_job.ps1"
        )
        set_tests_properties(windows_tun windows_child_job PROPERTIES TIMEOUT 60)
    endif()
endif()

add_test(
    NAME cli
    COMMAND ${CMAKE_COMMAND}
        -DTSP=$<TARGET_FILE:tsp>
        -DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/cli-test
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.cmake
)

add_executable(test_stage1
    tests/test_stage1.cpp
    ${TSP_CORE_SOURCES}
)
tsp_configure_target(test_stage1)
target_compile_definitions(test_stage1 PRIVATE
    TSP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)

add_test(
    NAME stage1
    COMMAND test_stage1
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_executable(test_stage3
    tests/test_stage3.cpp
    ${TSP_CORE_SOURCES}
)
tsp_configure_target(test_stage3)
target_compile_definitions(test_stage3 PRIVATE
    TSP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)

add_test(
    NAME stage3
    COMMAND test_stage3
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)
