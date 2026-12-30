cmake_minimum_required(VERSION 3.16)
project(lockscope VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(LOCKSCOPE_BUILD_TESTS "Build LockScope C test binaries" ON)

set(SQLITE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite-amalgamation-3550000")

set(LOCKSCOPE_CORE_COMMON
    core/correlate.c
    core/ext_init.c
    core/io.c
    core/jsonw.c
    core/recorder.c
    core/vfs.c
    core/walpeek.c
)

if(WIN32)
    set(LOCKSCOPE_PLATFORM_SRC core/platform_windows.c)
elseif(APPLE)
    set(LOCKSCOPE_PLATFORM_SRC core/platform_macos.c)
else()
    set(LOCKSCOPE_PLATFORM_SRC core/platform_linux.c)
endif()

set(LOCKSCOPE_CORE_SRCS ${LOCKSCOPE_CORE_COMMON} ${LOCKSCOPE_PLATFORM_SRC})

find_package(Threads REQUIRED)

# -----------------------------------------------------------------------------
# Compiler warning & dialect flags for LockScope core
# -----------------------------------------------------------------------------
function(lockscope_apply_flags target_name)
    target_include_directories(${target_name}
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}/include"
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/core"
            "${SQLITE_DIR}"
    )
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /std:c11 /experimental:c11atomics)
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_compile_definitions(${target_name} PRIVATE _GNU_SOURCE)
        endif()
    endif()
    target_link_libraries(${target_name} PRIVATE Threads::Threads)
    if(UNIX)
        target_link_libraries(${target_name} PRIVATE ${CMAKE_DL_LIBS} m)
    endif()
endfunction()

# -----------------------------------------------------------------------------
# Vendored SQLite 3.55.0 object library (used by lockscope_static & tests)
# -----------------------------------------------------------------------------
add_library(sqlite3_obj OBJECT "${SQLITE_DIR}/sqlite3.c")
target_include_directories(sqlite3_obj PUBLIC "${SQLITE_DIR}")
target_compile_definitions(sqlite3_obj PRIVATE
    SQLITE_THREADSAFE=1
    SQLITE_ENABLE_FTS5
    SQLITE_ENABLE_JSON1
    SQLITE_ENABLE_LOAD_EXTENSION=1
    SQLITE_OMIT_DEPRECATED=0
)
if(MSVC)
    target_compile_options(sqlite3_obj PRIVATE /W0)
else()
    target_compile_options(sqlite3_obj PRIVATE -w)
endif()

# -----------------------------------------------------------------------------
# Loadable SQLite extension shared library (.so / .dylib / .dll)
# -----------------------------------------------------------------------------
add_library(lockscope SHARED ${LOCKSCOPE_CORE_SRCS})
lockscope_apply_flags(lockscope)
if(APPLE)
    set_target_properties(lockscope PROPERTIES
        INSTALL_NAME_DIR "@rpath"
        BUILD_WITH_INSTALL_RPATH ON
    )
elseif(WIN32)
    set_target_properties(lockscope PROPERTIES PREFIX "")
endif()

# -----------------------------------------------------------------------------
# Static library (with vendored SQLite 3.55.0)
# -----------------------------------------------------------------------------
add_library(lockscope_static STATIC
    ${LOCKSCOPE_CORE_SRCS}
    $<TARGET_OBJECTS:sqlite3_obj>
)
target_compile_definitions(lockscope_static PUBLIC LOCKSCOPE_STATIC=1)
lockscope_apply_flags(lockscope_static)
target_include_directories(lockscope_static PUBLIC "${SQLITE_DIR}")

# -----------------------------------------------------------------------------
# C Tests
# -----------------------------------------------------------------------------
if(LOCKSCOPE_BUILD_TESTS)
    include(CTest)

    add_executable(t_contract tests/c/t_contract.c)
    target_include_directories(t_contract PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    if(MSVC)
        target_compile_options(t_contract PRIVATE /W4 /std:c11)
    else()
        target_compile_options(t_contract PRIVATE -Wall -Wextra -Werror)
    endif()
    add_test(NAME t_contract COMMAND t_contract)

    set(LOCKSCOPE_C_TESTS
        t_ring
        t_vfs_basic
        t_events
        t_corr
        t_walpeek
        t_remediations
    )
    if(UNIX)
        list(APPEND LOCKSCOPE_C_TESTS t_crash t_stress)
    endif()

    foreach(tname ${LOCKSCOPE_C_TESTS})
        add_executable(${tname} "tests/c/${tname}.c")
        target_link_libraries(${tname} PRIVATE lockscope_static)
        target_include_directories(${tname} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/include"
            "${CMAKE_CURRENT_SOURCE_DIR}/core"
            "${SQLITE_DIR}"
        )
        if(MSVC)
            target_compile_options(${tname} PRIVATE /W4 /std:c11 /experimental:c11atomics)
            target_compile_definitions(${tname} PRIVATE _CRT_SECURE_NO_WARNINGS)
        else()
            target_compile_options(${tname} PRIVATE -Wall -Wextra -Werror)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                target_compile_definitions(${tname} PRIVATE _GNU_SOURCE)
            endif()
        endif()
        add_test(NAME ${tname} COMMAND ${tname})
    endforeach()
endif()
