include_guard(GLOBAL)

# psx_sha256.h wraps the shared portable primitive (recomp_mod/sha256.h), so
# every consumer needs recomp-mod-core's hash library: its header and the
# rmod_sha256_* implementation. Trees that never added recomp-mod-core (the
# standalone recompiler build) get just the C-only hash target.
if(NOT TARGET recomp-mod-core::hash)
    if(RECOMP_SHARED_CORE_ROOT)
        set(_psx_sha256_cores "${RECOMP_SHARED_CORE_ROOT}")
    else()
        get_filename_component(_psx_sha256_cores
            "${CMAKE_CURRENT_LIST_DIR}/../external/shared-cores" ABSOLUTE)
    endif()
    # Self-guarded (include_guard + if(NOT TARGET recomp_mod_hash)), so a
    # later add_subdirectory(recomp-mod-core) reuses this target.
    include("${_psx_sha256_cores}/recomp-mod-core/cmake/RecompModHash.cmake")
endif()

# Host utility only: both guest execution profiles retain exactly the same
# file identity. No OpenSSL installation is required for a portable build.
function(psxrecomp_sha256_file target)
    target_sources(${target} PRIVATE
        "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../runtime/src/psx_sha256_file.cpp")
    target_include_directories(${target} PRIVATE
        "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../runtime/include")
    target_link_libraries(${target} PRIVATE recomp-mod-core::hash)
    if(WIN32)
        target_link_libraries(${target} PRIVATE bcrypt)
    else()
        find_package(OpenSSL QUIET COMPONENTS Crypto)
        if(TARGET OpenSSL::Crypto)
            target_compile_definitions(${target} PRIVATE PSX_SHA256_FILE_OPENSSL=1)
            target_link_libraries(${target} PRIVATE OpenSSL::Crypto)
        endif()
    endif()
endfunction()
