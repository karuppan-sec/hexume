cmake_minimum_required(VERSION 3.21)

project(HexumeImager VERSION 0.2.2 LANGUAGES CXX)
set(DFIR_APP_NAME "Hexume Imager")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

option(DFIR_WITH_LIBEWF "Build with libewf (E01/Ex01 support). OFF = raw (dd) only" ON)
option(DFIR_REQUIRE_ADMIN "Windows: request administrator rights via the manifest" ON)
option(DFIR_WITH_LIBFSNTFS "Raw NTFS reading (locked files, no access-time changes) for logical / artifact collection" ON)

find_package(Qt6 6.4 REQUIRED COMPONENTS Core Gui Widgets Concurrent)

# --------------------------------------------------------------------------
# libewf
# --------------------------------------------------------------------------
if(DFIR_WITH_LIBEWF)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LIBEWF IMPORTED_TARGET libewf)
    endif()
    if(NOT LIBEWF_FOUND)
        # Fallback for MSVC builds without pkg-config: -DLIBEWF_ROOT=C:/libewf
        find_path(LIBEWF_INCLUDE_DIR libewf.h HINTS ${LIBEWF_ROOT} PATH_SUFFIXES include)
        find_library(LIBEWF_LIBRARY NAMES ewf libewf HINTS ${LIBEWF_ROOT} PATH_SUFFIXES lib)
        if(LIBEWF_INCLUDE_DIR AND LIBEWF_LIBRARY)
            add_library(libewf_manual UNKNOWN IMPORTED)
            set_target_properties(libewf_manual PROPERTIES
                IMPORTED_LOCATION "${LIBEWF_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${LIBEWF_INCLUDE_DIR}")
            set(LIBEWF_TARGET libewf_manual)
            set(LIBEWF_FOUND TRUE)
        endif()
    else()
        set(LIBEWF_TARGET PkgConfig::LIBEWF)
    endif()
    if(NOT LIBEWF_FOUND)
        message(FATAL_ERROR
            "libewf not found. Build it first (see scripts/ and README.md), "
            "set LIBEWF_ROOT, or configure with -DDFIR_WITH_LIBEWF=OFF for a raw-only build.")
    endif()
    message(STATUS "libewf: ${LIBEWF_TARGET} ${LIBEWF_VERSION}")
endif()

# --------------------------------------------------------------------------
# libfsntfs (optional: without it, collections read through the file system only)
# --------------------------------------------------------------------------
if(DFIR_WITH_LIBFSNTFS)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LIBFSNTFS IMPORTED_TARGET libfsntfs)
    endif()
    if(LIBFSNTFS_FOUND)
        message(STATUS "libfsntfs: ${LIBFSNTFS_VERSION}")
    else()
        message(WARNING "libfsntfs not found - building without raw NTFS reading (scripts/build-libfsntfs.sh)")
    endif()
endif()

# --------------------------------------------------------------------------
configure_file(src/core/Version.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/Version.h @ONLY)

set(CORE_SOURCES
    src/core/Types.h                src/core/Types.cpp
    src/core/DeviceEnumerator.h     src/core/DeviceEnumerator.cpp
    src/core/SourceDevice.h         src/core/SourceDevice.cpp
    src/core/MultiHasher.h          src/core/MultiHasher.cpp
    src/core/ImageWriter.h          src/core/RawWriter.cpp      src/core/EwfWriter.cpp
    src/core/ImageVerifier.h        src/core/ImageVerifier.cpp
    src/core/AuditLog.h             src/core/AuditLog.cpp
    src/core/CaseRecord.h           src/core/CaseRecord.cpp
    src/core/ReportGenerator.h      src/core/ReportGenerator.cpp
    src/core/AcquisitionEngine.h    src/core/AcquisitionEngine.cpp
    src/core/SectorMap.h            src/core/SectorMap.cpp
    src/core/Engine.h               src/core/Engine.cpp
    src/core/ZipContainer.h         src/core/ZipContainer.cpp
    src/core/NtfsRawReader.h        src/core/NtfsRawReader.cpp
    src/core/ArtifactTargets.h      src/core/ArtifactTargets.cpp
    src/core/CollectionEngine.h     src/core/CollectionEngine.cpp
)
set(GUI_SOURCES
    src/gui/Pages.h src/gui/SetupPages.cpp src/gui/RunPages.cpp src/gui/ModePages.cpp
    src/gui/MainWindow.h src/gui/MainWindow.cpp
    src/gui/Theme.h src/gui/Theme.cpp
    src/gui/ThemeSwitch.h src/gui/ThemeSwitch.cpp
    src/gui/SectorMapWidget.h src/gui/SectorMapWidget.cpp
    resources/resources.qrc
)

# Core as a library so the CLI / tests can reuse it.
function(dfir_add_core name)
    add_library(${name} STATIC ${CORE_SOURCES})
    target_include_directories(${name} PUBLIC src src/core ${CMAKE_CURRENT_BINARY_DIR}/generated)
    target_link_libraries(${name} PUBLIC Qt6::Core Qt6::Gui Qt6::Concurrent)
    if(DFIR_WITH_LIBEWF)
        target_compile_definitions(${name} PUBLIC DFIR_HAVE_LIBEWF)
        target_link_libraries(${name} PUBLIC ${LIBEWF_TARGET})
    endif()
    if(DFIR_WITH_LIBFSNTFS AND LIBFSNTFS_FOUND)
        target_compile_definitions(${name} PUBLIC DFIR_HAVE_LIBFSNTFS)
        target_link_libraries(${name} PUBLIC PkgConfig::LIBFSNTFS)
    endif()
    if(WIN32)
        target_compile_definitions(${name} PUBLIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
    endif()
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /utf-8)
    else()
        target_compile_options(${name} PRIVATE -Wall -Wextra)
    endif()
endfunction()
dfir_add_core(dfir_imager_core)

if(WIN32)
    set(WIN_RES resources/imager.rc)
endif()
qt_add_executable(hexume-imager WIN32 src/main.cpp ${GUI_SOURCES} ${WIN_RES})
target_link_libraries(hexume-imager PRIVATE dfir_imager_core Qt6::Widgets)
target_include_directories(hexume-imager PRIVATE resources)   # lets windres find app.manifest

if(WIN32 AND DFIR_REQUIRE_ADMIN)
    if(MSVC)
        target_sources(hexume-imager PRIVATE resources/app.manifest)
    else()
        set_source_files_properties(resources/imager.rc PROPERTIES COMPILE_DEFINITIONS DFIR_EMBED_MANIFEST)
        set_property(SOURCE resources/imager.rc APPEND PROPERTY OBJECT_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/resources/app.manifest)
    endif()
endif()

if(MSVC)
    target_compile_options(hexume-imager PRIVATE /W4 /utf-8)
else()
    target_compile_options(hexume-imager PRIVATE -Wall -Wextra)
endif()

option(DFIR_BUILD_TESTS "Build the engine test and the GUI snapshot tool" OFF)
if(DFIR_BUILD_TESTS)
    # Test-only copy of the core with fault injection (DFIR_TEST_* env vars).
    # The shipped hexume-imager never contains this code.
    dfir_add_core(dfir_imager_core_fi)
    target_compile_definitions(dfir_imager_core_fi PUBLIC DFIR_FAULT_INJECTION)
    add_executable(engine_test tests/engine_test.cpp)
    target_link_libraries(engine_test PRIVATE dfir_imager_core_fi)
    add_executable(collection_test tests/collection_test.cpp)
    target_link_libraries(collection_test PRIVATE dfir_imager_core_fi)
    qt_add_executable(gui_snapshot tests/gui_snapshot.cpp ${GUI_SOURCES})
    target_link_libraries(gui_snapshot PRIVATE dfir_imager_core_fi Qt6::Widgets)
endif()

install(TARGETS hexume-imager RUNTIME DESTINATION bin)
