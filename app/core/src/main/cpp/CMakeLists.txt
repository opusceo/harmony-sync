cmake_minimum_required(VERSION 3.28.2)
project(hscatalog)

# Native SQLite backend for the outbound catalog (D5 phase B).
# Vendored amalgamation: SQLite 3.55.0 (sqlite3.c/.h next to this file).
# Provenance: tools/reviewed_sources.json pins both files by SHA-256; the published
# SHA3-256 of sqlite3.c is 0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156
# (SQLite releaselog 3.55.0, item 16) and SQLITE_SOURCE_ID is
# "2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985".
set(HSCATALOG_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

include_directories(${HSCATALOG_ROOT_PATH})

add_library(hscatalog SHARED hs_catalog.cpp sqlite3.c)

target_compile_definitions(hscatalog PRIVATE
  SQLITE_THREADSAFE=1
  SQLITE_DEFAULT_FOREIGN_KEYS=1
  SQLITE_OMIT_LOAD_EXTENSION=1
  SQLITE_TEMP_STORE=2
  SQLITE_OMIT_FTS5
  SQLITE_OMIT_RTREE
  SQLITE_OMIT_DBSTAT_VTAB
  SQLITE_OMIT_DESERIALIZE=1
)

target_compile_options(hscatalog PRIVATE -O2)

# 16 KiB page alignment for arm64 load segments (newer Huawei SoCs).
target_link_options(hscatalog PRIVATE -Wl,-z,max-page-size=16384)

target_link_libraries(hscatalog PUBLIC libace_napi.z.so)
