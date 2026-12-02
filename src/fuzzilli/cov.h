// Copyright 2020 the V8 project authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef V8_FUZZILLI_COV_H_
#define V8_FUZZILLI_COV_H_

// This file is defining functions to handle coverage which are needed for
// fuzzilli fuzzer It communicates coverage bitmap with fuzzilli through shared
// memory
// https://clang.llvm.org/docs/SanitizerCoverage.html

#include <cstdint>
#include <set>
#include <vector>

inline void cov_set_edge(uint8_t* edges, uint32_t index) {
  const uint32_t byte_index = index >> 3;
  const uint32_t bit_index = index & 7;
  edges[byte_index] |= static_cast<uint8_t>(1 << bit_index);
}

inline bool cov_is_edge_set(const uint8_t* edges, uint32_t index) {
  const uint32_t byte_index = index >> 3;
  const uint32_t bit_index = index & 7;
  return (edges[byte_index] & (1 << bit_index)) != 0;
}

void fuzzilli_cov_enable();
void sanitizer_cov_reset_edgeguards();
// Only does something when built with -fsanitize-coverage=inline-bool-flag:
// transfers the edge flags set since the last call into the coverage bitmap
// and clears them. Must be called before the coverage bitmap is read.
void sanitizer_cov_flush_bool_flags();
// Only does something when built with -fsanitize-coverage=inline-bool-flag:
// clears the edge flags set since the last call without reporting them. Used
// to not attribute edges hit between two executions (e.g. during startup) to
// the next execution.
void sanitizer_cov_discard_bool_flags();
// Only does something when built with -fsanitize-coverage=inline-bool-flag:
// installs signal handlers that flush the edge flags into the coverage bitmap
// when the process crashes and then defer to the previously installed handler.
void sanitizer_cov_install_crash_flush_handlers();
uint32_t sanitizer_cov_count_discovered_edges();
void cov_init_builtins_edges(uint32_t num_edges);
bool cov_has_builtins_edges();
void cov_set_builtin_edge(uint32_t block_index);

constexpr uint32_t kFuzzilliNumOptimizedCodeEdges = 32 * 1024;

void cov_init_optimized_code_edges(uint32_t num_edges);
void cov_add_optimized_code_coverage_edges(const std::set<uint32_t>& hashes);
size_t cov_update_and_reset_optimized_code_coverage();

// ===== BEGIN TypeFuzz additions (instrument_v8.py) =====
// TypeFuzz additions to V8's src/fuzzilli/cov.h.
//
// This is NOT a complete cov.h. instrument_v8.py inserts this fragment into
// the upstream cov.h of the V8 checkout being instrumented (just before its
// closing include guard), so whatever coverage API that V8 version declares
// is kept as-is and only type coverage is added on top.

// Shared memory layout (must match the patched Fuzzilli, see
// eval/patches/typefuzz-fuzzilli.patch, which always maps SHM_SIZE bytes):
//   [0x000000]        uint32_t num_edges
//   [0x000004]        uint8_t edges[]       (bit-packed code coverage)
//                     ...
//   [TYPE_COV_OFFSET] uint8_t type_bits[]   (bit-packed type coverage)
//   [SHM_SIZE]        end
// cov.cc's own SHM_SIZE / MAX_EDGES definitions are replaced by
// instrument_v8.py so that MAX_EDGES stops short of the type bitmap.
#define SHM_SIZE 0x200000
#define TYPE_COV_MAX_LOCATIONS 1024
#define TYPE_COV_MAX_TYPES 4096
#define TYPE_COV_BITMAP_SIZE ((TYPE_COV_MAX_LOCATIONS * TYPE_COV_MAX_TYPES) / 8)
#define TYPE_COV_OFFSET (SHM_SIZE - TYPE_COV_BITMAP_SIZE)

void record_type(uint16_t location_id, uint16_t type_id);

namespace v8::internal::compiler {
class JSHeapBroker;
inline JSHeapBroker* as_mutable_broker(JSHeapBroker* b) { return b; }
inline JSHeapBroker* as_mutable_broker(const JSHeapBroker* b) {
  return const_cast<JSHeapBroker*>(b);
}
}  // namespace v8::internal::compiler

// Instrumentation macros for type coverage.
// MapRef has a direct instance_type() accessor.
// HeapObjectRef/JSObjectRef need a broker to obtain the map first.

#define RECORD_MAPREF(mapref, location) \
  record_type((location), static_cast<uint16_t>((mapref).instance_type()))

#define RECORD_OPTIONAL_MAPREF(mapref, location)                          \
  do {                                                                    \
    if ((mapref).has_value())                                             \
      record_type((location),                                             \
                  static_cast<uint16_t>((mapref)->instance_type()));       \
  } while (0)

#define RECORD_HEAPOBJECTREF(heapobjectref, broker, location)             \
  record_type((location), static_cast<uint16_t>(                          \
      (heapobjectref).GetHeapObjectType(                                  \
          as_mutable_broker(broker)).instance_type()))

#define RECORD_OPTIONAL_HEAPOBJECTREF(heapobjectref, broker, location)    \
  do {                                                                    \
    if ((heapobjectref).has_value())                                      \
      record_type((location), static_cast<uint16_t>(                      \
          (heapobjectref)->GetHeapObjectType(                             \
              as_mutable_broker(broker)).instance_type()));                \
  } while (0)

#define RECORD_JSOBJECTREF(jsobjectref, broker, location) \
  RECORD_HEAPOBJECTREF(jsobjectref, broker, location)

#define RECORD_OPTIONAL_JSOBJECTREF(jsobjectref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(jsobjectref, broker, location)

#define RECORD_JSRECEIVERREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_JSRECEIVERREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_NAMEREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_NAMEREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_STRINGREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_STRINGREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_JSFUNCTIONREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_JSFUNCTIONREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_FIXEDARRAYBASEREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_FIXEDARRAYBASEREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_FIXEDARRAYREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_FIXEDARRAYREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)

#define RECORD_CONTEXTREF(ref, broker, location) \
  RECORD_HEAPOBJECTREF(ref, broker, location)

#define RECORD_OPTIONAL_CONTEXTREF(ref, broker, location) \
  RECORD_OPTIONAL_HEAPOBJECTREF(ref, broker, location)
// ===== END TypeFuzz additions =====

#endif  // V8_FUZZILLI_COV_H_
