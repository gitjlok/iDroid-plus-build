// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <unistd.h>

// Linux rounds madvise lengths up to its own page size. Use whole host pages
// inside a range when discarding memory. The guest's vm::kPage stays 16 KiB.
namespace idroid::host_page {

inline const uint64_t size = static_cast<uint64_t>(getpagesize());
inline uint64_t round_down(uint64_t v) { return v & ~(size - 1); }
inline uint64_t round_up(uint64_t v) { return round_down(v + size - 1); }

}  // namespace idroid::host_page
