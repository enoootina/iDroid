// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "duo_return.h"

#include <cstddef>
#include <string>

namespace idroid::duo {

// Fetch one instruction from a verified executable guest mapping. The caller
// can report cancellation here, including when a guest branches to itself.
using FetchInstruction = bool (*)(void*, uint64_t pc, uint32_t& word, std::string& error);
// Transfer one little-endian integer or a pair aligned to its element size. The caller must
// preflight every byte against its permitted guest data mapping, including
// access mode and any applicable tag checks. A rejected write changes no data.
using AccessMemory = bool (*)(void*, uint64_t address, void* bytes, size_t count, bool write,
                              std::string& error);
using InstructionRetired = void (*)(void*, uint64_t source_pc);

// Interpret the bootstrap subset until it encounters a fault or an instruction
// it cannot execute. Such a stop returns false and leaves frame at the fault.
bool run_bootstrap(ReturnFrame& frame, void* context, FetchInstruction fetch, std::string& error,
                   AccessMemory memory = nullptr, InstructionRetired retired = nullptr);

}  // namespace idroid::duo
