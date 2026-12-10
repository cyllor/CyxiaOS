// Copyright 2026 CyxiaOS contributors.
#ifndef CYXIA_JIT_BRIDGE_H_
#define CYXIA_JIT_BRIDGE_H_

#include "cyxia/jit_owner.h"

namespace cyxia {

// V8-facing, source-only adapter. It never manufactures native authority or
// native completion evidence. The state here only pairs calls on this thread;
// actual quiescence, physical aliases, budgets and publication are native.
void EnterJitWrite() noexcept;
void LeaveJitWrite() noexcept;
void FlushJit(void* address, std::size_t length) noexcept;
void RegisterJitObject(std::uintptr_t address, std::size_t length) noexcept;
void RetireJitObject(std::uintptr_t address, std::size_t length) noexcept;
void RetireJitRange(std::uintptr_t address, std::size_t length) noexcept;

void* AllocateJitMemory(void* hint, std::size_t length, std::size_t alignment,
                        JitPermission permission, bool shared = false,
                        std::int64_t shared_handle = -1,
                        std::uint64_t shared_offset = 0,
                        bool fixed = false) noexcept;
bool ChangeJitMemory(JitMemoryOperation operation, void* address,
                     std::size_t length,
                     JitPermission permission = JitPermission::kNoAccess) noexcept;
bool RemapJitMemory(const void* address, void* destination, std::size_t length,
                    JitPermission permission) noexcept;

}  // namespace cyxia
#endif  // CYXIA_JIT_BRIDGE_H_
