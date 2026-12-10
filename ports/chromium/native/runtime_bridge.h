// Copyright 2026 CyxiaOS contributors.
#ifndef CYXIA_RUNTIME_BRIDGE_H_
#define CYXIA_RUNTIME_BRIDGE_H_

#include "cyxia/runtime_owner.h"

namespace cyxia {

// Command-line switches are claims, not authority. This rejects unsupported
// process types and security-disabling modes before calling the native owner.
Status ParseProcessRole(const std::vector<std::string>& arguments,
                        ProcessRole* role) noexcept;

// Early embedder entry and post-fork entry. No user-space fallback is provided.
Status EnterContentProcess(const std::vector<std::string>& arguments,
                           EntryKind kind) noexcept;

// Snapshot and validate upstream inputs before the native creation operation.
// A non-OK result must not invoke another launcher or retry the same request.
LaunchResult LaunchContentProcess(
    const std::vector<std::string>& arguments,
    const std::vector<DescriptorMapping>& descriptors,
    LaunchKind kind) noexcept;

}  // namespace cyxia

#endif  // CYXIA_RUNTIME_BRIDGE_H_
