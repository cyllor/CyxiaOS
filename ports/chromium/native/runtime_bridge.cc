// Copyright 2026 CyxiaOS contributors.
#include "cyxia/runtime_bridge.h"

#include <limits>
#include <string_view>

namespace cyxia {
namespace {

bool ValidRuntime(const RuntimeIdentity& identity) noexcept {
  bool nonzero = false;
  for (auto byte : identity.manifest_sha256)
    nonzero |= byte != 0;
  return nonzero && identity.generation != 0;
}

bool SameSession(const OwnerSession& a, const OwnerSession& b) noexcept {
  return a.owner_id == b.owner_id &&
         a.owner_generation == b.owner_generation &&
         a.session_id == b.session_id &&
         a.authority_generation == b.authority_generation &&
         SameRuntime(a.runtime, b.runtime);
}

bool ForbiddenSwitch(std::string_view key) noexcept {
  constexpr std::string_view forbidden[] = {
      "no-sandbox", "single-process", "no-zygote", "no-zygote-sandbox",
      "disable-seccomp-filter-sandbox", "disable-setuid-sandbox",
      "disable-namespace-sandbox", "disable-gpu-sandbox",
      "disable-web-security", "disable-site-isolation-trials",
      "in-process-gpu", "renderer-cmd-prefix", "utility-cmd-prefix",
      "zygote-cmd-prefix", "renderer-startup-dialog", "gpu-startup-dialog",
  };
  for (auto forbidden_key : forbidden)
    if (key == forbidden_key)
      return true;
  // Do not parse only a subset of a second command language. This bounded
  // profile accepts no user-supplied V8 flag overrides; normal JIT is required.
  // Chromium forwards feature switches to children. Those remain explicit
  // request data for the provider to compare with the pinned launch profile.
  return key == "js-flags" || key == "enable-crash-reporter";
}

Status ValidateDescriptors(const std::vector<DescriptorMapping>& descriptors,
                           LaunchKind kind) noexcept {
  if (descriptors.size() > kMaxDescriptors)
    return Status::kCapacity;
  std::size_t oracle_count = 0;
  std::size_t control_read_count = 0;
  std::size_t parent_write_count = 0;
  for (std::size_t i = 0; i < descriptors.size(); ++i) {
    const auto& descriptor = descriptors[i];
    if (descriptor.source < 0 || descriptor.source > kMaxDescriptorNumber ||
        descriptor.region_offset < 0)
      return Status::kInvalid;
    if (descriptor.whole_file) {
      if (descriptor.region_offset != 0 || descriptor.region_bytes != 0)
        return Status::kInvalid;
    } else if (descriptor.region_bytes == 0 ||
               descriptor.region_bytes >
                   std::numeric_limits<std::uint64_t>::max() -
                       static_cast<std::uint64_t>(descriptor.region_offset)) {
      return Status::kInvalid;
    }
    switch (descriptor.kind) {
      case DescriptorKind::kPosix:
        if (kind != LaunchKind::kExec ||
            descriptor.destination > kMaxDescriptorNumber ||
            !descriptor.whole_file)
          return Status::kInvalid;
        break;
      case DescriptorKind::kGlobal:
        if (kind != LaunchKind::kZygoteFork)
          return Status::kInvalid;
        break;
      case DescriptorKind::kPidOracle:
      case DescriptorKind::kForkControlRead:
      case DescriptorKind::kForkParentWrite:
        if (kind != LaunchKind::kZygoteFork || descriptor.destination != 0 ||
            !descriptor.whole_file)
          return Status::kInvalid;
        if (descriptor.kind == DescriptorKind::kPidOracle)
          ++oracle_count;
        else if (descriptor.kind == DescriptorKind::kForkControlRead)
          ++control_read_count;
        else
          ++parent_write_count;
        break;
      default:
        return Status::kInvalid;
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (descriptor.kind == descriptors[j].kind &&
          descriptor.destination == descriptors[j].destination)
        return Status::kInvalid;
      // A private control end cannot also appear in a retained global slot;
      // in particular an alias must not re-introduce the excluded write end.
      if (descriptor.source == descriptors[j].source &&
          (descriptor.kind == DescriptorKind::kPidOracle ||
           descriptor.kind == DescriptorKind::kForkControlRead ||
           descriptor.kind == DescriptorKind::kForkParentWrite ||
           descriptors[j].kind == DescriptorKind::kPidOracle ||
           descriptors[j].kind == DescriptorKind::kForkControlRead ||
           descriptors[j].kind == DescriptorKind::kForkParentWrite))
        return Status::kInvalid;
    }
  }
  if (kind == LaunchKind::kZygoteFork &&
      (oracle_count != 1 || control_read_count != 1 || parent_write_count != 1))
    return Status::kInvalid;
  return Status::kOk;
}

}  // namespace

bool SameRuntime(const RuntimeIdentity& a, const RuntimeIdentity& b) noexcept {
  return a.generation == b.generation && a.manifest_sha256 == b.manifest_sha256;
}

bool ValidSession(const OwnerSession& session) noexcept {
  return session.owner_id && session.owner_generation && session.session_id &&
         session.authority_generation && ValidRuntime(session.runtime);
}

Status ParseProcessRole(const std::vector<std::string>& arguments,
                        ProcessRole* role) noexcept {
  if (!role || arguments.empty() || arguments.front().empty())
    return Status::kInvalid;
  if (arguments.size() > kMaxArguments)
    return Status::kCapacity;
  std::size_t bytes = 0;
  bool type_seen = false;
  bool subtype_seen = false;
  bool options = true;
  std::string_view type;
  std::string_view subtype;
  for (std::size_t index = 0; index < arguments.size(); ++index) {
    std::string_view argument = arguments[index];
    if (argument.find('\0') != std::string_view::npos)
      return Status::kInvalid;
    if (argument.size() >= kMaxArgumentBytes ||
        bytes > kMaxArgumentBytes - argument.size() - 1)
      return Status::kCapacity;
    bytes += argument.size() + 1;
    if (index == 0 || !options)
      continue;
    if (argument == "--") {
      options = false;
      continue;
    }
    if (argument.size() > 1 && argument.front() == '-' &&
        argument.substr(0, 2) != "--")
      return Status::kInvalid;
    if (argument.substr(0, 2) != "--")
      continue;
    argument.remove_prefix(2);
    const auto equals = argument.find('=');
    const auto key = argument.substr(0, equals);
    const auto value = equals == std::string_view::npos
                           ? std::string_view()
                           : argument.substr(equals + 1);
    if (ForbiddenSwitch(key))
      return Status::kDenied;
    if (key == "type") {
      if (type_seen || value.empty())
        return Status::kInvalid;
      type_seen = true;
      type = value;
    } else if (key == "utility-sub-type") {
      if (subtype_seen || value.empty())
        return Status::kInvalid;
      subtype_seen = true;
      subtype = value;
    }
  }
  if (!type_seen && !subtype_seen)
    *role = ProcessRole::kBrowser;
  else if (type == "zygote" && !subtype_seen)
    *role = ProcessRole::kZygote;
  else if (type == "renderer" && !subtype_seen)
    *role = ProcessRole::kRenderer;
  else if (type == "gpu-process" && !subtype_seen)
    *role = ProcessRole::kGraphics;
  else if (type == "utility" && subtype == "network.mojom.NetworkService")
    *role = ProcessRole::kNetwork;
  else
    return Status::kDenied;
  return Status::kOk;
}

Status EnterContentProcess(const std::vector<std::string>& arguments,
                           EntryKind kind) noexcept {
  ProcessRole role;
  const Status parsed = ParseProcessRole(arguments, &role);
  if (parsed != Status::kOk)
    return parsed;
  if (kind != EntryKind::kInitial && kind != EntryKind::kZygoteChild)
    return Status::kInvalid;
  if (kind == EntryKind::kZygoteChild && role != ProcessRole::kRenderer)
    return Status::kDenied;
  const RuntimeIdentity expected = ExpectedRuntimeIdentity();
  if (!ValidRuntime(expected))
    return Status::kDenied;
  auto& owner = GetRuntimeOwner();
  OwnerSession admitted{};
  const Status status = owner.EnterProcess(expected, role, kind, &admitted);
  if (status != Status::kOk)
    return status;
  OwnerSession observed{};
  if (!ValidSession(admitted) || !SameRuntime(admitted.runtime, expected) ||
      !owner.CurrentProcessSession(&observed) || !SameSession(admitted, observed))
    return Status::kDenied;
  return Status::kOk;
}

LaunchResult LaunchContentProcess(
    const std::vector<std::string>& arguments,
    const std::vector<DescriptorMapping>& descriptors,
    LaunchKind kind) noexcept {
  if (kind != LaunchKind::kExec && kind != LaunchKind::kZygoteFork)
    return {Status::kInvalid, -1};
  ProcessRole role;
  const Status parsed = ParseProcessRole(arguments, &role);
  if (parsed != Status::kOk)
    return {parsed, -1};
  // The source-port role graph has only Browser -> Zygote/Network/Graphics
  // exec and Zygote -> Renderer fork. The provider verifies the actual parent.
  if ((kind == LaunchKind::kZygoteFork && role != ProcessRole::kRenderer) ||
      (kind == LaunchKind::kExec && role != ProcessRole::kZygote &&
       role != ProcessRole::kNetwork && role != ProcessRole::kGraphics))
    return {Status::kDenied, -1};
  const Status descriptors_valid = ValidateDescriptors(descriptors, kind);
  if (descriptors_valid != Status::kOk)
    return {descriptors_valid, -1};
  const RuntimeIdentity expected = ExpectedRuntimeIdentity();
  auto& owner = GetRuntimeOwner();
  OwnerSession parent{};
  if (!ValidRuntime(expected) || !owner.CurrentProcessSession(&parent) ||
      !ValidSession(parent) || !SameRuntime(parent.runtime, expected))
    return {Status::kDenied, -1};
  // No references into mutable Chromium command lines/descriptors are retained.
  const LaunchSnapshot request{role, kind, arguments, descriptors};
  const LaunchResult result = owner.LaunchChild(parent, expected, request);
  if (result.status == Status::kUnknown) {
    // Chromium can retry an ordinary launch failure. UNKNOWN is already an
    // owned operation, so do not return a retryable result to that machinery.
    // Stop this context; the native owner retains the original key/custody.
    __builtin_trap();
  }
  if (result.status != Status::kOk)
    return {result.status, -1};
  if (result.process_id < 0 ||
      result.process_id > std::numeric_limits<int>::max() ||
      (kind == LaunchKind::kExec && result.process_id == 0)) {
    // A provider claiming creation without a valid definite PID is a protocol
    // violation, not proof that nothing happened. Do not permit a fresh retry.
    __builtin_trap();
  }
  if (result.process_id == 0) {
    OwnerSession child{};
    if (!owner.CurrentProcessSession(&child) || !ValidSession(child) ||
        !SameRuntime(child.runtime, expected) ||
        (child.owner_id == parent.owner_id &&
         child.owner_generation == parent.owner_generation) ||
        child.session_id == parent.session_id) {
      // We are already in the fork child. Returning -1 would let it resume the
      // zygote parent loop with copied state. Stop this context immediately;
      // the native owner retains the creation/recovery obligation.
      __builtin_trap();
    }
  }
  return result;
}

}  // namespace cyxia
