// Copyright 2026 CyxiaOS contributors.
#include "cyxia/jit_bridge.h"

#include <cstdlib>
#include <limits>

namespace cyxia {
namespace {

// This adapter is restricted to the existing 4 KiB AArch64 browser candidate.
// It is not a deployment capacity or a second allocation/accounting authority.
constexpr std::size_t kPageSize = 4096;
constexpr std::uint32_t kMaxNesting = 64;
enum class Phase { kIdle, kOpening, kWriting, kPublishing, kFailed };
struct WriteContext {
  Phase phase = Phase::kIdle;
  std::uint32_t depth = 0;
  OwnerSession session{};
  JitWriteTicket ticket{};
};
thread_local WriteContext context;

[[noreturn]] void Fail() noexcept {
  // Do not clear the ticket or retry. The provider retains any accepted or
  // unknown native obligation through process teardown and recovery.
  context.phase = Phase::kFailed;
  std::abort();
}

bool SameSession(const OwnerSession& a, const OwnerSession& b) noexcept {
  return a.owner_id == b.owner_id &&
         a.owner_generation == b.owner_generation &&
         a.session_id == b.session_id &&
         a.authority_generation == b.authority_generation &&
         a.runtime.generation == b.runtime.generation &&
         a.runtime.manifest_sha256 == b.runtime.manifest_sha256;
}

OwnerSession CurrentSession() noexcept {
  OwnerSession session;
  const auto& expected = ExpectedRuntimeIdentity();
  if (!GetRuntimeOwner().CurrentProcessSession(&session) ||
      !session.owner_id || !session.owner_generation || !session.session_id ||
      !session.authority_generation || !expected.generation ||
      session.runtime.generation != expected.generation ||
      session.runtime.manifest_sha256 != expected.manifest_sha256) {
    Fail();
  }
  bool nonzero = false;
  for (auto byte : expected.manifest_sha256) nonzero |= byte != 0;
  if (!nonzero) Fail();
  if (context.phase != Phase::kIdle &&
      (context.phase != Phase::kWriting ||
       !SameSession(session, context.session))) {
    // Includes reentrant provider calls and a fork that inherited writer TLS.
    Fail();
  }
  return session;
}

bool Range(std::uintptr_t address, std::size_t length) noexcept {
  return address != 0 && length != 0 &&
         length <= std::numeric_limits<std::uintptr_t>::max() - address;
}

bool PageRange(std::uintptr_t address, std::size_t length) noexcept {
  return Range(address, length) && address % kPageSize == 0 &&
         length % kPageSize == 0;
}

bool Permission(JitPermission permission) noexcept {
  switch (permission) {
    case JitPermission::kNoAccess:
    case JitPermission::kRead:
    case JitPermission::kReadWrite:
    case JitPermission::kReadExecute:
    case JitPermission::kManagedJit:
    case JitPermission::kNoAccessWillJitLater:
      return true;
    case JitPermission::kPreserveExisting:
      return false;
  }
  return false;
}

const JitWriteTicket* Writer() noexcept {
  return context.phase == Phase::kWriting ? &context.ticket : nullptr;
}

bool Memory(const OwnerSession& session, const JitMemoryRequest& request,
            std::uintptr_t* address) noexcept {
  *address = 0;
  auto status = GetJitOwner().Memory(session, Writer(), request, address);
  if (status == JitStatus::kRejected) {
    if (*address != 0) Fail();
    return false;
  }
  if (status != JitStatus::kComplete) Fail();
  // A provider must return the exact completed object/range identity. An
  // invalid receipt is never converted into a host-side free or a new request.
  if (!PageRange(*address, request.length)) Fail();
  if (request.operation == JitMemoryOperation::kAllocate) {
    if (*address % request.alignment != 0 ||
        (request.fixed && *address != request.address)) Fail();
  } else {
    auto expected = request.operation == JitMemoryOperation::kRemap
                        ? request.new_address : request.address;
    if (*address != expected) Fail();
  }
  return true;
}

}  // namespace

void EnterJitWrite() noexcept {
  const auto session = CurrentSession();
  if (context.phase == Phase::kWriting) {
    if (!context.depth || context.depth == kMaxNesting) Fail();
    ++context.depth;
    return;
  }
  if (context.phase != Phase::kIdle || context.depth) Fail();
  context.session = session;
  context.phase = Phase::kOpening;
  if (GetJitOwner().BeginWrite(session, &context.ticket) !=
          JitStatus::kComplete ||
      !context.ticket.request_id || !context.ticket.content_generation ||
      context.ticket.session_id != session.session_id) Fail();
  context.depth = 1;
  context.phase = Phase::kWriting;
}

void LeaveJitWrite() noexcept {
  const auto session = CurrentSession();
  if (context.phase != Phase::kWriting || !context.depth) Fail();
  if (context.depth > 1) {
    --context.depth;
    return;
  }
  context.phase = Phase::kPublishing;
  if (GetJitOwner().EndWrite(session, context.ticket) !=
      JitStatus::kComplete) Fail();
  context = WriteContext{};
}

void FlushJit(void* address, std::size_t length) noexcept {
  if (!length) return;
  const auto session = CurrentSession();
  const auto start = reinterpret_cast<std::uintptr_t>(address);
  if (!Range(start, length) ||
      GetJitOwner().Flush(session, Writer(), start, length) !=
          JitStatus::kComplete) Fail();
}

void RegisterJitObject(std::uintptr_t address, std::size_t length) noexcept {
  const auto session = CurrentSession();
  if (!Range(address, length) ||
      GetJitOwner().RegisterObject(session, Writer(), address, length) !=
          JitStatus::kComplete) Fail();
}

void RetireJitObject(std::uintptr_t address, std::size_t length) noexcept {
  const auto session = CurrentSession();
  if (!Range(address, length) ||
      GetJitOwner().RetireObject(session, Writer(), address, length) !=
          JitStatus::kComplete) Fail();
}

void RetireJitRange(std::uintptr_t address, std::size_t length) noexcept {
  const auto session = CurrentSession();
  if (!PageRange(address, length) ||
      GetJitOwner().RetireRange(session, Writer(), address, length) !=
          JitStatus::kComplete) Fail();
}

void* AllocateJitMemory(void* hint, std::size_t length, std::size_t alignment,
                        JitPermission permission, bool shared,
                        std::int64_t shared_handle,
                        std::uint64_t shared_offset, bool fixed) noexcept {
  const auto session = CurrentSession();
  auto start = reinterpret_cast<std::uintptr_t>(hint);
  if (!Permission(permission) || !length || length % kPageSize ||
      alignment < kPageSize || (alignment & (alignment - 1)) ||
      length > std::numeric_limits<std::uintptr_t>::max() - start ||
      (fixed && (!start || start % alignment)) || shared_handle < -1 ||
      shared_offset % kPageSize ||
      shared_offset > std::numeric_limits<std::uint64_t>::max() - length) {
    return nullptr;
  }
  JitMemoryRequest request;
  request.address = start;
  request.length = length;
  request.alignment = alignment;
  request.permission = permission;
  request.shared = shared;
  request.shared_handle = shared_handle;
  request.shared_offset = shared_offset;
  request.fixed = fixed;
  std::uintptr_t result;
  return Memory(session, request, &result) ? reinterpret_cast<void*>(result)
                                          : nullptr;
}

bool ChangeJitMemory(JitMemoryOperation operation, void* address,
                     std::size_t length, JitPermission permission) noexcept {
  const auto session = CurrentSession();
  const auto start = reinterpret_cast<std::uintptr_t>(address);
  if (!PageRange(start, length) || !Permission(permission)) return false;
  switch (operation) {
    case JitMemoryOperation::kFree:
    case JitMemoryOperation::kProtect:
    case JitMemoryOperation::kRecommit:
    case JitMemoryOperation::kDiscard:
    case JitMemoryOperation::kDecommit:
    case JitMemoryOperation::kSeal:
      break;
    default:
      return false;
  }
  JitMemoryRequest request;
  request.operation = operation;
  request.address = start;
  request.length = length;
  request.permission = permission;
  std::uintptr_t result;
  return Memory(session, request, &result);
}

bool RemapJitMemory(const void* address, void* destination, std::size_t length,
                    JitPermission permission) noexcept {
  const auto session = CurrentSession();
  const auto source = reinterpret_cast<std::uintptr_t>(address);
  const auto target = reinterpret_cast<std::uintptr_t>(destination);
  if (!PageRange(source, length) || !PageRange(target, length) ||
      (!Permission(permission) &&
       permission != JitPermission::kPreserveExisting)) return false;
  JitMemoryRequest request;
  request.operation = JitMemoryOperation::kRemap;
  request.address = source;
  request.new_address = target;
  request.length = length;
  request.permission = permission;
  std::uintptr_t result;
  return Memory(session, request, &result);
}

}  // namespace cyxia
