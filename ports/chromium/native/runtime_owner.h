// Copyright 2026 CyxiaOS contributors.
// Internal source-port interface. This is not a syscall or wire ABI.
#ifndef CYXIA_RUNTIME_OWNER_H_
#define CYXIA_RUNTIME_OWNER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyxia {

struct RuntimeIdentity {
  std::array<std::uint8_t, 32> manifest_sha256{};
  std::uint64_t generation = 0;
};

struct OwnerSession {
  std::uint64_t owner_id = 0;
  std::uint64_t owner_generation = 0;
  std::uint64_t session_id = 0;
  std::uint64_t authority_generation = 0;
  RuntimeIdentity runtime{};
};

enum class ProcessRole { kBrowser, kZygote, kRenderer, kNetwork, kGraphics };
enum class EntryKind { kInitial, kZygoteChild };
enum class LaunchKind { kExec, kZygoteFork };
enum class Status { kOk, kUnavailable, kDenied, kCapacity, kInvalid, kUnknown };
enum class DescriptorKind {
  kPosix, kGlobal, kPidOracle, kForkControlRead, kForkParentWrite
};

struct DescriptorMapping {
  int source = -1;
  std::uint32_t destination = 0;
  DescriptorKind kind = DescriptorKind::kPosix;
  std::int64_t region_offset = 0;
  std::uint64_t region_bytes = 0;
  bool whole_file = true;
};

// Limits for this source adapter, not new native deployment capacities.
inline constexpr std::size_t kMaxArguments = 256;
inline constexpr std::size_t kMaxArgumentBytes = 65536;
inline constexpr std::size_t kMaxDescriptors = 64;
inline constexpr int kMaxDescriptorNumber = 1023;

// The adapter owns this immutable copy for the duration of the call. An owner
// must snapshot/pin its own request record before accepting asynchronous work.
// FD integers, argv role names, and these bounds grant no native authority.
struct LaunchSnapshot {
  ProcessRole role = ProcessRole::kBrowser;
  LaunchKind kind = LaunchKind::kExec;
  std::vector<std::string> arguments;
  std::vector<DescriptorMapping> descriptors;
};

struct LaunchResult {
  Status status = Status::kUnavailable;
  // Exec: strictly positive native PID. Fork: positive parent PID, or zero
  // only in the newly admitted child. No PID is an authorization credential.
  std::int64_t process_id = -1;
};

class RuntimeOwner {
 public:
  virtual ~RuntimeOwner() = default;

  // Must read an already-enrolled, protected current registration. A false
  // result leaves no session to consume. No environment/argv/UID fallback.
  virtual bool CurrentProcessSession(OwnerSession* session) noexcept = 0;

  // The provider verifies the immutable executable/loader/library closure,
  // actual parent and derivation, current authority, native template and
  // RuntimeBundle generation. The role is an untrusted claim to compare with
  // that registration. kOk is forbidden before the native sandbox is installed.
  // Repeated calls are idempotent revalidation of that SAME registration and
  // session; they never admit a new identity, grant rights again, advance a
  // generation, or reset cumulative budgets/old obligations. A post-fork call
  // validates the child registration, never the copied parent's session.
  virtual Status EnterProcess(const RuntimeIdentity& expected,
                              ProcessRole claimed_role,
                              EntryKind kind,
                              OwnerSession* session) noexcept = 0;

  // A single native-owner operation reserves completion/recovery supply,
  // compares ALL arguments/feature choices with the pinned launch profile,
  // snapshots actual FD/OFD and Mojo objects, sanitizes all seven inheritance
  // classes (including non-FD mappings), rechecks current authorization at the
  // release point, and launches through the existing scheduler. kForkControlRead
  // must retain the private PID-handshake read end in the child; kForkParentWrite
  // explicitly excludes its write end from the child but preserves the parent's
  // copy. The child releases its copied ScopedFD wrapper without another close.
  // Fork retains the requested FD numbers; global descriptor keys are NOT
  // POSIX remap destinations. Exec always
  // selects the expected immutable runtime's content_shell object, never
  // argv[0] as executable authority. Fork must not release untrusted execution
  // or grant a fresh JIT session before purification commits.
  //
  // kUnknown retains the original request, stopped child and recovery custody
  // in the native owner. It must never be translated to retry, close/release,
  // a new request key, or a Linux fallback by this caller. kOk returns only a
  // definite PID (or the authenticated fork-child return described above).
  virtual LaunchResult LaunchChild(const OwnerSession& parent,
                                   const RuntimeIdentity& expected,
                                   const LaunchSnapshot& request) noexcept = 0;
};

// Strong symbols, deliberately without weak/default implementations. A target
// build must link the reviewed native provider. ExpectedRuntimeIdentity reads
// the immutable RuntimeBundle identity pinned by the protected load transaction;
// it is not an argv/env-selected identity or an application self-grant. A full
// manifest includes the final executable digest and therefore is NOT compiled
// into that executable (which would create a self-referential hash cycle).
// Neither a test provider nor a host Linux implementation is a target backend.
RuntimeOwner& GetRuntimeOwner() noexcept;
const RuntimeIdentity& ExpectedRuntimeIdentity() noexcept;

bool SameRuntime(const RuntimeIdentity& a, const RuntimeIdentity& b) noexcept;
bool ValidSession(const OwnerSession& session) noexcept;

}  // namespace cyxia

#endif  // CYXIA_RUNTIME_OWNER_H_
