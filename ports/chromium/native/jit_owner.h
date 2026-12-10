// Copyright 2026 CyxiaOS contributors.
// Internal source-port contract, not a syscall, wire ABI or deployment profile.
#ifndef CYXIA_JIT_OWNER_H_
#define CYXIA_JIT_OWNER_H_

#include <cstddef>
#include <cstdint>

#include "cyxia/runtime_owner.h"

namespace cyxia {

// These values describe V8's intent; none are native permission bit values.
// In particular kManagedJit never means a writable executable physical alias.
enum class JitPermission {
  kNoAccess,
  kRead,
  kReadWrite,
  kReadExecute,
  kManagedJit,
  kNoAccessWillJitLater,
  // RemapShared only: preserve the protected source object's permissions.
  kPreserveExisting,
};

enum class JitMemoryOperation {
  kAllocate,
  kFree,
  kProtect,
  kRecommit,
  kDiscard,
  kDecommit,
  kSeal,
  kRemap,
};

// kDecommit retains the VA reservation but, after actual stop/alias/reference
// obligations permit, detaches the previous backing (including shared OFD
// mappings) and leaves inaccessible private anonymous, zero-on-next-commit
// memory. It is not merely PROT_NONE. kDiscard keeps the existing mapping
// identity/permission contract while discarding eligible backing contents;
// neither operation may discard code still needed by an executor/reference.

// Complete is a terminal native receipt. Rejected proves no acceptance/effect.
// Retained means accepted or unknown work remains with the native owner. The
// synchronous V8 caller must terminate rather than replay it with a fresh key.
enum class JitStatus { kComplete, kRejected, kRetained };

struct JitWriteTicket {
  std::uint64_t request_id = 0;
  std::uint64_t content_generation = 0;
  std::uint64_t session_id = 0;
};

struct JitMemoryRequest {
  JitMemoryOperation operation = JitMemoryOperation::kAllocate;
  JitPermission permission = JitPermission::kNoAccess;
  std::uintptr_t address = 0;
  std::uintptr_t new_address = 0;
  std::size_t length = 0;
  std::size_t alignment = 4096;
  // Caller FD values are lookup inputs, never capability identities. The
  // provider snapshots the actual OFD/owner/generation before acceptance.
  std::int64_t shared_handle = -1;
  std::uint64_t shared_offset = 0;
  bool shared = false;
  bool fixed = false;
};

class JitOwner {
 public:
  virtual ~JitOwner() = default;

  // All methods route to the existing native VM, FrameMeta, authorization and
  // scheduler owners. They must not maintain a competing physical ledger.
  // Per request: verify this protected session and the immutable RuntimeBundle,
  // reserve bounded normal/completion/recovery supply, then accept once.
  virtual JitStatus Memory(const OwnerSession& session,
                           const JitWriteTicket* writer,
                           const JitMemoryRequest& request,
                           std::uintptr_t* result_address) noexcept = 0;

  // Before returning Complete, close new JIT entries, reliably quiesce all
  // affected executors/aliases (including other processes sharing frames),
  // finish required descriptor invalidations, and grant only RW/NX writes to
  // this thread. Preserve old stack/return/reference obligations. A C++ lock,
  // thread-local flag, Linux mprotect or caller-provided proof is insufficient.
  // The provider serializes competing writers with finite progress bounds.
  virtual JitStatus BeginWrite(const OwnerSession& session,
                              JitWriteTicket* ticket) noexcept = 0;

  // Freeze every writer; revoke all writable aliases; check current authority;
  // perform HAL cache/PTE/TLB publication and exact actual-CPU generation ACKs
  // before reopening execution. Includes newly admitted pages and subsequent
  // writes, optimizing/deoptimizing code and enabled Wasm jump-table patches.
  // Missing ACK/timeout/revocation stays closed and retains the original key.
  virtual JitStatus EndWrite(const OwnerSession& session,
                            const JitWriteTicket& ticket) noexcept = 0;

  // During a writer transaction this records/flushes a dirty range but MUST
  // NOT reopen execution. Without a writer it may only operate on a previously
  // sealed authorized object. The final EndWrite still owns publication.
  virtual JitStatus Flush(const OwnerSession& session,
                         const JitWriteTicket* writer,
                         std::uintptr_t address,
                         std::size_t length) noexcept = 0;

  // V8 allocation metadata is an untrusted range claim. Bind it to the actual
  // owned JIT mapping and a non-reusable native object generation. Retirement
  // cannot complete while any stack, return address, callback, entry, shared
  // alias or other protected reference can still use the object. Physical
  // pages and result/receipt obligations remain separately accounted.
  virtual JitStatus RegisterObject(const OwnerSession& session,
                                  const JitWriteTicket* writer,
                                  std::uintptr_t address,
                                  std::size_t length) noexcept = 0;
  virtual JitStatus RetireObject(const OwnerSession& session,
                                const JitWriteTicket* writer,
                                std::uintptr_t address,
                                std::size_t length) noexcept = 0;

  // Whole/sub-page removal can bypass V8's individual unregister callbacks.
  // Before V8 drops that metadata, the native owner must freeze and retire
  // every actual code object overlapping this range. Reject partial-object
  // cuts or any live reference; caller page/map metadata is not retirement
  // proof. This does not itself unmap/release physical backing or receipts.
  virtual JitStatus RetireRange(const OwnerSession& session,
                               const JitWriteTicket* writer,
                               std::uintptr_t address,
                               std::size_t length) noexcept = 0;
};

// Strong symbol: intentionally no weak provider, mprotect shim, host fallback
// or successful stub. A target link without the native provider must fail.
JitOwner& GetJitOwner() noexcept;

}  // namespace cyxia
#endif  // CYXIA_JIT_OWNER_H_
