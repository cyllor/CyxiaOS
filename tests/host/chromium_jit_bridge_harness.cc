// Host-only adapter behavior fixture. This provider is NOT a native backend.
#include "cyxia/jit_bridge.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <sys/resource.h>

namespace cyxia {
namespace {
std::string scenario;
RuntimeIdentity expected{{1, 2, 3}, 7};
OwnerSession current{11, 13, 17, 19, expected};
int begin_count = 0, end_count = 0, memory_count = 0, flush_count = 0;
int register_count = 0, retire_count = 0;
int retire_range_count = 0;
bool active = false;
JitWriteTicket accepted;
JitMemoryRequest last_memory;

void Trace(const char* operation, int count) {
  std::printf("native-%s:%d\n", operation, count);
  std::fflush(stdout);
}
void Session(const OwnerSession& session) {
  assert(session.owner_id == current.owner_id);
  assert(session.session_id == current.session_id);
  assert(session.authority_generation == current.authority_generation);
  assert(session.runtime.manifest_sha256 == expected.manifest_sha256);
}
void Writer(const JitWriteTicket* writer) {
  assert((writer != nullptr) == active);
  if (writer) {
    assert(writer->request_id == accepted.request_id);
    assert(writer->content_generation == accepted.content_generation);
    assert(writer->session_id == accepted.session_id);
  }
}

class RuntimeFixture final : public RuntimeOwner {
 public:
  bool CurrentProcessSession(OwnerSession* session) noexcept override {
    *session = current;
    return scenario != "unenrolled";
  }
  Status EnterProcess(const RuntimeIdentity&, ProcessRole, EntryKind,
                      OwnerSession*) noexcept override {
    std::abort();  // JIT must only consume an existing protected registration.
  }
  LaunchResult LaunchChild(const OwnerSession&, const RuntimeIdentity&,
                           const LaunchSnapshot&) noexcept override {
    std::abort();
  }
};

class JitFixture final : public JitOwner {
 public:
  JitStatus BeginWrite(const OwnerSession& session,
                       JitWriteTicket* ticket) noexcept override {
    Session(session);
    assert(!active);
    Trace("begin", ++begin_count);
    active = true;
    accepted = {static_cast<std::uint64_t>(100 + begin_count),
                static_cast<std::uint64_t>(200 + begin_count), session.session_id};
    *ticket = accepted;
    if (scenario == "bad-ticket") ++ticket->session_id;
    return scenario == "begin-unknown" ? JitStatus::kRetained
                                         : JitStatus::kComplete;
  }
  JitStatus EndWrite(const OwnerSession& session,
                     const JitWriteTicket& ticket) noexcept override {
    Session(session);
    Writer(&ticket);
    Trace("end", ++end_count);
    if (scenario == "end-unknown") return JitStatus::kRetained;
    if (scenario == "end-revoked") return JitStatus::kRejected;
    active = false;
    return JitStatus::kComplete;
  }
  JitStatus Flush(const OwnerSession& session, const JitWriteTicket* writer,
                  std::uintptr_t address, std::size_t length) noexcept override {
    Session(session);
    Writer(writer);
    assert(address == 0x10003 && length == 29);
    Trace("flush", ++flush_count);
    return scenario == "flush-unknown" ? JitStatus::kRetained
                                         : JitStatus::kComplete;
  }
  JitStatus RegisterObject(const OwnerSession& session,
                           const JitWriteTicket* writer,
                           std::uintptr_t address,
                           std::size_t length) noexcept override {
    Session(session);
    Writer(writer);
    assert(address == 0x10000 && length == 64);
    Trace("register", ++register_count);
    return JitStatus::kComplete;
  }
  JitStatus RetireObject(const OwnerSession& session,
                         const JitWriteTicket* writer,
                         std::uintptr_t address,
                         std::size_t length) noexcept override {
    Session(session);
    Writer(writer);
    assert(address == 0x10000 && length == 64);
    Trace("retire", ++retire_count);
    return scenario == "retire-referenced" ? JitStatus::kRetained
                                             : JitStatus::kComplete;
  }
  JitStatus RetireRange(const OwnerSession& session,
                        const JitWriteTicket* writer,
                        std::uintptr_t address,
                        std::size_t length) noexcept override {
    Session(session);
    Writer(writer);
    assert(address == 0x10000 && length == 4096);
    // An object still registered in the page must be dealt with by this
    // native range operation, not assumed gone by V8's metadata deletion.
    assert(register_count == 1 && retire_count == 0);
    Trace("retire-range", ++retire_range_count);
    return scenario == "range-referenced" ? JitStatus::kRetained
                                            : JitStatus::kComplete;
  }
  JitStatus Memory(const OwnerSession& session, const JitWriteTicket* writer,
                   const JitMemoryRequest& request,
                   std::uintptr_t* result) noexcept override {
    Session(session);
    Writer(writer);
    Trace("memory", ++memory_count);
    last_memory = request;
    if (scenario == "memory-rejected") return JitStatus::kRejected;
    if (scenario == "memory-unknown") return JitStatus::kRetained;
    *result = request.operation == JitMemoryOperation::kAllocate
                  ? 0x10000 : request.operation == JitMemoryOperation::kRemap
                                 ? request.new_address : request.address;
    if (scenario == "bad-address") ++*result;
    return JitStatus::kComplete;
  }
};
RuntimeFixture runtime;
JitFixture jit;
}  // namespace
RuntimeOwner& GetRuntimeOwner() noexcept { return runtime; }
JitOwner& GetJitOwner() noexcept { return jit; }
const RuntimeIdentity& ExpectedRuntimeIdentity() noexcept { return expected; }
}  // namespace cyxia

int main(int argc, char** argv) {
  using namespace cyxia;
  rlimit limit{0, 0};
  setrlimit(RLIMIT_CORE, &limit);
  assert(argc == 2);
  scenario = argv[1];
  if (scenario == "nested") {
    EnterJitWrite();
    EnterJitWrite();
    RegisterJitObject(0x10000, 64);
    FlushJit(reinterpret_cast<void*>(0x10003), 29);
    LeaveJitWrite();
    assert(begin_count == 1 && end_count == 0 && active);
    RetireJitObject(0x10000, 64);
    LeaveJitWrite();
    assert(begin_count == 1 && end_count == 1 && !active);
    EnterJitWrite();
    LeaveJitWrite();
    assert(begin_count == 2 && end_count == 2);
  } else if (scenario == "range-retire") {
    EnterJitWrite();
    RegisterJitObject(0x10000, 64);
    RetireJitRange(0x10000, 4096);
    LeaveJitWrite();
    assert(retire_range_count == 1 && retire_count == 0);
    assert(ChangeJitMemory(JitMemoryOperation::kFree,
                           reinterpret_cast<void*>(0x10000), 4096));
  } else if (scenario == "memory") {
    void* base = AllocateJitMemory(nullptr, 4096, 8192,
                                   JitPermission::kManagedJit);
    assert(base == reinterpret_cast<void*>(0x10000));
    assert(last_memory.permission == JitPermission::kManagedJit);
    assert(last_memory.alignment == 8192);
    for (auto operation : {JitMemoryOperation::kProtect,
                            JitMemoryOperation::kRecommit,
                            JitMemoryOperation::kDiscard,
                            JitMemoryOperation::kDecommit,
                            JitMemoryOperation::kSeal,
                            JitMemoryOperation::kFree}) {
      assert(ChangeJitMemory(operation, base, 4096));
      assert(last_memory.operation == operation);
    }
    assert(RemapJitMemory(base, reinterpret_cast<void*>(0x20000), 4096,
                          JitPermission::kPreserveExisting));
    assert(last_memory.permission == JitPermission::kPreserveExisting);
    assert(AllocateJitMemory(base, 4096, 4096, JitPermission::kRead,
                             true, 43, 8192, true) == base);
    assert(last_memory.shared && last_memory.shared_handle == 43);
    assert(last_memory.shared_offset == 8192 && last_memory.fixed);
    EnterJitWrite();
    assert(ChangeJitMemory(JitMemoryOperation::kRecommit, base, 4096,
                           JitPermission::kManagedJit));
    LeaveJitWrite();
  } else if (scenario == "invalid-ranges") {
    auto top = std::numeric_limits<std::uintptr_t>::max();
    assert(!AllocateJitMemory(nullptr, 4095, 4096, JitPermission::kManagedJit));
    assert(!AllocateJitMemory(nullptr, 4096, 12288, JitPermission::kManagedJit));
    assert(!AllocateJitMemory(reinterpret_cast<void*>(top - 4095), 4096,
                               4096, JitPermission::kManagedJit));
    assert(!AllocateJitMemory(nullptr, 4096, 4096,
                               JitPermission::kPreserveExisting));
    assert(!ChangeJitMemory(JitMemoryOperation::kFree,
                             reinterpret_cast<void*>(0x10001), 4096));
    assert(!ChangeJitMemory(JitMemoryOperation::kAllocate,
                             reinterpret_cast<void*>(0x10000), 4096));
    assert(memory_count == 0);
  } else if (scenario == "memory-rejected") {
    assert(!AllocateJitMemory(nullptr, 4096, 4096, JitPermission::kManagedJit));
    assert(memory_count == 1);
  } else if (scenario == "memory-unknown" || scenario == "bad-address") {
    AllocateJitMemory(nullptr, 4096, 4096, JitPermission::kManagedJit);
    return 90;
  } else if (scenario == "unmatched-close") {
    LeaveJitWrite();
    return 90;
  } else {
    if (scenario == "wrong-runtime") ++current.runtime.generation;
    if (scenario == "empty-runtime") expected.manifest_sha256.fill(0);
    EnterJitWrite();
    if (scenario == "session-change") ++current.session_id;
    if (scenario == "authority-change") ++current.authority_generation;
    if (scenario == "owner-change") ++current.owner_generation;
    if (scenario == "nesting-overflow") {
      for (int i = 0; i < 64; ++i) EnterJitWrite();
    }
    if (scenario == "flush-unknown") {
      FlushJit(reinterpret_cast<void*>(0x10003), 29);
    }
    if (scenario == "retire-referenced") RetireJitObject(0x10000, 64);
    if (scenario == "range-referenced") {
      RegisterJitObject(0x10000, 64);
      RetireJitRange(0x10000, 4096);
      // The real UnregisterJitPage hook appears before any split/erase. A
      // retained result must never return to that metadata mutation/free.
      std::puts("PAGE_METADATA_DELETED");
    }
    LeaveJitWrite();
    return 90;  // Every scenario in this block must terminate fail-closed.
  }
  std::puts("HOST_ADAPTER_PASS; native_jit_execution=NOT_RUN");
}
