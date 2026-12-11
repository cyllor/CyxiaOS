// Strong providers for the separately enrolled native owner trial endpoint.
#include "cyxia/jit_owner.h"
#include "cyxia/native_owner_protocol.h"
#include <atomic>
#include <cstring>
#include <limits>

#if defined(CYXIAOS_OWNER_TEST_TRANSPORT) && defined(CYXIAOS_BROWSER_NATIVE)
#error "test transport must never enter a native target build"
#endif
#if !defined(CYXIAOS_OWNER_TEST_TRANSPORT) && \
    !(defined(__aarch64__) && defined(CYXIAOS_BROWSER_NATIVE))
#error "owner provider requires the native AArch64 target"
#endif

namespace cyxia {
namespace {
using namespace native_owner;
#if defined(CYXIAOS_OWNER_TEST_TRANSPORT)
extern "C" std::int64_t cyxia_owner_test_ioctl(int, std::uint64_t, Message*) noexcept;
#endif

std::int64_t Invoke(Message& message) noexcept {
#if defined(CYXIAOS_OWNER_TEST_TRANSPORT)
  return cyxia_owner_test_ioctl(kEndpoint, kIoctl, &message);
#elif defined(__aarch64__)
  register std::uint64_t x0 asm("x0") = kEndpoint;
  register std::uint64_t x1 asm("x1") = kIoctl;
  register std::uint64_t x2 asm("x2") = reinterpret_cast<std::uintptr_t>(&message);
  register std::uint64_t x8 asm("x8") = 29;  // Existing Linux ioctl, not native ABI3.
  asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
  return static_cast<std::int64_t>(x0);
#else
  (void)message;
  return -38;  // Unreachable: unsupported targets are a compile-time error.
#endif
}

std::atomic<std::uint64_t> sequence{0};
bool Initialize(Message& message, Operation operation) noexcept {
  auto current = sequence.load(std::memory_order_relaxed);
  do {
    if (current == std::numeric_limits<std::uint64_t>::max()) return false;
  } while (!sequence.compare_exchange_weak(current, current + 1,
                                          std::memory_order_relaxed));
  message = {};
  message[0] = kMagic; message[1] = kVersion;
  message[2] = static_cast<std::uint64_t>(operation); message[3] = current + 1;
  return true;
}

void StoreSession(Message& message, const OwnerSession& session) noexcept {
  message[4] = session.owner_id; message[5] = session.owner_generation;
  message[6] = session.session_id; message[7] = session.authority_generation;
  message[8] = session.runtime.generation;
  std::memcpy(message.data() + 9, session.runtime.manifest_sha256.data(), 32);
}
OwnerSession ReadSession(const Message& message) noexcept {
  OwnerSession session{};
  session.owner_id = message[4]; session.owner_generation = message[5];
  session.session_id = message[6]; session.authority_generation = message[7];
  session.runtime.generation = message[8];
  std::memcpy(session.runtime.manifest_sha256.data(), message.data() + 9, 32);
  return session;
}
bool Same(const OwnerSession& a, const OwnerSession& b) noexcept {
  return a.owner_id == b.owner_id && a.owner_generation == b.owner_generation &&
         a.session_id == b.session_id && a.authority_generation == b.authority_generation &&
         SameRuntime(a.runtime, b.runtime);
}

Completion Call(Message& message, const OwnerSession* expected = nullptr,
                bool child_return = false) noexcept {
  const auto key = message[3], operation = message[2];
  const auto status = Invoke(message);
  // These errors prove the endpoint was never selected. Other transport
  // failures may follow acceptance (e.g. failed reply copy) and retain custody.
  if (status == -38 || status == -25 || status == -9) {
    message[14] = static_cast<std::uint64_t>(status);
    return Completion::kRejected;
  }
  if (status != 0 || message[0] != kMagic || message[1] != kVersion ||
      message[2] != operation || message[3] != key || message[13] > 2)
    return Completion::kRetained;
  const auto completion = static_cast<Completion>(message[13]);
  if (completion != Completion::kComplete) return completion;
  if (message[14] != 0) return Completion::kRetained;
  const auto actual = ReadSession(message);
  if (!ValidSession(actual) || (expected && !Same(actual, *expected) &&
      !(child_return && message[21] == 0 &&
        actual.owner_id != expected->owner_id &&
        actual.owner_generation == expected->owner_generation &&
        actual.authority_generation == expected->authority_generation &&
        actual.session_id != expected->session_id &&
        SameRuntime(actual.runtime, expected->runtime))))
    return Completion::kRetained;
  return completion;
}
Status RuntimeStatus(Completion completion, const Message& message) noexcept {
  if (completion == Completion::kComplete) return Status::kOk;
  if (completion == Completion::kRetained) return Status::kUnknown;
  switch (static_cast<std::int64_t>(message[14])) {
    case -1: case -13: return Status::kDenied;
    case -7: case -12: case -24: case -28: return Status::kCapacity;
    case -22: return Status::kInvalid;
    default: return Status::kUnavailable;
  }
}
JitStatus JitResult(Completion completion) noexcept {
  switch (completion) {
    case Completion::kComplete: return JitStatus::kComplete;
    case Completion::kRejected: return JitStatus::kRejected;
    case Completion::kRetained: return JitStatus::kRetained;
  }
  return JitStatus::kRetained;
}
bool Writer(Message& message, const OwnerSession& session,
            const JitWriteTicket* ticket) noexcept {
  if (!ValidSession(session)) return false;
  StoreSession(message, session);
  if (!ticket) return true;
  if (!ticket->request_id || !ticket->content_generation || ticket->session_id != session.session_id)
    return false;
  message[16] = ticket->request_id; message[17] = ticket->content_generation;
  message[18] = ticket->session_id;
  return true;
}

class NativeRuntimeOwner final : public RuntimeOwner {
 public:
  bool CurrentProcessSession(OwnerSession* session) noexcept override {
    if (!session) return false;
    *session = {};
    Message message{};
    if (!Initialize(message, Operation::kQuery) || Call(message) != Completion::kComplete)
      return false;
    *session = ReadSession(message);
    return true;
  }
  Status EnterProcess(const RuntimeIdentity& expected, ProcessRole role,
                      EntryKind kind, OwnerSession* session) noexcept override {
    if (!session) return Status::kInvalid;
    *session = {};
    OwnerSession current{};
    if (!CurrentProcessSession(&current)) return Status::kUnavailable;
    if (!SameRuntime(current.runtime, expected)) return Status::kDenied;
    Message message{};
    if (!Initialize(message, Operation::kEnter)) return Status::kCapacity;
    StoreSession(message, current);
    message[22] = static_cast<std::uint64_t>(role);
    message[23] = static_cast<std::uint64_t>(kind);
    const auto completion = Call(message, &current);
    if (completion == Completion::kComplete) *session = ReadSession(message);
    return RuntimeStatus(completion, message);
  }
  LaunchResult LaunchChild(const OwnerSession& parent, const RuntimeIdentity& expected,
                           const LaunchSnapshot& request) noexcept override {
    if (!ValidSession(parent) || !SameRuntime(parent.runtime, expected))
      return {Status::kDenied, -1};
    if (request.arguments.empty() || request.arguments.size() > kMaxArguments ||
        request.descriptors.size() > kMaxDescriptors) return {Status::kCapacity, -1};
    Message message{};
    if (!Initialize(message, Operation::kLaunch)) return {Status::kCapacity, -1};
    StoreSession(message, parent);
    message[22] = request.arguments.size(); message[23] = request.descriptors.size();
    message[24] = static_cast<std::uint64_t>(request.role);
    message[25] = static_cast<std::uint64_t>(request.kind);
    auto* bytes = reinterpret_cast<std::uint8_t*>(message.data());
    std::size_t offset = kPayload;
    for (const auto& fd : request.descriptors) {
      const std::uint32_t header[] = {static_cast<std::uint32_t>(fd.source), fd.destination,
          static_cast<std::uint32_t>(fd.kind), fd.whole_file ? 1U : 0U};
      std::memcpy(bytes + offset, header, 16);
      std::memcpy(bytes + offset + 16, &fd.region_offset, 8);
      std::memcpy(bytes + offset + 24, &fd.region_bytes, 8);
      offset += 32;
    }
    for (const auto& arg : request.arguments) {
      if (arg.find('\0') != std::string::npos) return {Status::kInvalid, -1};
      if (arg.size() >= kBytes - offset) return {Status::kCapacity, -1};
      std::memcpy(bytes + offset, arg.c_str(), arg.size() + 1);
      offset += arg.size() + 1;
    }
    message[15] = offset - kPayload;
    const auto completion = Call(message, &parent, request.kind == LaunchKind::kZygoteFork);
    if (completion != Completion::kComplete) return {RuntimeStatus(completion, message), -1};
    const auto pid = static_cast<std::int64_t>(message[21]);
    if (pid < 0 || (pid == 0 && request.kind != LaunchKind::kZygoteFork))
      return {Status::kUnknown, -1};
    return {Status::kOk, pid};
  }
};

class NativeJitOwner final : public JitOwner {
 public:
  JitStatus Memory(const OwnerSession& session, const JitWriteTicket* writer,
                   const JitMemoryRequest& request, std::uintptr_t* result) noexcept override {
    if (!result) return JitStatus::kRejected;
    *result = 0;
    Message message{};
    if (!request.length || request.length > std::numeric_limits<std::uintptr_t>::max() - request.address ||
        !Initialize(message, Operation::kMemory) || !Writer(message, session, writer))
      return JitStatus::kRejected;
    message[19] = request.address; message[20] = request.length;
    message[22] = static_cast<std::uint64_t>(request.operation);
    message[23] = static_cast<std::uint64_t>(request.permission);
    message[24] = request.new_address; message[25] = request.alignment;
    message[26] = static_cast<std::uint64_t>(request.shared_handle);
    message[27] = request.shared_offset;
    message[28] = (request.shared ? 1U : 0U) | (request.fixed ? 2U : 0U);
    const auto completion = Call(message, &session);
    if (completion == Completion::kComplete) *result = message[21];
    return JitResult(completion);
  }
  JitStatus BeginWrite(const OwnerSession& session, JitWriteTicket* ticket) noexcept override {
    if (!ticket) return JitStatus::kRejected;
    *ticket = {};
    Message message{};
    if (!Initialize(message, Operation::kBegin) || !Writer(message, session, nullptr))
      return JitStatus::kRejected;
    const auto completion = Call(message, &session);
    if (completion != Completion::kComplete) return JitResult(completion);
    if (!message[16] || !message[17] || message[18] != session.session_id)
      return JitStatus::kRetained;
    *ticket = {message[16], message[17], message[18]};
    return JitStatus::kComplete;
  }
  JitStatus EndWrite(const OwnerSession& session, const JitWriteTicket& ticket) noexcept override {
    return Range(Operation::kEnd, session, &ticket, 0, 0);
  }
  JitStatus Flush(const OwnerSession& session, const JitWriteTicket* ticket,
                  std::uintptr_t address, std::size_t length) noexcept override {
    return Range(Operation::kFlush, session, ticket, address, length);
  }
  JitStatus RegisterObject(const OwnerSession& session, const JitWriteTicket* ticket,
                           std::uintptr_t address, std::size_t length) noexcept override {
    return Range(Operation::kRegister, session, ticket, address, length);
  }
  JitStatus RetireObject(const OwnerSession& session, const JitWriteTicket* ticket,
                         std::uintptr_t address, std::size_t length) noexcept override {
    return Range(Operation::kRetire, session, ticket, address, length);
  }
  JitStatus RetireRange(const OwnerSession& session, const JitWriteTicket* ticket,
                        std::uintptr_t address, std::size_t length) noexcept override {
    return Range(Operation::kRetireRange, session, ticket, address, length);
  }
 private:
  JitStatus Range(Operation operation, const OwnerSession& session,
                  const JitWriteTicket* ticket, std::uintptr_t address, std::size_t length) noexcept {
    Message message{};
    if ((operation != Operation::kEnd && (!length || length >
          std::numeric_limits<std::uintptr_t>::max() - address)) ||
        !Initialize(message, operation) || !Writer(message, session, ticket))
      return JitStatus::kRejected;
    message[19] = address; message[20] = length;
    return JitResult(Call(message, &session));
  }
};
NativeRuntimeOwner runtime;
NativeJitOwner jit;
}  // namespace

RuntimeOwner& GetRuntimeOwner() noexcept { return runtime; }
JitOwner& GetJitOwner() noexcept { return jit; }
const RuntimeIdentity& ExpectedRuntimeIdentity() noexcept {
  thread_local RuntimeIdentity identity{};
  OwnerSession session{};
  identity = runtime.CurrentProcessSession(&session) ? session.runtime : RuntimeIdentity{};
  return identity;
}
}  // namespace cyxia
