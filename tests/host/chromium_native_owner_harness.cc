#include "cyxia/jit_owner.h"
#include "cyxia/native_owner_protocol.h"
#include <cassert>
#include <cstring>
#include <iostream>

using namespace cyxia;
using namespace cyxia::native_owner;
namespace {
std::uint64_t calls = 0, last_request = 0;
int failure = 0;
OwnerSession identity{17, 3, 41, 5, {{1}, 7}};
Message observed{};
void Session(Message& m) {
  m[4] = identity.owner_id; m[5] = identity.owner_generation;
  m[6] = identity.session_id; m[7] = identity.authority_generation;
  m[8] = identity.runtime.generation;
  std::memcpy(m.data() + 9, identity.runtime.manifest_sha256.data(), 32);
}
}

extern "C" std::int64_t cyxia_owner_test_ioctl(int fd, std::uint64_t command,
                                               Message* message) noexcept {
  ++calls;
  assert(fd == kEndpoint && command == kIoctl);
  assert((*message)[0] == kMagic && (*message)[1] == kVersion);
  assert((*message)[3] > last_request);
  last_request = (*message)[3];
  observed = *message;
  if (failure == 1) return -38;
  if (failure == 2) return -14;
  (*message)[13] = failure == 3 ? 2 : failure == 4 ? 1 : 0;
  (*message)[14] = failure == 4 ? static_cast<std::uint64_t>(-13) : 0;
  Session(*message);
  if (failure == 5) (*message)[3]++;
  if (failure == 6) (*message)[6]++;
  if (failure == 7) (*message)[14] = static_cast<std::uint64_t>(-5);
  if (observed[2] == static_cast<std::uint64_t>(Operation::kBegin)) {
    (*message)[16] = observed[3]; (*message)[17] = 9; (*message)[18] = identity.session_id;
  }
  if (observed[2] == static_cast<std::uint64_t>(Operation::kLaunch)) {
    (*message)[21] = 19;
    if (failure >= 8 && failure <= 11) {
      (*message)[21] = 0; (*message)[4] = 19; (*message)[6] = 42;
      if (failure == 9) (*message)[5]++;
      if (failure == 10) (*message)[7]++;
      if (failure == 11) (*message)[6] = identity.session_id;
    }
  }
  if (observed[2] == static_cast<std::uint64_t>(Operation::kMemory)) (*message)[21] = 0x40000;
  // Preserve the ioctl key and the outer session, change one inner field.
  if (failure >= 12 && failure <= 16) ++(*message)[16 + failure - 12];
  return 0;
}

int main() {
  auto& runtime = GetRuntimeOwner(); auto& jit = GetJitOwner();
  for (std::size_t i = 0; i < identity.runtime.manifest_sha256.size(); ++i)
    identity.runtime.manifest_sha256[i] = static_cast<std::uint8_t>(0x80 + i);
  OwnerSession session{};
  assert(runtime.CurrentProcessSession(&session));
  assert(session.session_id == identity.session_id);
  assert(session.runtime.manifest_sha256 == identity.runtime.manifest_sha256);
  assert(SameRuntime(ExpectedRuntimeIdentity(), identity.runtime));
  assert(runtime.EnterProcess(identity.runtime, ProcessRole::kBrowser,
                              EntryKind::kInitial, &session) == Status::kOk);
  assert(observed[9] == 0x8786858483828180ULL && observed[12] == 0x9f9e9d9c9b9a9998ULL);
  auto wrong = identity.runtime; ++wrong.generation;
  assert(runtime.EnterProcess(wrong, ProcessRole::kBrowser,
                              EntryKind::kInitial, &session) == Status::kDenied);
  wrong = identity.runtime; wrong.manifest_sha256.back() ^= 1;
  assert(runtime.EnterProcess(wrong, ProcessRole::kBrowser,
                              EntryKind::kInitial, &session) == Status::kDenied);
  JitWriteTicket ticket{};
  assert(jit.BeginWrite(identity, &ticket) == JitStatus::kComplete);
  assert(ticket.session_id == identity.session_id && ticket.content_generation == 9);
  assert(jit.Flush(identity, &ticket, 0x40000, 16) == JitStatus::kComplete);
  assert(observed[16] == ticket.request_id && observed[19] == 0x40000);
  assert(jit.RegisterObject(identity, &ticket, 0x40000, 16) == JitStatus::kComplete);
  assert(jit.EndWrite(identity, ticket) == JitStatus::kComplete);
  assert(jit.RetireObject(identity, nullptr, 0x40000, 16) == JitStatus::kComplete);
  assert(jit.RetireRange(identity, nullptr, 0x40000, 4096) == JitStatus::kComplete);
  JitMemoryRequest memory{}; memory.length = 4096; memory.permission = JitPermission::kManagedJit;
  std::uintptr_t address = 123;
  assert(jit.Memory(identity, &ticket, memory, &address) == JitStatus::kComplete);
  assert(address == 0x40000 && observed[23] == 4);
  auto before = calls; memory.length = 0;
  assert(jit.Memory(identity, nullptr, memory, &address) == JitStatus::kRejected);
  assert(calls == before && address == 0);
  LaunchSnapshot launch{}; launch.role = ProcessRole::kZygote;
  launch.arguments = {"content_shell", "--type=zygote"};
  launch.descriptors = {{4, 7, DescriptorKind::kPosix, 0, 0, true},
                        {8, 9, DescriptorKind::kGlobal, 0x0102030405060708LL, 4096, false}};
  assert(runtime.LaunchChild(identity, identity.runtime, launch).process_id == 19);
  assert(observed[22] == 2 && observed[23] == 2 && observed[24] == 1);
  assert(observed[32] == 0x0000000700000004ULL && observed[33] == 0x0000000100000000ULL);
  assert(observed[36] == 0x0000000900000008ULL && observed[37] == 1);
  assert(observed[38] == 0x0102030405060708ULL && observed[39] == 4096);
  assert(std::memcmp(reinterpret_cast<const char*>(observed.data()) + kPayload + 64,
                     "content_shell\0--type=zygote\0", 28) == 0);
  launch.arguments = {std::string(kBytes - kPayload - 64 - 1, static_cast<char>(0xe9))};
  assert(runtime.LaunchChild(identity, identity.runtime, launch).process_id == 19);
  assert(observed[15] == kBytes - kPayload && observed.back() == 0x00e9e9e9e9e9e9e9ULL);
  launch.arguments[0].push_back('x'); before = calls;
  assert(runtime.LaunchChild(identity, identity.runtime, launch).status == Status::kCapacity);
  launch.arguments = {std::string("a\0b", 3)};
  assert(runtime.LaunchChild(identity, identity.runtime, launch).status == Status::kInvalid);
  assert(calls == before);
  auto full = launch;
  full.descriptors.assign(kMaxDescriptors, launch.descriptors.front());
  const auto argument_bytes = kBytes - kPayload - 4 * sizeof(Message::value_type) * kMaxDescriptors;
  full.arguments = {std::string(argument_bytes - 2, 'z'), ""};
  assert(runtime.LaunchChild(identity, identity.runtime, full).process_id == 19);
  assert(observed[23] == kMaxDescriptors && observed[15] == kBytes - kPayload);
  assert(observed.back() == 0x00007a7a7a7a7a7aULL);
  before = calls;
  full.descriptors.push_back(launch.descriptors.front());
  assert(runtime.LaunchChild(identity, identity.runtime, full).status == Status::kCapacity);
  assert(calls == before);
  for (int value : {1, 2, 3, 4, 5, 6, 7}) {
    failure = value;
    const auto result = jit.Flush(identity, &ticket, 0x40000, 16);
    assert(result == ((value == 1 || value == 4) ? JitStatus::kRejected : JitStatus::kRetained));
  }
  failure = 2; launch.arguments = {"content_shell", "--type=zygote"};
  assert(runtime.LaunchChild(identity, identity.runtime, launch).status == Status::kUnknown);
  launch.kind = LaunchKind::kZygoteFork; launch.role = ProcessRole::kRenderer;
  failure = 8;
  const auto child = runtime.LaunchChild(identity, identity.runtime, launch);
  assert(child.status == Status::kOk && child.process_id == 0);
  for (int value : {9, 10, 11}) {
    failure = value;
    assert(runtime.LaunchChild(identity, identity.runtime, launch).status == Status::kUnknown);
  }
  failure = 12;
  JitWriteTicket wrong_begin{};
  before = calls;
  assert(jit.BeginWrite(identity, &wrong_begin) == JitStatus::kRetained);
  assert(!wrong_begin.request_id && !wrong_begin.content_generation && !wrong_begin.session_id);
  assert(calls == before + 1);
  memory.length = 4096;
  for (int field = 12; field <= 16; ++field) {
    failure = field;
    before = calls;
    assert(jit.EndWrite(identity, ticket) == JitStatus::kRetained);
    assert(jit.Flush(identity, &ticket, 0x40000, 16) == JitStatus::kRetained);
    assert(jit.RegisterObject(identity, &ticket, 0x40000, 16) == JitStatus::kRetained);
    assert(jit.RetireRange(identity, &ticket, 0x40000, 4096) == JitStatus::kRetained);
    assert(jit.Memory(identity, &ticket, memory, &address) == JitStatus::kRetained);
    assert(address == 0 && calls == before + 5);
  }
  std::cout << "native owner provider protocol: PASS\n";
}
