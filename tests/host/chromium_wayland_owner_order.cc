// Exercise the real Wayland override with an in-process test transport.
// Including the provider lets us deterministically pause between preparing
// a request and submitting it without timing sleeps or production hooks.
#include "cyxia/native_owner.cc"
#include <array>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <limits>
#include <thread>

using namespace cyxia;
using namespace cyxia::native_owner;

namespace {
std::atomic<std::uint64_t> accepted{0};
std::atomic<bool> in_transport{false};
}

extern "C" std::int64_t cyxia_owner_test_ioctl(
    int fd, std::uint64_t command, Message* m) noexcept {
  assert(fd == kEndpoint && command == kIoctl);
  assert((*m)[0] == kMagic && (*m)[1] == kVersion);
  assert((*m)[2] == static_cast<std::uint64_t>(Operation::kQuery));
  assert(!in_transport.exchange(true));
  std::this_thread::yield();
  if ((*m)[3] <= accepted.load()) {
    in_transport = false;
    return -13;
  }
  accepted.store((*m)[3]);
  for (std::size_t i = 4; i <= 9; ++i) (*m)[i] = i;
  in_transport = false;
  return 0;
}

int main() {
  // The main thread is preempted before ioctl. The GC worker overtakes it.
  Message main_thread{}, worker{};
  assert(Initialize(main_thread, Operation::kQuery));
  assert(Initialize(worker, Operation::kQuery));
  if (Call(worker) != Completion::kComplete ||
      Call(main_thread) != Completion::kComplete) return 1;
  assert(worker[3] == 1 && main_thread[3] == 2);
  std::array<std::thread, 6> threads;
  for (auto& thread : threads) {
    thread = std::thread([] {
      for (int i = 0; i < 512; ++i) {
        OwnerSession session{};
        assert(GetRuntimeOwner().CurrentProcessSession(&session));
        assert(session.owner_id == 4 && session.session_id == 6);
      }
    });
  }
  for (auto& thread : threads) thread.join();
  assert(accepted == 2 + 512 * threads.size());
  // An already prepared request must also fail if a peer uses the final ID.
  Message pending{};
  assert(Initialize(pending, Operation::kQuery));
  sequence.store(std::numeric_limits<std::uint64_t>::max());
  assert(Call(pending) == Completion::kRejected);
  assert(accepted == 2 + 512 * threads.size());
  assert(!Initialize(worker, Operation::kQuery));
}
