// Internal opt-in source-port trial transport. No native syscall is allocated.
#ifndef CYXIA_NATIVE_OWNER_PROTOCOL_H_
#define CYXIA_NATIVE_OWNER_PROTOCOL_H_
#include <array>
#include <cstddef>
#include <cstdint>
namespace cyxia::native_owner {
inline constexpr std::uint64_t kMagic = 0x4359584f574e5231ULL;
inline constexpr std::uint64_t kVersion = 1;
inline constexpr std::size_t kBytes = 4096;
inline constexpr std::size_t kPayload = 256;
// Only a locator: the owner also authenticates the protected ABI/root/session.
inline constexpr int kEndpoint = 1023;
inline constexpr std::uint64_t kIoctl = 0xd0005943;
enum class Operation : std::uint64_t {
  kQuery = 1, kEnter, kLaunch, kBegin, kEnd, kFlush,
  kRegister, kRetire, kRetireRange, kMemory,
};
enum class Completion : std::uint64_t { kComplete, kRejected, kRetained };
using Message = std::array<std::uint64_t, kBytes / sizeof(std::uint64_t)>;
static_assert(sizeof(Message) == kBytes);
}  // namespace cyxia::native_owner
#endif
