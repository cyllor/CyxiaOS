// Host contract checks for the real adapter implementation. The provider below
// is deliberately test-only; it is never staged in a Chromium source overlay.
#include "cyxia/runtime_bridge.h"

#include <cstdlib>
#include <iostream>
#include <limits>

namespace {
using namespace cyxia;

void Check(bool condition, const char* message) {
  if (!condition) {
    std::cerr << message << '\n';
    std::exit(77);
  }
}

RuntimeIdentity expected;
struct TestOwner final : RuntimeOwner {
  OwnerSession current{};
  ProcessRole actual_role = ProcessRole::kBrowser;
  Status entry_status = Status::kOk;
  LaunchResult launch_result{Status::kOk, 71};
  bool enrolled = true;
  bool corrupt_entry = false;
  bool install_child = false;
  bool keep_parent_session = false;
  bool switch_runtime = false;
  unsigned entries = 0;
  unsigned launches = 0;
  unsigned reads = 0;
  std::uint64_t cumulative_budget = 619;
  LaunchSnapshot seen{};
  std::vector<std::string>* original_args = nullptr;
  std::vector<DescriptorMapping>* original_fds = nullptr;

  bool CurrentProcessSession(OwnerSession* session) noexcept override {
    ++reads;
    if (!enrolled)
      return false;
    *session = current;
    return true;
  }
  Status EnterProcess(const RuntimeIdentity& identity, ProcessRole role,
                      EntryKind, OwnerSession* session) noexcept override {
    ++entries;
    if (entry_status != Status::kOk)
      return entry_status;
    if (role != actual_role || !SameRuntime(identity, expected))
      return Status::kDenied;
    *session = current;
    if (corrupt_entry)
      ++session->authority_generation;
    return Status::kOk;
  }
  LaunchResult LaunchChild(const OwnerSession& parent,
                           const RuntimeIdentity& identity,
                           const LaunchSnapshot& request) noexcept override {
    ++launches;
    Check(SameRuntime(identity, expected), "owner received another runtime");
    Check(parent.owner_id == current.owner_id, "owner parent was not current");
    if (original_args)
      (*original_args)[0] = "mutated-after-snapshot";
    if (original_fds)
      (*original_fds)[0].source = 999;
    seen = request;
    if (launch_result.status == Status::kUnknown)
      std::cerr << "OWNER_UNKNOWN_CALL " << launches << '\n';
    if (install_child) {
      ++current.owner_id;
      ++current.owner_generation;
      if (!keep_parent_session)
        ++current.session_id;
      if (switch_runtime)
        ++current.runtime.generation;
      actual_role = ProcessRole::kRenderer;
    }
    return launch_result;
  }
} owner;

void Reset() {
  expected = RuntimeIdentity{};
  expected.manifest_sha256[0] = 0xC7;
  expected.manifest_sha256[31] = 0x22;
  expected.generation = 9;
  owner = TestOwner{};
  owner.current = OwnerSession{31, 4, 872, 13, expected};
}

std::vector<std::string> Renderer() {
  return {"content_shell", "--type=renderer"};
}
std::vector<std::string> Graphics() {
  return {"content_shell", "--type=gpu-process"};
}
std::vector<DescriptorMapping> ForkFds() {
  return {{21, 3, DescriptorKind::kGlobal},
          {22, 0, DescriptorKind::kPidOracle},
          {23, 0, DescriptorKind::kForkControlRead},
          {24, 0, DescriptorKind::kForkParentWrite}};
}

void RoleParsing() {
  Reset();
  ProcessRole role{};
  Check(ParseProcessRole({"content_shell"}, &role) == Status::kOk &&
            role == ProcessRole::kBrowser, "browser parse");
  Check(ParseProcessRole({"content_shell", "--type=zygote"}, &role) == Status::kOk &&
            role == ProcessRole::kZygote, "zygote parse");
  Check(ParseProcessRole(Renderer(), &role) == Status::kOk &&
            role == ProcessRole::kRenderer, "renderer parse");
  Check(ParseProcessRole(Graphics(), &role) == Status::kOk &&
            role == ProcessRole::kGraphics, "graphics parse");
  Check(ParseProcessRole({"content_shell", "--type=utility",
                         "--utility-sub-type=network.mojom.NetworkService"}, &role) ==
            Status::kOk && role == ProcessRole::kNetwork, "network parse");
  Check(ParseProcessRole({"content_shell", "--", "--no-sandbox"}, &role) ==
            Status::kOk, "argument after -- was treated as a switch");
}

void ForbiddenModes() {
  for (const char* mode : {"--no-sandbox", "--no-sandbox=0", "--single-process",
                           "--no-zygote", "--no-zygote-sandbox",
                           "--disable-web-security", "--disable-gpu-sandbox",
                           "--in-process-gpu", "--renderer-cmd-prefix=x",
                           "--js-flags=--jitless", "-no-sandbox"}) {
    Reset();
    Check(EnterContentProcess({"content_shell", mode}, EntryKind::kInitial) !=
              Status::kOk, "forbidden mode admitted");
    Check(owner.entries == 0 && owner.launches == 0, "forbidden mode reached owner");
  }
}

void InvalidRolesAndBounds() {
  std::vector<std::vector<std::string>> bad = {
      {}, {""}, {"content_shell", "--type="},
      {"content_shell", "--type=renderer", "--type=renderer"},
      {"content_shell", "--type=unknown"},
      {"content_shell", "--type=utility"},
      {"content_shell", "--type=utility", "--utility-sub-type=unapproved"},
      {"content_shell", std::string("--type=renderer\0trailer", 24)}};
  for (const auto& args : bad) {
    Reset();
    Check(EnterContentProcess(args, EntryKind::kInitial) != Status::kOk,
          "invalid command line admitted");
    Check(owner.entries == 0, "invalid command line reached owner");
  }
  Reset();
  Check(EnterContentProcess(std::vector<std::string>(kMaxArguments + 1, "x"),
                            EntryKind::kInitial) == Status::kCapacity,
        "argv count limit lost");
  Check(EnterContentProcess({"content_shell", std::string(kMaxArgumentBytes, 'x')},
                            EntryKind::kInitial) == Status::kCapacity,
        "argv byte limit lost");
}

void ProtectedEntryAndRevalidation() {
  Reset();
  const OwnerSession original = owner.current;
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kOk,
        "initial protected entry rejected");
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kOk,
        "idempotent protected revalidation rejected");
  Check(owner.entries == 2 && owner.current.session_id == original.session_id &&
            owner.current.authority_generation == original.authority_generation &&
            owner.cumulative_budget == 619 && owner.launches == 0,
        "revalidation created identity or reset budget");
  Check(EnterContentProcess(Renderer(), EntryKind::kInitial) == Status::kDenied,
        "argv role granted protected role");
  owner.entry_status = Status::kDenied;
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kDenied,
        "revoked owner entry admitted");
}

void MissingAndInconsistentOwner() {
  for (Status result : {Status::kUnavailable, Status::kUnknown, Status::kCapacity}) {
    Reset();
    owner.entry_status = result;
    Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == result,
          "entry error hidden");
    Check(owner.entries == 1 && owner.launches == 0, "entry retried or launched");
  }
  Reset();
  owner.corrupt_entry = true;
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kDenied,
        "mismatched authority response accepted");
  Reset();
  owner.enrolled = false;
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kDenied,
        "unobserved registration accepted");
  Reset();
  expected.generation = 0;
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kDenied &&
            owner.entries == 0, "UNBOUND generation admitted");
  Reset();
  expected.manifest_sha256.fill(0);
  Check(EnterContentProcess({"content_shell"}, EntryKind::kInitial) == Status::kDenied &&
            owner.entries == 0, "UNBOUND manifest admitted");
}

void NativeTopologyAndSnapshot() {
  for (const auto& args : std::vector<std::vector<std::string>>{
           {"content_shell", "--type=zygote"}, Graphics(),
           {"content_shell", "--type=utility",
            "--utility-sub-type=network.mojom.NetworkService"}}) {
    Reset();
    const auto result = LaunchContentProcess(args, {{11, 3}}, LaunchKind::kExec);
    Check(result.status == Status::kOk && result.process_id == 71 && owner.launches == 1,
          "legitimate native exec failed");
  }
  Reset();
  auto args = Graphics();
  std::vector<DescriptorMapping> fds{{11, 3}};
  owner.original_args = &args;
  owner.original_fds = &fds;
  Check(LaunchContentProcess(args, fds, LaunchKind::kExec).status == Status::kOk,
        "snapshot launch failed");
  Check(owner.seen.arguments.front() == "content_shell" &&
            owner.seen.descriptors[0].source == 11 && args.front() != "content_shell" &&
            fds[0].source == 999, "owner saw mutable caller inputs");
  Reset();
  Check(LaunchContentProcess(Renderer(), {}, LaunchKind::kExec).status == Status::kDenied &&
            owner.launches == 0, "renderer bypassed zygote");
  Check(LaunchContentProcess(Graphics(), ForkFds(), LaunchKind::kZygoteFork).status ==
            Status::kDenied && owner.launches == 0, "graphics inherited zygote state");
}

void ExactForkControlDescriptors() {
  Reset();
  auto fds = ForkFds();
  fds[0].whole_file = false;
  fds[0].region_offset = 4096;
  fds[0].region_bytes = 8192;
  Check(LaunchContentProcess(Renderer(), fds, LaunchKind::kZygoteFork).status == Status::kOk,
        "native fork request rejected");
  Check(owner.seen.descriptors.size() == 4 &&
            owner.seen.descriptors[0].region_offset == 4096 &&
            owner.seen.descriptors[0].region_bytes == 8192 &&
            owner.seen.descriptors[2].kind == DescriptorKind::kForkControlRead &&
            owner.seen.descriptors[2].source == 23 &&
            owner.seen.descriptors[3].kind == DescriptorKind::kForkParentWrite &&
            owner.seen.descriptors[3].source == 24,
        "fork PID handshake or region lost");
  for (std::size_t missing = 1; missing < 4; ++missing) {
    Reset();
    auto absent = ForkFds();
    absent.erase(absent.begin() + missing);
    Check(LaunchContentProcess(Renderer(), absent, LaunchKind::kZygoteFork).status ==
              Status::kInvalid && owner.launches == 0,
          "missing PID/control endpoint admitted");
  }
  Reset();
  fds = ForkFds();
  fds[0].source = fds[3].source;
  Check(LaunchContentProcess(Renderer(), fds, LaunchKind::kZygoteFork).status ==
            Status::kInvalid && owner.launches == 0,
        "excluded parent write endpoint reintroduced via global alias");
}

void DescriptorRejections() {
  const std::vector<std::vector<DescriptorMapping>> bad = {
      {{-1, 3}}, {{1024, 3}}, {{11, 1024}}, {{11, 3}, {12, 3}},
      {{11, 3, DescriptorKind::kGlobal}},
      {{11, 3, DescriptorKind::kPosix, 1, 0, true}},
      std::vector<DescriptorMapping>(kMaxDescriptors + 1)};
  for (const auto& fds : bad) {
    Reset();
    Check(LaunchContentProcess(Graphics(), fds, LaunchKind::kExec).status != Status::kOk &&
              owner.launches == 0, "invalid descriptor reached native creation");
  }
  Reset();
  auto fds = ForkFds();
  fds[0].whole_file = false;
  fds[0].region_offset = 4096;
  fds[0].region_bytes = std::numeric_limits<std::uint64_t>::max();
  Check(LaunchContentProcess(Renderer(), fds, LaunchKind::kZygoteFork).status ==
            Status::kInvalid && owner.launches == 0, "overflowing region accepted");
}

void UnknownCreationNeverRetries() {
  Reset();
  owner.launch_result = {Status::kUnavailable, -1};
  Check(LaunchContentProcess(Graphics(), {}, LaunchKind::kExec).status ==
            Status::kUnavailable && owner.launches == 1, "unavailable launcher hidden");
  Reset();
  ++owner.current.runtime.generation;
  Check(LaunchContentProcess(Graphics(), {}, LaunchKind::kExec).status == Status::kDenied &&
            owner.launches == 0, "mixed runtime launch admitted");
}

void ForkChildMustBeProtectedNewIdentity() {
  Reset();
  owner.launch_result = {Status::kOk, 0};
  owner.install_child = true;
  Check(LaunchContentProcess(Renderer(), ForkFds(), LaunchKind::kZygoteFork).status ==
            Status::kOk, "protected child return rejected");
  Check(EnterContentProcess(Renderer(), EntryKind::kZygoteChild) == Status::kOk,
        "protected child entry rejected");
}

void InvalidNativeResultsAndModes() {
  Reset();
  Check(LaunchContentProcess(Graphics(), {}, static_cast<LaunchKind>(777)).status ==
            Status::kInvalid && owner.launches == 0, "unknown launch kind accepted");
  Check(EnterContentProcess({"content_shell"}, static_cast<EntryKind>(777)) ==
            Status::kInvalid && owner.entries == 0, "unknown entry kind accepted");
}
}  // namespace

namespace cyxia {
RuntimeOwner& GetRuntimeOwner() noexcept { return owner; }
const RuntimeIdentity& ExpectedRuntimeIdentity() noexcept { return expected; }
}  // namespace cyxia

int main(int argc, char** argv) {
  if (argc == 2) {
    const std::string fault = argv[1];
    if (fault == "--compiler-trap") __builtin_trap();
    Reset();
    if (fault == "--unknown-launch" || fault == "--bad-exec-zero" ||
        fault == "--bad-exec-negative" || fault == "--bad-exec-overflow") {
      if (fault == "--unknown-launch")
        owner.launch_result = {Status::kUnknown, 999};
      else if (fault == "--bad-exec-zero")
        owner.launch_result = {Status::kOk, 0};
      else if (fault == "--bad-exec-negative")
        owner.launch_result = {Status::kOk, -1};
      else
        owner.launch_result = {Status::kOk,
                              std::int64_t(std::numeric_limits<int>::max()) + 1};
      static_cast<void>(LaunchContentProcess(Graphics(), {}, LaunchKind::kExec));
      return 92;
    }
    owner.launch_result = {Status::kOk, 0};
    owner.install_child = fault != "--bad-fork-owner";
    owner.keep_parent_session = fault == "--bad-fork-session";
    owner.switch_runtime = fault == "--bad-fork-runtime";
    if (fault != "--bad-fork-owner" && fault != "--bad-fork-session" &&
        fault != "--bad-fork-runtime")
      return 90;
    // This must terminate instead of returning into the copied zygote loop.
    static_cast<void>(LaunchContentProcess(Renderer(), ForkFds(), LaunchKind::kZygoteFork));
    return 91;
  }
  const struct { const char* name; void (*run)(); } tests[] = {
      {"role_parsing", RoleParsing},
      {"forbidden_modes", ForbiddenModes},
      {"invalid_roles_and_bounds", InvalidRolesAndBounds},
      {"protected_entry_and_idempotent_revalidation", ProtectedEntryAndRevalidation},
      {"missing_or_inconsistent_owner", MissingAndInconsistentOwner},
      {"native_topology_and_stable_snapshot", NativeTopologyAndSnapshot},
      {"exact_fork_control_descriptors", ExactForkControlDescriptors},
      {"descriptor_rejections", DescriptorRejections},
      {"unknown_creation_never_retries", UnknownCreationNeverRetries},
      {"fork_child_protected_new_identity", ForkChildMustBeProtectedNewIdentity},
      {"invalid_native_results_and_modes", InvalidNativeResultsAndModes},
  };
  for (const auto& test : tests) {
    test.run();
    std::cout << "PASS " << test.name << '\n';
  }
  std::cout << "host adapter checks: 11 PASS; native execution: NOT_RUN\n";
}
