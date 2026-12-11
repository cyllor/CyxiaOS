// Execute the unmodified strong provider, its vtables and compiler-emitted TLS.
// The finite freestanding fixture uses no allocator or dynamic loader.
#include "cyxia/jit_owner.h"
#include <cstddef>
#include <cstdint>
#include <cstring>

thread_local volatile std::uint64_t provider_tls_cookie = 0x4e4154495645544cULL;
thread_local volatile std::uint64_t provider_tls_zero;

extern "C" [[noreturn]] void cyxia_provider_failure(unsigned code) {
  register std::uint64_t x0 asm("x0") = code;
  register std::uint64_t x8 asm("x8") = 93;
  asm volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
  __builtin_trap();
}
// No heap allocation belongs to this closed workflow. An unexpected deleting
// destructor/abstract virtual call stops the process; it cannot report success.
void operator delete(void* pointer) noexcept { if(pointer) cyxia_provider_failure(120); }
void operator delete(void* pointer,std::size_t) noexcept { if(pointer) cyxia_provider_failure(120); }
extern "C" void __cxa_pure_virtual() { cyxia_provider_failure(121); }
extern "C" void abort() { cyxia_provider_failure(122); }


alignas(4096) static unsigned char provider_child_tls[4096];
alignas(16) static unsigned char provider_child_stack[8192];
static volatile std::uint32_t provider_parent_tid;
static volatile std::uint32_t provider_child_tid;
static volatile std::uint32_t provider_child_checked;
extern "C" std::int64_t cyxia_provider_clone(void*, void*, volatile std::uint32_t*, volatile std::uint32_t*);
static std::int64_t LinuxCall(std::uint64_t number, std::uint64_t a0, std::uint64_t a1=0,
                              std::uint64_t a2=0, std::uint64_t a3=0) {
  register std::uint64_t x0 asm("x0")=a0;
  register std::uint64_t x1 asm("x1")=a1;
  register std::uint64_t x2 asm("x2")=a2;
  register std::uint64_t x3 asm("x3")=a3;
  register std::uint64_t x8 asm("x8")=number;
  asm volatile("svc #0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x8):"memory","cc");
  return static_cast<std::int64_t>(x0);
}
extern "C" int cyxia_provider_child() {
  std::uint64_t tp=0;
  asm volatile("mrs %0,tpidr_el0":"=r"(tp));
  if(tp!=reinterpret_cast<std::uintptr_t>(provider_child_tls) ||
      provider_tls_cookie!=0x4e4154495645544cULL || provider_tls_zero!=0) return 110;
  cyxia::OwnerSession child{};
  if(!cyxia::GetRuntimeOwner().CurrentProcessSession(&child) || !cyxia::ValidSession(child)) return 111;
  provider_tls_cookie=7;
  provider_tls_zero=9;
  provider_child_checked=1;
  return 0;
}

extern "C" int cyxia_native_provider_main(const std::uint64_t* initial_stack) {
  using namespace cyxia;
  std::uint64_t thread_pointer=0;
  asm volatile("mrs %0,tpidr_el0":"=r"(thread_pointer));
  if(!thread_pointer || (thread_pointer&4095) ||
      provider_tls_cookie!=0x4e4154495645544cULL || provider_tls_zero!=0) return 1;
  if(initial_stack[0]==0) {
    std::memcpy(provider_child_tls,reinterpret_cast<void*>(thread_pointer),4096);
    provider_tls_cookie=99;
    const auto child=cyxia_provider_clone(provider_child_stack+sizeof(provider_child_stack),
        provider_child_tls,&provider_parent_tid,&provider_child_tid);
    // Keep rejection and publication failures distinguishable in the protected
    // exit report. An errno never becomes a retry of a possibly accepted clone.
    if(child<0) return child>=-63 ? 64-static_cast<int>(child) : 127;
    if(child==0) return 13;
    if(provider_parent_tid!=static_cast<std::uint32_t>(child)) return 18;
    for(unsigned turn=0;provider_child_tid!=0 && turn<4;++turn) {
      auto status=LinuxCall(98,reinterpret_cast<std::uintptr_t>(&provider_child_tid),128,
                            static_cast<std::uint32_t>(child));
      if(status!=0 && status!=-11) return 14;
    }
    if(provider_child_tid!=0 || provider_child_checked!=1 || provider_tls_cookie!=99 || provider_tls_zero!=0) return 15;
    provider_tls_zero=99;
    const char* arguments[]={"provider-exec",nullptr};
    LinuxCall(221,reinterpret_cast<std::uintptr_t>("/proc/self/exe"),reinterpret_cast<std::uintptr_t>(arguments));
    return 16;
  }
  if(initial_stack[0]!=1 || provider_child_checked!=0 || provider_parent_tid!=0 || provider_child_tid!=0) return 17;
  provider_tls_zero=0x123456789abcdef0ULL;
  auto& runtime=GetRuntimeOwner();
  OwnerSession session{};
  if(!runtime.CurrentProcessSession(&session) || !ValidSession(session)) return 2;
  const auto expected=ExpectedRuntimeIdentity();
  if(!SameRuntime(expected,session.runtime) ||
      provider_tls_zero!=0x123456789abcdef0ULL) return 3;
  OwnerSession entered{};
  if(runtime.EnterProcess(expected,ProcessRole::kBrowser,EntryKind::kInitial,&entered)!=Status::kOk ||
      entered.session_id!=session.session_id) return 4;
  auto& jit=GetJitOwner();
  JitMemoryRequest request{};
  request.permission=JitPermission::kReadWrite;
  request.length=4096;
  std::uintptr_t address=0;
  if(jit.Memory(entered,nullptr,request,&address)!=JitStatus::kComplete || !address) return 5;
  auto* code=reinterpret_cast<volatile std::uint32_t*>(address);
  code[0]=0xd2800540U; code[1]=0xd65f03c0U;
  JitWriteTicket ticket{};
  if(jit.BeginWrite(entered,&ticket)!=JitStatus::kComplete) return 6;
  if(jit.RegisterObject(entered,&ticket,address,4096)!=JitStatus::kComplete) return 7;
  if(jit.EndWrite(entered,ticket)!=JitStatus::kComplete) return 8;
  auto execute=reinterpret_cast<std::uint64_t(*)()>(address);
  if(execute()!=42) return 9;
  if(jit.BeginWrite(entered,&ticket)!=JitStatus::kComplete) return 10;
  code[0]=0xd28000e0U;
  if(jit.EndWrite(entered,ticket)!=JitStatus::kComplete) return 11;
  if(execute()!=7 || provider_tls_zero!=0x123456789abcdef0ULL ||
      provider_tls_cookie!=0x4e4154495645544cULL) return 12;
  return 0;
}
