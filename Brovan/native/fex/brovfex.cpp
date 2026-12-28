#include "brovfex.h"
#include "brovmem.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/CPUID.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXCore/Utils/FPState.h>
#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/LongJump.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/fextl/set.h>

#include <algorithm>
#include <asm/sigcontext.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>
#include <map>
#include <mutex>
#include <setjmp.h>
#include <signal.h>
#include <string>
#include <sys/auxv.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#ifdef __ANDROID__
#include <android/log.h>
#endif

#define BROV_FEX_EXPORT extern "C" __attribute__((visibility("default")))

namespace {

using FEXCore::Core::CpuStateFrame;
using FEXCore::Core::CPUState;
using FEXCore::Core::InternalThreadState;

constexpr uint32_t MaxProcessors = 64;
constexpr size_t GdtEntries = 8192;
constexpr uint64_t WindowAlignment = 0x10000;
constexpr uint32_t CycleCounterShift = 32;
constexpr uintptr_t AddressTagMask = (uintptr_t(1) << 56) - 1;
constexpr uint32_t BrkInstruction = 0xD4200000U;
constexpr uint32_t WindowFaultBrk = BrkInstruction | (uint32_t(FEXCore::Core::GUEST_ADDRESS_FAULT_BRK) << 5);
constexpr uint32_t WindowWriteFaultBrk = BrkInstruction | (uint32_t(FEXCore::Core::GUEST_ADDRESS_FAULT_BRK + 1) << 5);
constexpr int StateRegister = 28;
constexpr int CallRetRegister = 25;
constexpr size_t CallRetGuard = 4096;

struct Context;

struct Processor {
  Context* Ctx {};
  InternalThreadState* Thread {};
  CpuStateFrame* Frame {};
  FEXCore::UncheckedLongJump::JumpBuf Jump {};
  brov_fex_exit Exit {};
  std::atomic<bool> StopRequest {};
  // Zero between runs.
  std::atomic<pid_t> RunThread {};
  // Capture guest access bounds and context so a fault in FEX's alignment handler can end the run.
  std::atomic<pid_t> UnalignedThread {};
  ucontext_t* UnalignedContext {};
  uintptr_t UnalignedStart {};
  uintptr_t UnalignedEnd {};
  sigjmp_buf UnalignedReturn;
  uint8_t* CallRetMapping {};
  CPUState::gdt_segment* Gdt {};
  uint32_t Slot {};
};

std::atomic<Processor*> g_slots[MaxProcessors];
std::once_flag g_process_once;
bool g_handlers_installed;
struct sigaction g_previous[3];

void Log(const char* Message) {
#ifdef __ANDROID__
  __android_log_write(ANDROID_LOG_ERROR, "brovfex", Message);
#endif
  fprintf(stderr, "[brovfex] %s\n", Message);
}

void LogMessage(LogMan::DebugLevels Level, const char* Message) {
  if (Level <= LogMan::DebugLevels::ERROR) {
    Log(Message);
  }
}

[[noreturn]] void LogThrow(const char* Message) {
  Log(Message);
  abort();
}

void SetError(char* Error, uint32_t ErrorSize, const char* Message) {
  if (Error && ErrorSize) {
    snprintf(Error, ErrorSize, "%s", Message);
  }
}

uint64_t ReadCounter() {
  uint64_t Value;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(Value));
  return Value;
}

uint64_t ReadFpcr() {
  uint64_t Value;
  asm volatile("mrs %0, fpcr" : "=r"(Value));
  return Value;
}

void WriteFpcr(uint64_t Value) {
  asm volatile("msr fpcr, %0" : : "r"(Value));
}

// x86 RC 01 rounds down and 10 rounds up. FPCR.RMode has them the other way around.
uint64_t GuestFpcr(uint64_t Host, uint32_t Mxcsr) {
  const uint64_t Rc = (Mxcsr >> 13) & 3;
  const uint64_t RMode = ((Rc & 1) << 1) | (Rc >> 1);
  const uint64_t Fz = (Mxcsr >> 15) & 1;
  return (Host & ~((uint64_t(3) << 22) | (uint64_t(1) << 24))) | (RMode << 22) | (Fz << 24);
}

// The x87 control word's rounding wins where it asks for something other than nearest, because reduced precision
// runs x87 arithmetic under FPCR, which FLDCW sets, and SSE keeps nearest in the usual pattern around FISTP.
uint32_t RoundingMxcsr(uint32_t Mxcsr, uint16_t Fcw, bool ReducedX87) {
  const uint32_t X87Rc = (Fcw >> 10) & 3;
  return ReducedX87 && X87Rc != 0 ? (Mxcsr & ~(uint32_t(3) << 13)) | (X87Rc << 13) : Mxcsr;
}

// Reduced precision keeps each x87 register as a binary64 in the low eight bytes.
void F64ToX80(uint64_t Bits, uint64_t& Mantissa, uint16_t& SignExponent) {
  const uint16_t Sign = uint16_t((Bits >> 63) << 15);
  const uint32_t Exponent = (Bits >> 52) & 0x7FF;
  const uint64_t Fraction = Bits & ((uint64_t(1) << 52) - 1);
  if (Exponent == 0x7FF) {
    Mantissa = (uint64_t(1) << 63) | (Fraction << 11);
    SignExponent = Sign | 0x7FFF;
  } else if (Exponent != 0) {
    Mantissa = (uint64_t(1) << 63) | (Fraction << 11);
    SignExponent = Sign | uint16_t(Exponent - 1023 + 16383);
  } else if (Fraction == 0) {
    Mantissa = 0;
    SignExponent = Sign;
  } else {
    const int Top = 63 - __builtin_clzll(Fraction);
    Mantissa = Fraction << (63 - Top);
    SignExponent = Sign | uint16_t(Top - 1074 + 16383);
  }
}

uint64_t X80ToF64(uint64_t Mantissa, uint16_t SignExponent) {
  const uint64_t Sign = uint64_t(SignExponent >> 15) << 63;
  const int32_t Exponent = SignExponent & 0x7FFF;
  if (Exponent == 0x7FFF) {
    const uint64_t Payload = (Mantissa << 1) >> 12;
    return Sign | (uint64_t(0x7FF) << 52) | ((Mantissa << 1) != 0 ? Payload | (uint64_t(1) << 51) : 0);
  }
  if (Mantissa == 0) {
    return Sign;
  }

  const int Shift = __builtin_clzll(Mantissa);
  Mantissa <<= Shift;
  int32_t Unbiased = (Exponent == 0 ? 1 : Exponent) - 16383 - Shift;
  if (Unbiased > 1023) {
    return Sign | (uint64_t(0x7FF) << 52);
  }

  // Normal results keep 53 bits; smaller ones lose the bits below 2^-1074. Round to nearest, ties to even.
  const int Drop = Unbiased >= -1022 ? 11 : 11 + (-1022 - Unbiased);
  if (Drop > 64) {
    return Sign;
  }
  uint64_t Kept = Drop == 64 ? 0 : Mantissa >> Drop;
  const uint64_t Rest = Drop == 64 ? Mantissa : Mantissa & ((uint64_t(1) << Drop) - 1);
  const uint64_t Half = uint64_t(1) << (Drop - 1);
  if (Rest > Half || (Rest == Half && (Kept & 1))) {
    Kept++;
  }
  if (Unbiased < -1022) {
    return Sign | Kept;
  }
  if (Kept == (uint64_t(1) << 53)) {
    Kept >>= 1;
    Unbiased++;
    if (Unbiased > 1023) {
      return Sign | (uint64_t(0x7FF) << 52);
    }
  }
  return Sign | (uint64_t(Unbiased + 1023) << 52) | (Kept & ((uint64_t(1) << 52) - 1));
}

uint64_t CounterFrequency() {
  uint64_t Value;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(Value));
  return Value;
}

FEXCore::HostFeatures ReadHostFeatures(bool Is64) {
  FEXCore::HostFeatures F {};
  const unsigned long Hw = getauxval(AT_HWCAP);
  const unsigned long Hw2 = getauxval(AT_HWCAP2);
  F.SupportsCacheMaintenanceOps = 1;
  F.SupportsAES = !!(Hw & HWCAP_AES);
  F.SupportsCRC = !!(Hw & HWCAP_CRC32);
  F.SupportsSHA = (Hw & HWCAP_SHA1) && (Hw & HWCAP_SHA2);
  F.SupportsAtomics = !!(Hw & HWCAP_ATOMICS);
  F.SupportsRCPC = !!(Hw & HWCAP_LRCPC);
  F.SupportsTSOImm9 = !!(Hw & HWCAP_ILRCPC);
  F.SupportsPMULL_128Bit = !!(Hw & HWCAP_PMULL);
  F.SupportsFlagM = !!(Hw & HWCAP_FLAGM);
  F.SupportsFlagM2 = !!(Hw2 & HWCAP2_FLAGM2);
  F.SupportsFCMA = !!(Hw & HWCAP_FCMA);
  F.SupportsDotProd = !!(Hw & HWCAP_ASIMDDP);
  F.SupportsRAND = !!(Hw2 & HWCAP2_RNG);
  F.SupportsFRINTTS = !!(Hw2 & HWCAP2_FRINT);
  F.SupportsI8MM = !!(Hw2 & HWCAP2_I8MM);
  F.SupportsBF16 = !!(Hw2 & HWCAP2_BF16);
  F.SupportsAFP = !!(Hw2 & HWCAP2_AFP);
  // FEX takes the 12-bit estimates only in the x86 float mode that AFP sets.
  F.SupportsRPRES = F.SupportsAFP && (Hw2 & HWCAP2_RPRES);
  F.Supports3DNow = 1;
  // Match the guest CPUID table so XSAVE omits YMM state.
  F.SupportsAVXInst = 0;
  F.SupportsAES256 = F.SupportsAES;
  // The window rejects SVE256, and FEX's SVE128 paths require 128-bit vectors.
  uint64_t Ctr;
  asm volatile("mrs %0, ctr_el0" : "=r"(Ctr));
  F.DCacheLineLog2 = (Ctr >> 16) & 0xF;
  F.ProcessFeatures.HostType = FEXCore::HostFeatures::HostTypeEnum::Unknown;
  F.ProcessFeatures.Is64BitMode = Is64;
  F.ProcessPID = getpid();
  return F;
}

struct Context final : public FEXCore::HLE::SyscallHandler {
  fextl::unique_ptr<FEXCore::Context::Context> Fex;
  FEXCore::SignalDelegator Signals;
  FEXCore::SignalDelegatorConfig SignalConfig {};
  FEXCore::ArchHelpers::Arm64::UnalignedHandlerType Unaligned {};
  bool Is64 {true};
  uint32_t AddressBits {};
  bool ReducedX87 {};
  uint32_t ProcessorId {};
  uint64_t GuestTscHz {};
  uint32_t OrderedLimit {};
  // Under the code invalidation mutex.
  uint64_t OrderedDropped[BROV_FEX_ORDERED_COUNT] {};
  uint64_t CycleOffset {};
  uint64_t Gates[4] {};
  std::vector<brov_fex_cpuid_leaf> Leaves;
  // Both under the code invalidation mutex.
  std::map<uint64_t, uint64_t> Executable;
  std::vector<Processor*> Processors;

  void HandleSyscall(CpuStateFrame* Frame) override;

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(InternalThreadState*, uint64_t Address) override {
    auto It = Executable.upper_bound(Address);
    if (It == Executable.begin()) {
      return {0, 0, false};
    }
    --It;
    if (Address >= It->second) {
      return {0, 0, false};
    }
    return {It->first, It->second - It->first, false};
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }

  // Under the code invalidation mutex.
  void InvalidateLocked(uint64_t Start, uint64_t Length) {
    Fex->InvalidateCodeBuffersCodeRange(Start, Length);
    for (auto* P : Processors) {
      Fex->InvalidateThreadCachedCodeRange(P->Thread, Start, Length);
    }
  }

  // Under the code invalidation mutex. Translations stay, because they still belong to the bytes they came from.
  void DropOrderedLocked(uint64_t Start, uint64_t Length, int Reason) {
    OrderedDropped[Reason] += Fex->RemoveForceTSOInformation(Start, Length);
  }

  // Called while a compile holds the code invalidation mutex.
  void MarkGuestExecutableRange(InternalThreadState*, uint64_t Start, uint64_t Length) override {
    // No view reaches past the window, so a page there has no write access to take. A fetch from it faults.
    if (AddressBits && Start >> AddressBits) {
      return;
    }
    brovmem_lock();
    const int Status = brovmem_mark_code(Start, Length);
    brovmem_unlock();
    // A host writer stores its bytes and then reads the mark. A compile marks and then reads the bytes.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (Status != BROVMEM_OK) {
      // A writable code page could leave stale translations.
      LogMan::Msg::EFmt("Write could not be taken from code at 0x{:x}", Start);
      brovmem_close_window("write could not be taken from a code page");
    }
  }

  int HandleSmc(uint64_t Guest, bool GuestWrite);
};

Processor* FromFrame(CpuStateFrame* Frame) {
  return static_cast<Processor*>(Frame->Thread->FrontendPtr);
}

[[noreturn]] void LeaveRun(Processor* P) {
  FEXCore::UncheckedLongJump::LongJump(P->Jump, 1);
}

void Context::HandleSyscall(CpuStateFrame* Frame) {
  Processor* P = FromFrame(Frame);
  // The dispatcher marks the syscall in progress before the call.
  Frame->InSyscallInfo = 0;
  P->Exit.kind = BROV_FEX_EXIT_SYSCALL;
  P->Exit.rip = Frame->State.rip;
  P->Exit.next_rip = Frame->State.gregs[FEXCore::X86State::REG_RCX];
  LeaveRun(P);
}

uint64_t InstructionAfterInt(Processor* P, uint64_t Rip) {
  // Another guest thread can unmap the code, so the read is one that fails instead of faulting.
  uint8_t Code[15] {};
  iovec Local {Code, sizeof(Code)};
  iovec Remote {reinterpret_cast<void*>(P->Frame->GuestMemoryBase + Rip), sizeof(Code)};
  const ssize_t Read = process_vm_readv(getpid(), &Local, 1, &Remote, 1, 0);
  for (ssize_t i = 0; i + 1 < Read; i++) {
    const uint8_t Byte = Code[i];
    if (Byte == 0xCD) {
      return Rip + i + 2;
    }
    const bool Legacy = Byte == 0xF0 || Byte == 0xF2 || Byte == 0xF3 || Byte == 0x2E || Byte == 0x36 || Byte == 0x3E ||
                        Byte == 0x26 || Byte == 0x64 || Byte == 0x65 || Byte == 0x66 || Byte == 0x67;
    if (!Legacy && (Byte & 0xF0) != 0x40) {
      break;
    }
  }
  return 0;
}

[[noreturn]] void SynchronousException(FEXCore::Context::Context*, CpuStateFrame* Frame) {
  Processor* P = FromFrame(Frame);
  auto& Fault = Frame->SynchronousFaultData;
  Fault.FaultToTopAndGeneratedException = 0;
  brov_fex_exit& Exit = P->Exit;
  Exit.kind = BROV_FEX_EXIT_EXCEPTION;
  // FEX raises an invalid opcode and MOV to CS as SIGILL with trap 0. Both are #UD on x86.
  Exit.vector = Fault.Signal == SIGILL ? FEXCore::X86State::X86_TRAPNO_UD : Fault.TrapNo;
  Exit.error_code = Fault.err_code;
  Exit.rip = Frame->State.rip;
  Exit.address = Fault.FaultAddress;
  // INT n raises #GP with the IDT bit in its error code. Every other #GP has error code 0.
  if (Fault.TrapNo == FEXCore::X86State::X86_TRAPNO_GP && (Fault.err_code & 0x7) == 0x2) {
    const uint32_t Vector = (Fault.err_code >> 3) & 0xFF;
    if ((P->Ctx->Gates[Vector / 64] >> (Vector % 64)) & 1) {
      const uint64_t Next = InstructionAfterInt(P, Exit.rip);
      if (Next) {
        Exit.kind = BROV_FEX_EXIT_INTERRUPT;
        Exit.vector = Vector;
        Exit.error_code = 0;
        Exit.next_rip = Next;
      }
    }
  }
  LeaveRun(P);
}

FEXCore::CPUID::FunctionResults CpuidFunction(void* Object, uint64_t Function, uint64_t Leaf) {
  const auto* C = static_cast<const Context*>(Object);
  const uint32_t Want = uint32_t(Function);
  const uint32_t Sub = uint32_t(Leaf);
  auto It = std::lower_bound(C->Leaves.begin(), C->Leaves.end(), Want,
                             [](const brov_fex_cpuid_leaf& L, uint32_t V) { return L.leaf < V; });
  for (; It != C->Leaves.end() && It->leaf == Want; ++It) {
    if (!It->uses_subleaf || It->subleaf == Sub) {
      return {It->eax, It->ebx, It->ecx, It->edx};
    }
  }
  return {0, 0, 0, 0};
}

FEXCore::CPUID::XCRResults XcrFunction(void* Object, uint32_t Function) {
  if (Function != 0) {
    return {0, 0};
  }
  const auto R = CpuidFunction(Object, 0xD, 0);
  return {R.eax, R.edx};
}

Processor* FindRunning(uint64_t StateValue) {
  for (auto& Slot : g_slots) {
    Processor* P = Slot.load(std::memory_order_seq_cst);
    if (P && reinterpret_cast<uint64_t>(P->Frame) == StateValue) {
      return P;
    }
  }
  return nullptr;
}

uintptr_t InterruptPage(Processor* P) {
  return reinterpret_cast<uintptr_t>(&P->Thread->InterruptFaultPage) & AddressTagMask;
}

fpsimd_context* FindFpsimd(ucontext_t* Uc) {
  auto* Cursor = reinterpret_cast<uint8_t*>(&Uc->uc_mcontext.__reserved);
  auto* End = Cursor + sizeof(Uc->uc_mcontext.__reserved);
  while (Cursor + sizeof(_aarch64_ctx) <= End) {
    auto* Header = reinterpret_cast<_aarch64_ctx*>(Cursor);
    if (Header->magic == 0 || Header->size == 0) {
      return nullptr;
    }
    if (Header->magic == FPSIMD_MAGIC) {
      return reinterpret_cast<fpsimd_context*>(Header);
    }
    Cursor += Header->size;
  }
  return nullptr;
}

bool FaultWasWrite(ucontext_t* Uc) {
  auto* Cursor = reinterpret_cast<uint8_t*>(&Uc->uc_mcontext.__reserved);
  auto* End = Cursor + sizeof(Uc->uc_mcontext.__reserved);
  while (Cursor + sizeof(_aarch64_ctx) <= End) {
    auto* Header = reinterpret_cast<_aarch64_ctx*>(Cursor);
    if (Header->magic == 0 || Header->size == 0) {
      return false;
    }
    if (Header->magic == ESR_MAGIC) {
      // ESR_ELx.WnR, which a cache maintenance fault (ESR_ELx.CM) also sets.
      const uint64_t Esr = reinterpret_cast<esr_context*>(Header)->esr;
      return ((Esr >> 6) & 1) && !((Esr >> 8) & 1);
    }
    Cursor += Header->size;
  }
  return false;
}

// Valid only while the host PC is in JIT code.
void CaptureJitState(Processor* P, ucontext_t* Uc) {
  Context* C = P->Ctx;
  auto& State = P->Frame->State;
  auto& Mc = Uc->uc_mcontext;
  State.rip = C->Fex->RestoreRIPFromHostPC(P->Thread, Mc.pc);
  for (size_t i = 0; i < C->SignalConfig.SRAGPRCount; i++) {
    State.gregs[i] = Mc.regs[C->SignalConfig.SRAGPRMapping[i]];
  }
  if (auto* Fp = FindFpsimd(Uc)) {
    for (size_t i = 0; i < C->SignalConfig.SRAFPRCount; i++) {
      memcpy(State.xmm.sse.data[i], &Fp->vregs[C->SignalConfig.SRAFPRMapping[i]], 16);
    }
  }
  const uint32_t Flags = C->Fex->ReconstructCompactedEFLAGS(P->Thread, true, reinterpret_cast<uint64_t*>(Mc.regs), Mc.pstate);
  C->Fex->SetFlagsFromCompactedEFLAGS(P->Thread, Flags);
}

void EndRunFromSignal(Processor* P, ucontext_t* Uc) {
  CaptureJitState(P, Uc);
  Uc->uc_mcontext.sp = P->Frame->ReturningStackLocation;
  Uc->uc_mcontext.pc = P->Ctx->SignalConfig.ThreadStopHandlerAddress;
}

void Chain(int Signal, siginfo_t* Info, void* Uc) {
  const struct sigaction& Previous = g_previous[Signal == SIGSEGV ? 0 : Signal == SIGBUS ? 1 : 2];
  if ((Previous.sa_flags & SA_SIGINFO) && Previous.sa_sigaction) {
    Previous.sa_sigaction(Signal, Info, Uc);
  } else if (Previous.sa_handler != SIG_DFL && Previous.sa_handler != SIG_IGN) {
    Previous.sa_handler(Signal);
  } else {
    signal(Signal, SIG_DFL);
    raise(Signal);
  }
}

// processor_destroy waits for handlers that may still read a processor it took out of its slot.
std::atomic<uint32_t> g_handlers_in_flight;

bool HandleInterruptPage(Processor* P, ucontext_t* Uc) {
  auto& Mc = Uc->uc_mcontext;
  auto* Page = P->Thread->InterruptFaultPage;
  constexpr size_t PageSize = sizeof(P->Thread->InterruptFaultPage);
  if (!P->Ctx->Fex->IsAddressInCodeBuffer(P->Thread, Mc.pc)) {
    // Skip dispatcher and C++ stores while stopping so the next JIT block still faults.
    if (P->StopRequest.load()) {
      Mc.pc += 4;
      return true;
    }
    mprotect(Page, PageSize, PROT_READ | PROT_WRITE);
    // A stop that races mprotect may have found the page already read-only.
    if (P->StopRequest.load()) {
      mprotect(Page, PageSize, PROT_READ);
    }
    return true;
  }
  mprotect(Page, PageSize, PROT_READ | PROT_WRITE);
  if (P->StopRequest.exchange(false)) {
    P->Exit.kind = BROV_FEX_EXIT_STOPPED;
    EndRunFromSignal(P, Uc);
  }
  return true;
}

// FEX backpatches ordered loads and stores and emulates misaligned atomic RMW in place.
uint32_t InPlaceAccessBytes(uint32_t Instr) {
  const uint32_t PairBytes = 8u << ((Instr >> 30) & 1);
  const uint32_t Bytes = 1u << (Instr >> 30);
  if ((Instr & 0xBF'E0'FC'00) == 0x08'60'FC'00) { // CASPAL
    return PairBytes;
  }
  if ((Instr & 0x3F'E0'FC'00) == 0x08'E0'FC'00) { // CASAL
    return Bytes;
  }
  const uint32_t Ordered = Instr & 0x3F'FF'FC'00;
  if (Ordered == 0x08'DF'FC'00 || Ordered == 0x38'BF'C0'00 || Ordered == 0x08'9F'FC'00) { // LDAR, LDAPR, STLR
    return 0;
  }
  if ((Instr & 0x3B'20'0C'00) == 0x38'20'00'00) { // LSE atomic memory operation
    return Bytes;
  }
  if (Ordered == 0x08'5F'FC'00) { // LDAXR
    return Bytes;
  }
  if ((Instr & 0xBF'FF'80'00) == 0x88'7F'80'00) { // LDAXP
    return PairBytes;
  }
  return 0;
}

// Probe both pages before a split locked access so x86 faults leave both halves unchanged.
void ProbeWrite(uintptr_t Address) {
  uint32_t Value;
  uint32_t Failed;
  asm volatile("1: ldxrb %w0, [%2]\n"
               "   stxrb %w1, %w0, [%2]\n"
               "   cbnz %w1, 1b"
               : "=&r"(Value), "=&r"(Failed)
               : "r"(Address)
               : "memory");
}

bool InWindow(Processor* P, uintptr_t Address) {
  const uint64_t Base = P->Frame->GuestMemoryBase;
  const uint32_t Bits = P->Ctx->AddressBits;
  return !Bits || (Address >= Base - WindowAlignment && Address < Base + (uint64_t(1) << Bits) + WindowAlignment);
}

// With StrictInProcessSplitLocks off, the alignment handler holds no locks when its access faults.
bool EndUnalignedAccess(Processor* P, uintptr_t Address, ucontext_t* Uc) {
  // The handler reaches the aligned words around the access.
  if (Address < (P->UnalignedStart & ~uintptr_t(15)) || Address >= P->UnalignedEnd + 16 || !InWindow(P, Address)) {
    return false;
  }
  Address = std::max(Address, P->UnalignedStart);
  P->Exit.kind = BROV_FEX_EXIT_ACCESS;
  P->Exit.address = uint64_t(Address - P->Frame->GuestMemoryBase);
  P->Exit.access = FaultWasWrite(Uc) ? BROV_FEX_ACCESS_WRITE : BROV_FEX_ACCESS_READ;
  P->Exit.flags = BROV_FEX_EXIT_MAY_HIT_BLOCK;
  EndRunFromSignal(P, P->UnalignedContext);
  // siglongjmp bypasses the in-flight decrement in OnSignal.
  g_handlers_in_flight.fetch_sub(1, std::memory_order_seq_cst);
  siglongjmp(P->UnalignedReturn, 1);
}

bool HandleSignal(int Signal, siginfo_t* Info, ucontext_t* Uc) {
  auto& Mc = Uc->uc_mcontext;
  const uintptr_t Address = reinterpret_cast<uintptr_t>(Info->si_addr) & AddressTagMask;

  if (Signal == SIGSEGV) {
    for (auto& Slot : g_slots) {
      Processor* P = Slot.load(std::memory_order_seq_cst);
      if (!P) {
        continue;
      }
      const pid_t Unaligned = P->UnalignedThread.load(std::memory_order_relaxed);
      if (Unaligned && Unaligned == gettid()) {
        return EndUnalignedAccess(P, Address, Uc);
      }
      if (Address >= InterruptPage(P) && Address < InterruptPage(P) + sizeof(P->Thread->InterruptFaultPage)) {
        return HandleInterruptPage(P, Uc);
      }
      // FEX keeps a processor's last guard page after its compile, and a later compile can reuse that range.
      const uintptr_t Guard = P->Thread->JITGuardPage;
      if (Guard && Address >= Guard && Address < Guard + FEXCore::Utils::FEX_PAGE_SIZE &&
          P->RunThread.load(std::memory_order_relaxed) == gettid()) {
        // FEX retries a JIT buffer overflow with a larger buffer.
        auto* Fp = FindFpsimd(Uc);
        if (!Fp) {
          return false;
        }
        FEXCore::UncheckedLongJump::ManuallyLoadJumpBuf(P->Thread->RestartJump, P->Thread->JITGuardOverflowArgument,
                                                        reinterpret_cast<uint64_t*>(Mc.regs), reinterpret_cast<__uint128_t*>(Fp->vregs),
                                                        reinterpret_cast<uint64_t*>(&Mc.pc));
        return true;
      }
    }
  }

  Processor* P = FindRunning(Mc.regs[StateRegister]);
  // An empty L1 or call-ret entry holds guest address 0 and host address 0, so a guest jump to 0 can land here.
  // The count is not 0 while the dispatcher runs C++ code.
  if (P && Signal == SIGSEGV && Mc.pc == 0 && P->Frame->State.DeferredSignalRefCount.Load() == 0) {
    P->Frame->State.rip = 0;
    Mc.pc = P->Frame->Pointers.DispatcherLoopTop;
    return true;
  }
  if (!P || !P->Ctx->Fex->IsAddressInCodeBuffer(P->Thread, Mc.pc)) {
    return false;
  }

  if (Signal == SIGTRAP) {
    const uint32_t Instruction = *reinterpret_cast<const uint32_t*>(Mc.pc);
    if (Instruction != WindowFaultBrk && Instruction != WindowWriteFaultBrk) {
      return false;
    }
    P->Exit.kind = BROV_FEX_EXIT_ACCESS;
    P->Exit.address = Mc.regs[0];
    P->Exit.access = Instruction == WindowWriteFaultBrk ? BROV_FEX_ACCESS_WRITE : BROV_FEX_ACCESS_READ;
    Mc.pc = Mc.regs[1];
    EndRunFromSignal(P, Uc);
    return true;
  }

  if (Signal == SIGBUS) {
    if (Info->si_code != BUS_ADRALN) {
      return false;
    }
    const uint32_t Bytes = InPlaceAccessBytes(*reinterpret_cast<const uint32_t*>(Mc.pc));
    if (Bytes) {
      P->UnalignedContext = Uc;
      P->UnalignedStart = Address;
      P->UnalignedEnd = Address + Bytes;
      P->UnalignedThread.store(gettid(), std::memory_order_relaxed);
      // The outer sigreturn restores the signal mask.
      if (sigsetjmp(P->UnalignedReturn, 0) != 0) {
        P->UnalignedThread.store(0, std::memory_order_relaxed);
        return true;
      }
      ProbeWrite(Address);
      const uintptr_t Last = Address + Bytes - 1;
      if ((Address ^ Last) & ~uintptr_t(FEXCore::Utils::FEX_PAGE_SIZE - 1)) {
        ProbeWrite(Last & ~uintptr_t(FEXCore::Utils::FEX_PAGE_SIZE - 1));
      }
    }
    const auto Moved =
      FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess(P->Thread, P->Ctx->Unaligned, Mc.pc, reinterpret_cast<uint64_t*>(Mc.regs));
    P->UnalignedThread.store(0, std::memory_order_relaxed);
    if (!Moved) {
      return false;
    }
    Mc.pc += *Moved;
    return true;
  }

  const uintptr_t CallRet = reinterpret_cast<uintptr_t>(P->Thread->CallRetStackBase) & AddressTagMask;
  if (Address >= CallRet - CallRetGuard && Address < CallRet + InternalThreadState::CALLRET_STACK_SIZE + CallRetGuard) {
    // FEX's protocol for a call-ret stack that ran off either end: start again from the middle.
    Mc.regs[CallRetRegister] = reinterpret_cast<uint64_t>(P->Thread->CallRetStackBase) + InternalThreadState::CALLRET_STACK_SIZE / 4;
    return true;
  }

  if (!InWindow(P, Address)) {
    return false;
  }
  P->Exit.kind = BROV_FEX_EXIT_ACCESS;
  P->Exit.address = uint64_t(Address - P->Frame->GuestMemoryBase);
  P->Exit.access = FaultWasWrite(Uc) ? BROV_FEX_ACCESS_WRITE : BROV_FEX_ACCESS_READ;
  const uint64_t Page = P->Exit.address & ~uint64_t(FEXCore::Utils::FEX_PAGE_SIZE - 1);
  if (P->Exit.access == BROV_FEX_ACCESS_WRITE && !P->Ctx->Fex->IsCurrentBlockSingleInst(P->Thread) &&
      P->Ctx->Fex->IsAddressInCurrentBlock(P->Thread, Page, FEXCore::Utils::FEX_PAGE_SIZE)) {
    P->Exit.flags = BROV_FEX_EXIT_MAY_HIT_BLOCK;
  }
  EndRunFromSignal(P, Uc);
  return true;
}

void OnSignal(int Signal, siginfo_t* Info, void* Raw) {
  g_handlers_in_flight.fetch_add(1, std::memory_order_seq_cst);
  const bool Handled = HandleSignal(Signal, Info, static_cast<ucontext_t*>(Raw));
  g_handlers_in_flight.fetch_sub(1, std::memory_order_seq_cst);
  if (!Handled) {
    Chain(Signal, Info, Raw);
  }
}

void InstallHandlers() {
  LogMan::Throw::InstallHandler(LogThrow);
  LogMan::Msg::InstallHandler(LogMessage);
  FEXCore::Config::Initialize();
  FEXCore::Config::Load();

  struct sigaction Action {};
  Action.sa_sigaction = OnSignal;
  Action.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigemptyset(&Action.sa_mask);
  const int Signals[3] = {SIGSEGV, SIGBUS, SIGTRAP};
  for (int i = 0; i < 3; i++) {
    if (sigaction(Signals[i], &Action, &g_previous[i]) != 0) {
      for (int j = 0; j < i; j++) {
        sigaction(Signals[j], &g_previous[j], nullptr);
      }
      return;
    }
  }
  g_handlers_installed = true;
}

void SetOption(FEXCore::Config::ConfigOption Option, uint64_t Value) {
  FEXCore::Config::Set(Option, std::to_string(Value));
}

// NT's user selectors: 0x33 for 64-bit code, 0x23 for 32-bit code, 0x2B for data and 0x53 for the 32-bit TEB. FEX
// decodes a block by the L bit of CS, so a 32-bit table has no 64-bit code descriptor.
constexpr uint32_t Code32Slot = 4;
constexpr uint32_t DataSlot = 5;
constexpr uint32_t Code64Slot = 6;
constexpr uint32_t TebSlot = 10;

constexpr uint16_t UserSelector(uint32_t Slot) {
  return uint16_t(Slot << 3 | 3);
}

void InitGdt(CPUState::gdt_segment* Gdt, bool Is64) {
  auto& Code = Gdt[Is64 ? Code64Slot : Code32Slot];
  Code.Limit0 = 0xFFFF;
  Code.Type = 0xB;
  Code.S = 1;
  Code.DPL = 3;
  Code.P = 1;
  Code.G = 1;
  if (Is64) {
    Code.L = 1;
  } else {
    Code.Limit1 = 0xF;
    Code.D = 1;
    auto& Teb = Gdt[TebSlot];
    Teb.Limit0 = 0xFFF;
    Teb.Type = 0x3;
    Teb.S = 1;
    Teb.DPL = 3;
    Teb.P = 1;
    Teb.D = 1;
  }
  auto& Data = Gdt[DataSlot];
  Data.Limit0 = 0xFFFF;
  Data.Type = 0x3;
  Data.S = 1;
  Data.DPL = 3;
  Data.P = 1;
  Data.D = 1;
  Data.G = 1;
}

uint16_t ReadStatusWord(const CPUState& S) {
  using namespace FEXCore::X86State;
  return uint16_t((S.flags[X87FLAG_TOP_LOC] << 11) | (S.flags[X87FLAG_C0_LOC] << 8) | (S.flags[X87FLAG_C1_LOC] << 9) |
                  (S.flags[X87FLAG_C2_LOC] << 10) | (S.flags[X87FLAG_C3_LOC] << 14) | S.flags[X87FLAG_IE_LOC]);
}

void WriteStatusWord(CPUState& S, uint64_t Value) {
  using namespace FEXCore::X86State;
  S.flags[X87FLAG_IE_LOC] = Value & 1;
  S.flags[X87FLAG_C0_LOC] = (Value >> 8) & 1;
  S.flags[X87FLAG_C1_LOC] = (Value >> 9) & 1;
  S.flags[X87FLAG_C2_LOC] = (Value >> 10) & 1;
  S.flags[X87FLAG_C3_LOC] = (Value >> 14) & 1;
  S.flags[X87FLAG_TOP_LOC] = (Value >> 11) & 7;
}

uint16_t ReadTagWord(CPUState& S, bool ReducedX87) {
  uint16_t Tags = 0;
  for (uint32_t i = 0; i < 8; i++) {
    uint64_t Register[2] = {S.mm[i][0], S.mm[i][1]};
    if (ReducedX87) {
      uint16_t SignExponent;
      F64ToX80(S.mm[i][0], Register[0], SignExponent);
      Register[1] = SignExponent;
    }
    const auto Tag = FEXCore::FPState::GetX87Tag(Register, S.AbridgedFTW & (1U << i));
    Tags |= uint16_t(static_cast<uint8_t>(Tag)) << (2 * i);
  }
  return Tags;
}

uint16_t* SelectorField(CPUState& S, uint32_t Id) {
  switch (Id) {
  case BROV_FEX_REG_CS: return &S.cs_idx;
  case BROV_FEX_REG_DS: return &S.ds_idx;
  case BROV_FEX_REG_ES: return &S.es_idx;
  case BROV_FEX_REG_FS: return &S.fs_idx;
  case BROV_FEX_REG_GS: return &S.gs_idx;
  case BROV_FEX_REG_SS: return &S.ss_idx;
  default: return nullptr;
  }
}

bool ReadRegister(Processor* P, uint32_t Id, uint64_t& Value) {
  CPUState& S = P->Frame->State;
  if (Id < 16) {
    Value = S.gregs[Id];
    return true;
  }
  if (auto* Selector = SelectorField(S, Id)) {
    Value = *Selector;
    return true;
  }
  switch (Id) {
  case BROV_FEX_REG_RIP: Value = S.rip; return true;
  case BROV_FEX_REG_RFLAGS: Value = P->Ctx->Fex->ReconstructCompactedEFLAGS(P->Thread, false, nullptr, 0); return true;
  case BROV_FEX_REG_FS_BASE: Value = S.fs_cached; return true;
  case BROV_FEX_REG_GS_BASE: Value = S.gs_cached; return true;
  case BROV_FEX_REG_MXCSR: Value = S.mxcsr; return true;
  case BROV_FEX_REG_FPCW: Value = S.FCW; return true;
  case BROV_FEX_REG_FPSW: Value = ReadStatusWord(S); return true;
  case BROV_FEX_REG_FPTAG: Value = ReadTagWord(S, P->Ctx->ReducedX87); return true;
  case BROV_FEX_REG_DR0:
  case BROV_FEX_REG_DR1:
  case BROV_FEX_REG_DR2:
  case BROV_FEX_REG_DR3: Value = S.Dr[Id - BROV_FEX_REG_DR0]; return true;
  case BROV_FEX_REG_DR7: Value = S.Dr7; return true;
  default: return false;
  }
}

bool WriteRegister(Processor* P, uint32_t Id, uint64_t Value) {
  CPUState& S = P->Frame->State;
  if (Id < 16) {
    S.gregs[Id] = Value;
    return true;
  }
  if (auto* Selector = SelectorField(S, Id)) {
    *Selector = uint16_t(Value);
    return true;
  }
  switch (Id) {
  case BROV_FEX_REG_RIP: S.rip = Value; return true;
  case BROV_FEX_REG_RFLAGS: P->Ctx->Fex->SetFlagsFromCompactedEFLAGS(P->Thread, uint32_t(Value)); return true;
  case BROV_FEX_REG_FS_BASE:
    S.fs_cached = Value;
    // A 32-bit guest that reloads FS takes the base from the descriptor, so the TEB slot follows the base.
    if (!P->Ctx->Is64) {
      auto& Teb = P->Gdt[TebSlot];
      Teb.Base0 = uint16_t(Value);
      Teb.Base1 = uint8_t(Value >> 16);
      Teb.Base2 = uint8_t(Value >> 24);
    }
    return true;
  case BROV_FEX_REG_GS_BASE: S.gs_cached = Value; return true;
  case BROV_FEX_REG_MXCSR: S.mxcsr = uint32_t(Value); return true;
  case BROV_FEX_REG_FPCW: S.FCW = uint16_t(Value); return true;
  case BROV_FEX_REG_FPSW: WriteStatusWord(S, Value); return true;
  case BROV_FEX_REG_FPTAG: S.AbridgedFTW = FEXCore::FPState::ConvertToAbridgedFTW(uint16_t(Value)); return true;
  case BROV_FEX_REG_DR0:
  case BROV_FEX_REG_DR1:
  case BROV_FEX_REG_DR2:
  case BROV_FEX_REG_DR3: S.Dr[Id - BROV_FEX_REG_DR0] = Value; return true;
  case BROV_FEX_REG_DR7: S.Dr7 = Value; return true;
  default: return false;
  }
}

void ApplyCycleOffset(Context* C, Processor* P) {
  P->Frame->CycleCounterOffset = C->CycleOffset;
}

} // namespace

BROV_FEX_EXPORT uint32_t brov_fex_abi_version(void) {
  return BROV_FEX_ABI_VERSION;
}

BROV_FEX_EXPORT brov_fex_context* brov_fex_context_create(const brov_fex_config* Config, char* Error, uint32_t ErrorSize) {
  if (!Config || Config->size < sizeof(brov_fex_config)) {
    SetError(Error, ErrorSize, "config size mismatch");
    return nullptr;
  }
  if (getpagesize() != 4096) {
    SetError(Error, ErrorSize, "host page size is not 4 KB");
    return nullptr;
  }
  if (!Config->window_base || (Config->window_base & (WindowAlignment - 1)) != 0) {
    SetError(Error, ErrorSize, "window base is not 64 KB aligned");
    return nullptr;
  }
  if (Config->address_bits > 63) {
    SetError(Error, ErrorSize, "address bits above 63");
    return nullptr;
  }
  if (Config->guest_bits != 32 && Config->guest_bits != 64) {
    SetError(Error, ErrorSize, "guest bits must be 32 or 64");
    return nullptr;
  }
  const bool Is64 = Config->guest_bits == 64;
  const uint64_t Frequency = CounterFrequency();
  if (Config->guest_tsc_hz && (Frequency == 0 || Config->guest_tsc_hz / Frequency >= (uint64_t(1) << (64 - CycleCounterShift)))) {
    SetError(Error, ErrorSize, "guest cycle counter rate out of range");
    return nullptr;
  }

  std::call_once(g_process_once, InstallHandlers);
  if (!g_handlers_installed) {
    SetError(Error, ErrorSize, "signal handlers could not be installed");
    return nullptr;
  }

  using namespace FEXCore::Config;
  SetOption(CONFIG_IS64BIT_MODE, Is64 ? 1 : 0);
  SetOption(CONFIG_TSOENABLED, (Config->flags & BROV_FEX_CONFIG_TSO) ? 1 : 0);
  SetOption(CONFIG_SMCCHECKS, CONFIG_SMC_MTRACK);
  SetOption(CONFIG_GUESTMEMORYWINDOW, 1);
  SetOption(CONFIG_GUESTMEMORYBASE, Config->window_base);
  SetOption(CONFIG_GUESTADDRESSBITS, Config->address_bits);
  SetOption(CONFIG_DIVIDEERRORS, 1);
  SetOption(CONFIG_INTERRUPTFAULTCHECK, 1);
  SetOption(CONFIG_FRAMEPROCESSORID, 1);
  SetOption(CONFIG_FRAMECPUID, 1);
  // The guest model has RDRAND on every host, and a host without FEAT_RNG serves it from getrandom.
  SetOption(CONFIG_SOFTWARERNG, 1);
  // x86 faults expose the register state before the faulting instruction.
  SetOption(CONFIG_PRECISEFAULTSTATE, 1);
  SetOption(CONFIG_X87REDUCEDPRECISION, (Config->flags & BROV_FEX_CONFIG_X87_REDUCED) ? 1 : 0);
  if (Config->guest_tsc_hz) {
    SetOption(CONFIG_CYCLECOUNTERMULTIPLIER, uint64_t((static_cast<unsigned __int128>(Config->guest_tsc_hz) << CycleCounterShift) / Frequency));
    SetOption(CONFIG_CYCLECOUNTERSHIFT, CycleCounterShift);
  } else {
    SetOption(CONFIG_CYCLECOUNTERMULTIPLIER, 0);
  }
  SetOption(CONFIG_CYCLECOUNTEROFFSET, 0);

  auto* C = new Context();
  C->Is64 = Is64;
  C->AddressBits = Config->address_bits;
  C->ProcessorId = Config->processor_id;
  C->GuestTscHz = Config->guest_tsc_hz;
  C->OrderedLimit = Config->ordered_limit;
  C->ReducedX87 = (Config->flags & BROV_FEX_CONFIG_X87_REDUCED) != 0;
  C->Unaligned = (Config->flags & BROV_FEX_CONFIG_TSO) ? FEXCore::ArchHelpers::Arm64::UnalignedHandlerType::HalfBarrier :
                                                         FEXCore::ArchHelpers::Arm64::UnalignedHandlerType::NonAtomic;
  C->Fex = FEXCore::Context::Context::CreateNewContext(ReadHostFeatures(Is64));
  C->Fex->SetSignalDelegator(&C->Signals);
  C->Fex->SetSyscallHandler(C);
  if (!C->Fex->InitCore()) {
    delete C;
    SetError(Error, ErrorSize, "FEXCore InitCore failed");
    return nullptr;
  }
  C->SignalConfig = C->Signals.GetConfig();
  return reinterpret_cast<brov_fex_context*>(C);
}

BROV_FEX_EXPORT void brov_fex_context_destroy(brov_fex_context* Handle) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C) {
    return;
  }
  if (!C->Processors.empty()) {
    LogThrow("context destroyed with live processors");
  }
  delete C;
}

BROV_FEX_EXPORT int brov_fex_set_cpuid(brov_fex_context* Handle, const brov_fex_cpuid_leaf* Leaves, uint32_t Count) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || (Count && !Leaves)) {
    return BROV_FEX_INVALID;
  }
  C->Leaves.assign(Leaves, Leaves + Count);
  std::stable_sort(C->Leaves.begin(), C->Leaves.end(),
                   [](const brov_fex_cpuid_leaf& A, const brov_fex_cpuid_leaf& B) { return A.leaf < B.leaf; });
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_set_interrupt_gates(brov_fex_context* Handle, const uint64_t Gates[4]) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Gates) {
    return BROV_FEX_INVALID;
  }
  memcpy(C->Gates, Gates, sizeof(C->Gates));
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_set_cycle_counter(brov_fex_context* Handle, int64_t HostStart, int64_t HostFrequency, int64_t QpcFrequency,
                                               uint64_t TscPerQpc, int64_t SkewCounts) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || HostFrequency <= 0 || QpcFrequency <= 0 || !C->GuestTscHz || uint64_t(QpcFrequency) * TscPerQpc != C->GuestTscHz) {
    return BROV_FEX_INVALID;
  }
  timespec Now;
  clock_gettime(CLOCK_MONOTONIC, &Now);
  const uint64_t Counter = ReadCounter();
  const __int128 HostNow = __int128(Now.tv_sec) * HostFrequency + __int128(Now.tv_nsec) * HostFrequency / 1000000000;
  const __int128 Frequency = CounterFrequency();
  const __int128 Elapsed = (HostNow - HostStart) * Frequency / HostFrequency + __int128(SkewCounts) * Frequency / QpcFrequency;
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  C->CycleOffset = uint64_t(__int128(Counter) - Elapsed);
  for (auto* P : C->Processors) {
    ApplyCycleOffset(C, P);
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_set_executable(brov_fex_context* Handle, uint64_t Guest, uint64_t Size, int Executable) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Size || Guest + Size < Guest) {
    return BROV_FEX_INVALID;
  }
  const uint64_t End = Guest + Size;
  // The decoder reads code through the window, so an executable range stays inside it.
  if (End > (uint64_t(1) << (C->AddressBits ? C->AddressBits : 47))) {
    return BROV_FEX_INVALID;
  }
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  if (!Executable) {
    C->DropOrderedLocked(Guest, Size, BROV_FEX_ORDERED_UNMAPPED);
  }
  auto& Map = C->Executable;
  auto It = Map.upper_bound(Guest);
  if (It != Map.begin()) {
    --It;
  }
  if (It != Map.end() && It->second <= Guest) {
    ++It;
  }
  const bool Overlaps = It != Map.end() && It->first < End;
  const bool Covered = Overlaps && It->first <= Guest && It->second >= End;
  if (Executable ? Covered : !Overlaps) {
    return BROV_FEX_OK;
  }
  while (It != Map.end() && It->first < End) {
    const uint64_t Start = It->first;
    const uint64_t Stop = It->second;
    It = Map.erase(It);
    if (Start < Guest) {
      Map.emplace(Start, Guest);
    }
    if (Stop > End) {
      It = std::next(Map.emplace(End, Stop).first);
    }
  }
  if (Executable) {
    uint64_t Start = Guest;
    uint64_t Stop = End;
    auto Next = Map.lower_bound(Start);
    if (Next != Map.begin()) {
      auto Before = std::prev(Next);
      if (Before->second == Start) {
        Start = Before->first;
        Map.erase(Before);
      }
    }
    Next = Map.find(Stop);
    if (Next != Map.end()) {
      Stop = Next->second;
      Map.erase(Next);
    }
    Map.emplace(Start, Stop);
  }
  // A block that stopped at the old edge of the range ends in a fetch fault, so the page before it goes too.
  const uint64_t From = Guest >= FEXCore::Utils::FEX_PAGE_SIZE ? Guest - FEXCore::Utils::FEX_PAGE_SIZE : 0;
  C->InvalidateLocked(From, End - From);
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_invalidate(brov_fex_context* Handle, uint64_t Guest, uint64_t Size) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Size || Guest + Size < Guest) {
    return BROV_FEX_INVALID;
  }
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  C->InvalidateLocked(Guest, Size);
  return BROV_FEX_OK;
}

namespace {
struct SmcViews {
  uint64_t Pages[16];
  uint32_t Count = 0;
  std::vector<uint64_t> More;
};

void AddSmcView(void* List, uint64_t Page) {
  auto* Views = static_cast<SmcViews*>(List);
  if (Views->Count < std::size(Views->Pages)) {
    Views->Pages[Views->Count++] = Page;
  } else {
    Views->More.push_back(Page);
  }
}

int SmcState(int State) {
  return State == BROVMEM_CODE_CLEAR ? BROV_FEX_SMC_ALREADY : BROV_FEX_SMC_NONE;
}
} // namespace

// Lock order: caller's mapping lock, code invalidation mutex, window lock.
BROV_FEX_EXPORT int brov_fex_set_ordered_places(brov_fex_context* Handle, uint64_t Image, const brov_fex_ordered_range* Ranges,
                                                uint32_t RangeCount, const uint32_t* Places, uint32_t PlaceCount) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || (RangeCount && !Ranges) || (PlaceCount && !Places)) {
    return BROV_FEX_INVALID;
  }
  const uint64_t Added = uint64_t(RangeCount) + PlaceCount;
  if (Added > C->OrderedLimit) {
    return BROV_FEX_FAILED;
  }
  FEXCore::IntervalList<uint64_t> Covered;
  for (uint32_t i = 0; i < RangeCount; i++) {
    const uint64_t Begin = Image + Ranges[i].begin;
    Covered.Insert({Begin, Begin + Ranges[i].size});
  }
  fextl::set<uint64_t> Ordered;
  for (uint32_t i = 0; i < PlaceCount; i++) {
    Ordered.emplace_hint(Ordered.end(), Image + Places[i]);
  }
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  if (C->Fex->ForceTSOInformationSize() + Added > C->OrderedLimit) {
    return BROV_FEX_FAILED;
  }
  C->Fex->AddForceTSOInformation(Covered, std::move(Ordered));
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_drop_ordered_places(brov_fex_context* Handle, uint64_t Guest, uint64_t Size) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Size || Guest + Size < Guest) {
    return BROV_FEX_INVALID;
  }
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  C->DropOrderedLocked(Guest, Size, BROV_FEX_ORDERED_WRITABLE);
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_ordered_counts(brov_fex_context* Handle, uint64_t* Counts) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Counts) {
    return BROV_FEX_INVALID;
  }
  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  std::copy(std::begin(C->OrderedDropped), std::end(C->OrderedDropped), Counts);
  Counts[BROV_FEX_ORDERED_HELD] = C->Fex->ForceTSOInformationSize();
  return BROV_FEX_OK;
}

int Context::HandleSmc(uint64_t Guest, bool GuestWrite) {
  brovmem_lock();
  int State = brovmem_code_views(Guest, GuestWrite, nullptr, nullptr);
  brovmem_unlock();
  if (State != BROVMEM_CODE_MARKED) {
    return SmcState(State);
  }
  SmcViews Views;
  std::unique_lock Lock(Fex->GetCodeInvalidationMutex());
  brovmem_lock();
  State = brovmem_code_views(Guest, GuestWrite, AddSmcView, &Views);
  brovmem_unlock();
  if (State != BROVMEM_CODE_MARKED) {
    return SmcState(State);
  }
  // Invalidate every translation before restoring write access.
  for (uint32_t i = 0; i < Views.Count; i++) {
    DropOrderedLocked(Views.Pages[i], FEXCore::Utils::FEX_PAGE_SIZE, BROV_FEX_ORDERED_WRITTEN);
    InvalidateLocked(Views.Pages[i], FEXCore::Utils::FEX_PAGE_SIZE);
  }
  for (uint64_t Page : Views.More) {
    DropOrderedLocked(Page, FEXCore::Utils::FEX_PAGE_SIZE, BROV_FEX_ORDERED_WRITTEN);
    InvalidateLocked(Page, FEXCore::Utils::FEX_PAGE_SIZE);
  }
  brovmem_lock();
  const int Cleared = brovmem_clear_code(Guest);
  brovmem_unlock();
  if (Cleared != BROVMEM_OK) {
    LogMan::Msg::EFmt("Write could not be given back to code at 0x{:x}", Guest);
    brovmem_close_window("write could not be given back to a code page");
    return BROV_FEX_SMC_FAILED;
  }
  return BROV_FEX_SMC_CLEARED;
}

BROV_FEX_EXPORT int brov_fex_smc(brov_fex_context* Handle, uint64_t Guest) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C) {
    return BROV_FEX_SMC_NONE;
  }
  return C->HandleSmc(Guest, true);
}

BROV_FEX_EXPORT int brov_fex_host_written(brov_fex_context* Handle, uint64_t Guest, uint64_t Size, uint32_t* Changed) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C || !Changed || !Size || Guest + Size < Guest) {
    return BROV_FEX_INVALID;
  }
  *Changed = 0;
  const uint64_t Mask = FEXCore::Utils::FEX_PAGE_SIZE - 1;
  for (uint64_t Page = Guest & ~Mask; Page < Guest + Size; Page += FEXCore::Utils::FEX_PAGE_SIZE) {
    if (!brovmem_holds_code(Page, FEXCore::Utils::FEX_PAGE_SIZE)) {
      continue;
    }
    const int State = C->HandleSmc(Page, false);
    if (State == BROV_FEX_SMC_FAILED) {
      return BROV_FEX_FAILED;
    }
    *Changed += State == BROV_FEX_SMC_CLEARED;
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT brov_fex_processor* brov_fex_processor_create(brov_fex_context* Handle) {
  auto* C = reinterpret_cast<Context*>(Handle);
  if (!C) {
    return nullptr;
  }
  auto* P = new Processor();
  P->Ctx = C;

  constexpr size_t CallRetSize = InternalThreadState::CALLRET_STACK_SIZE;
  void* Mapping = mmap(nullptr, CallRetSize + 2 * CallRetGuard, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  P->Gdt = static_cast<CPUState::gdt_segment*>(calloc(GdtEntries, sizeof(CPUState::gdt_segment)));
  if (Mapping == MAP_FAILED || !P->Gdt || mprotect(static_cast<uint8_t*>(Mapping) + CallRetGuard, CallRetSize, PROT_READ | PROT_WRITE) != 0) {
    if (Mapping != MAP_FAILED) {
      munmap(Mapping, CallRetSize + 2 * CallRetGuard);
    }
    free(P->Gdt);
    delete P;
    return nullptr;
  }
  P->CallRetMapping = static_cast<uint8_t*>(Mapping);
  InitGdt(P->Gdt, C->Is64);

  P->Thread = C->Fex->CreateThread(nullptr);
  P->Thread->FrontendPtr = P;
  P->Thread->CallRetStackBase = P->CallRetMapping + CallRetGuard;
  CpuStateFrame* Frame = P->Thread->CurrentFrame;
  Frame->State.callret_sp = reinterpret_cast<uint64_t>(P->Thread->CallRetStackBase) + CallRetSize / 4;
  Frame->Pointers.SynchronousExceptionHandler = reinterpret_cast<uintptr_t>(&SynchronousException);
  Frame->Pointers.CPUIDObj = reinterpret_cast<uint64_t>(C);
  Frame->Pointers.CPUIDFunction = reinterpret_cast<uint64_t>(&CpuidFunction);
  Frame->Pointers.XCRFunction = reinterpret_cast<uint64_t>(&XcrFunction);
  Frame->ProcessorID = C->ProcessorId;
  auto& S = Frame->State;
  S.segment_arrays[0] = P->Gdt;
  S.segment_arrays[1] = P->Gdt;
  S.mxcsr = 0x1F80;
  S.FCW = 0x27F;
  S.cs_idx = UserSelector(C->Is64 ? Code64Slot : Code32Slot);
  S.ss_idx = UserSelector(DataSlot);
  S.ds_idx = UserSelector(DataSlot);
  S.es_idx = UserSelector(DataSlot);
  S.gs_idx = UserSelector(DataSlot);
  S.fs_idx = UserSelector(TebSlot);

  P->Frame = Frame;

  uint32_t Slot = 0;
  for (; Slot < MaxProcessors; Slot++) {
    Processor* Expected = nullptr;
    if (g_slots[Slot].compare_exchange_strong(Expected, P, std::memory_order_acq_rel)) {
      break;
    }
  }
  if (Slot == MaxProcessors) {
    C->Fex->DestroyThread(P->Thread);
    munmap(P->CallRetMapping, CallRetSize + 2 * CallRetGuard);
    free(P->Gdt);
    delete P;
    return nullptr;
  }
  P->Slot = Slot;

  std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
  ApplyCycleOffset(C, P);
  C->Processors.push_back(P);
  return reinterpret_cast<brov_fex_processor*>(P);
}

BROV_FEX_EXPORT void brov_fex_processor_destroy(brov_fex_processor* Handle) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P) {
    return;
  }
  Context* C = P->Ctx;
  {
    std::unique_lock Lock(C->Fex->GetCodeInvalidationMutex());
    auto& List = C->Processors;
    List.erase(std::remove(List.begin(), List.end(), P), List.end());
  }
  g_slots[P->Slot].store(nullptr, std::memory_order_seq_cst);
  while (g_handlers_in_flight.load(std::memory_order_seq_cst) != 0) {
    sched_yield();
  }
  mprotect(P->Thread->InterruptFaultPage, sizeof(P->Thread->InterruptFaultPage), PROT_READ | PROT_WRITE);
  C->Fex->DestroyThread(P->Thread);
  munmap(P->CallRetMapping, InternalThreadState::CALLRET_STACK_SIZE + 2 * CallRetGuard);
  free(P->Gdt);
  delete P;
}

BROV_FEX_EXPORT int brov_fex_read_registers(brov_fex_processor* Handle, const uint32_t* Ids, uint64_t* Values, uint32_t Count) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || (Count && (!Ids || !Values))) {
    return BROV_FEX_INVALID;
  }
  for (uint32_t i = 0; i < Count; i++) {
    if (!ReadRegister(P, Ids[i], Values[i])) {
      return BROV_FEX_INVALID;
    }
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_write_registers(brov_fex_processor* Handle, const uint32_t* Ids, const uint64_t* Values, uint32_t Count) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || (Count && (!Ids || !Values))) {
    return BROV_FEX_INVALID;
  }
  for (uint32_t i = 0; i < Count; i++) {
    if (Ids[i] >= BROV_FEX_REG_COUNT) {
      return BROV_FEX_INVALID;
    }
  }
  for (uint32_t i = 0; i < Count; i++) {
    WriteRegister(P, Ids[i], Values[i]);
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_gp_state(brov_fex_processor* Handle, uint64_t** Gregs, uint64_t** Rip) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Gregs || !Rip) {
    return BROV_FEX_INVALID;
  }
  *Gregs = P->Frame->State.gregs;
  *Rip = &P->Frame->State.rip;
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_read_xmm(brov_fex_processor* Handle, uint64_t Values[32]) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Values) {
    return BROV_FEX_INVALID;
  }
  // A 32-bit guest has 8 XMM registers, and FEX fills only those.
  __uint128_t Xmm[16] {};
  P->Ctx->Fex->ReconstructXMMRegisters(P->Thread, Xmm, nullptr);
  memcpy(Values, Xmm, sizeof(Xmm));
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_write_xmm(brov_fex_processor* Handle, const uint64_t Values[32]) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Values) {
    return BROV_FEX_INVALID;
  }
  __uint128_t Xmm[16];
  memcpy(Xmm, Values, sizeof(Xmm));
  P->Ctx->Fex->SetXMMRegistersFromState(P->Thread, Xmm, nullptr);
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_read_x87(brov_fex_processor* Handle, uint64_t Values[16]) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Values) {
    return BROV_FEX_INVALID;
  }
  const CPUState& S = P->Frame->State;
  for (uint32_t i = 0; i < 8; i++) {
    if (P->Ctx->ReducedX87) {
      uint16_t SignExponent;
      F64ToX80(S.mm[i][0], Values[i * 2], SignExponent);
      Values[i * 2 + 1] = SignExponent;
    } else {
      Values[i * 2] = S.mm[i][0];
      Values[i * 2 + 1] = S.mm[i][1] & 0xFFFF;
    }
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_write_x87(brov_fex_processor* Handle, const uint64_t Values[16]) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Values) {
    return BROV_FEX_INVALID;
  }
  CPUState& S = P->Frame->State;
  for (uint32_t i = 0; i < 8; i++) {
    if (P->Ctx->ReducedX87) {
      S.mm[i][0] = X80ToF64(Values[i * 2], uint16_t(Values[i * 2 + 1]));
      S.mm[i][1] = 0;
    } else {
      S.mm[i][0] = Values[i * 2];
      S.mm[i][1] = Values[i * 2 + 1] & 0xFFFF;
    }
  }
  return BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_run(brov_fex_processor* Handle, brov_fex_exit* Exit) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P || !Exit) {
    return BROV_FEX_INVALID;
  }
  P->Exit = {};
  // FEX updates FPCR at LDMXCSR, so each run must load the guest's rounding mode.
  const uint64_t HostFpcr = ReadFpcr();
  WriteFpcr(GuestFpcr(HostFpcr, RoundingMxcsr(P->Frame->State.mxcsr, P->Frame->State.FCW, P->Ctx->ReducedX87)));
  P->RunThread.store(gettid(), std::memory_order_relaxed);
  if (FEXCore::UncheckedLongJump::SetJump(P->Jump) == 0) {
    P->Ctx->Fex->ExecuteThread(P->Thread);
  }
  P->RunThread.store(0, std::memory_order_relaxed);
  WriteFpcr(HostFpcr);
  *Exit = P->Exit;
  return Exit->kind == BROV_FEX_EXIT_NONE ? BROV_FEX_FAILED : BROV_FEX_OK;
}

BROV_FEX_EXPORT int brov_fex_stop(brov_fex_processor* Handle) {
  auto* P = reinterpret_cast<Processor*>(Handle);
  if (!P) {
    return BROV_FEX_INVALID;
  }
  P->StopRequest.store(true);
  return mprotect(P->Thread->InterruptFaultPage, sizeof(P->Thread->InterruptFaultPage), PROT_READ) == 0 ? BROV_FEX_OK : BROV_FEX_FAILED;
}
