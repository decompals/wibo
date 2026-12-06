#include "errhandlingapi.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "internal.h"

#include "kernel32.h"

#include <cstring>
#include <vector>

namespace {

LPTOP_LEVEL_EXCEPTION_FILTER g_topLevelExceptionFilter = nullptr;
UINT g_processErrorMode = 0;

// A RaiseException dispatch in progress on this thread: where the guest raised it, and the host stack pointer the
// guest was using when it did. A handler that catches resumes in its own frame without returning, so the host frames
// of the dispatch are abandoned; RtlUnwind hands that stack pointer back so they are not leaked.
struct Dispatch {
	GUEST_PTR raiseSp;
	uintptr_t hostSp;
};
thread_local std::vector<Dispatch> g_dispatches;

// Guest memory for the records a handler is given, carved below the guest stack pointer of the call in progress, so
// handlers (which run on the guest stack below it) do not overwrite them.
struct GuestScratch {
	TEB *teb;
	void *saved;
	uint8_t *base;
	explicit GuestScratch(size_t size) : teb(currentThreadTeb), saved(teb->CurrentStackPointer) {
		uintptr_t sp = (reinterpret_cast<uintptr_t>(saved) - size) & ~uintptr_t(15);
		base = reinterpret_cast<uint8_t *>(sp);
		std::memset(base, 0, size);
		teb->CurrentStackPointer = base;
	}
	~GuestScratch() { teb->CurrentStackPointer = saved; }
	GuestScratch(const GuestScratch &) = delete;
	GuestScratch &operator=(const GuestScratch &) = delete;
};

constexpr size_t kRecordOffset = 0;
constexpr size_t kContextOffset = 0x60;
constexpr size_t kPointersOffset = kContextOffset + 0x2D0;
constexpr size_t kScratchSize = kPointersOffset + 0x10;
static_assert(sizeof(EXCEPTION_RECORD) <= kContextOffset);
static_assert(X86_CONTEXT_SIZE <= kPointersOffset - kContextOffset);

// The guest's registers at its call into the host, as the guest-to-host trampoline left them: ebx, edi, esi, ebp,
// then the return address.
void fillContext(uint8_t *context, GUEST_PTR guestSp) {
	const auto *frame = fromGuestPtr<const DWORD>(guestSp);
	auto put = [&](size_t offset, DWORD value) { std::memcpy(context + offset, &value, sizeof(value)); };
	put(0x00, 0x10007);		 // CONTEXT_FULL
	put(0xA4, frame[0]);	 // Ebx
	put(0x9C, frame[1]);	 // Edi
	put(0xA0, frame[2]);	 // Esi
	put(0xB4, frame[3]);	 // Ebp
	put(0xB8, frame[4]);	 // Eip
	put(0xC4, guestSp + 20); // Esp
}

DWORD callHandler(const EXCEPTION_REGISTRATION_RECORD *reg, GUEST_PTR record, GUEST_PTR context) {
	auto handler = reinterpret_cast<PEXCEPTION_ROUTINE>(fromGuestPtr<void>(reg->Handler));
	return call_PEXCEPTION_ROUTINE(handler, record, const_cast<EXCEPTION_REGISTRATION_RECORD *>(reg), context, nullptr);
}

} // namespace

namespace kernel32 {

DWORD getLastError() { return currentThreadTeb->LastErrorValue; }

void setLastError(DWORD error) { currentThreadTeb->LastErrorValue = error; }

void setLastErrorFromErrno() { setLastError(wibo::winErrorFromErrno(errno)); }

DWORD WINAPI GetLastError() {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetLastError() -> %u\n", getLastError());
	return currentThreadTeb->LastErrorValue;
}

void WINAPI SetLastError(DWORD dwErrCode) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SetLastError(%u)\n", dwErrCode);
	currentThreadTeb->LastErrorValue = dwErrCode;
}

void WINAPI RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments,
						   const ULONG_PTR *lpArguments) {
	HOST_CONTEXT_GUARD();
	// The trampoline that called us keeps the guest's host stack pointer in rbp, which our frame saved.
	const uintptr_t hostSp = *static_cast<uintptr_t *>(__builtin_frame_address(0));
	DEBUG_LOG("RaiseException(0x%x, 0x%x, %u, %p)\n", dwExceptionCode, dwExceptionFlags, nNumberOfArguments,
			  lpArguments);
	TEB *teb = currentThreadTeb;
	const GUEST_PTR raiseSp = toGuestPtr(teb->CurrentStackPointer);
	GuestScratch scratch(kScratchSize);
	auto *record = reinterpret_cast<EXCEPTION_RECORD *>(scratch.base + kRecordOffset);
	uint8_t *context = scratch.base + kContextOffset;
	fillContext(context, raiseSp);
	record->ExceptionCode = dwExceptionCode;
	record->ExceptionFlags = dwExceptionFlags & EXCEPTION_NONCONTINUABLE;
	record->ExceptionAddress = fromGuestPtr<const DWORD>(raiseSp)[4];
	record->NumberParameters = lpArguments ? std::min<DWORD>(nNumberOfArguments, EXCEPTION_MAXIMUM_PARAMETERS) : 0;
	for (DWORD i = 0; i < record->NumberParameters; ++i) {
		record->ExceptionInformation[i] = lpArguments[i];
	}
	const GUEST_PTR recordPtr = toGuestPtr(record);
	const GUEST_PTR contextPtr = toGuestPtr(context);

	g_dispatches.push_back({raiseSp, hostSp});
	for (GUEST_PTR regPtr = teb->Tib.ExceptionList; regPtr != EXCEPTION_CHAIN_END && regPtr != GUEST_NULL;) {
		const auto *reg = fromGuestPtr<const EXCEPTION_REGISTRATION_RECORD>(regPtr);
		DEBUG_LOG("RaiseException: handler %#x for frame %#x\n", reg->Handler, regPtr);
		const DWORD disposition = callHandler(reg, recordPtr, contextPtr);
		if (disposition == ExceptionContinueExecution) {
			if (record->ExceptionFlags & EXCEPTION_NONCONTINUABLE) {
				DEBUG_LOG("RaiseException: a handler continued a noncontinuable exception\n");
				exitInternal(STATUS_NONCONTINUABLE_EXCEPTION);
			}
			g_dispatches.pop_back();
			return;
		}
		regPtr = reg->Next;
	}
	g_dispatches.pop_back();

	if (g_topLevelExceptionFilter) {
		auto *pointers = reinterpret_cast<EXCEPTION_POINTERS *>(scratch.base + kPointersOffset);
		pointers->ExceptionRecord = recordPtr;
		pointers->ContextRecord = contextPtr;
		DEBUG_LOG("RaiseException: unhandled, calling the top-level filter %p\n", g_topLevelExceptionFilter);
		if (call_LPTOP_LEVEL_EXCEPTION_FILTER(g_topLevelExceptionFilter, pointers) == EXCEPTION_CONTINUE_EXECUTION &&
			!(record->ExceptionFlags & EXCEPTION_NONCONTINUABLE)) {
			return;
		}
	}
	DEBUG_LOG("RaiseException: unhandled exception 0x%x\n", dwExceptionCode);
	exitInternal(dwExceptionCode);
}

uintptr_t unwindToFrame(GUEST_PTR targetFrame, GUEST_PTR exceptionRecord) {
	TEB *teb = currentThreadTeb;
	const GUEST_PTR callerSp = toGuestPtr(teb->CurrentStackPointer);
	GuestScratch scratch(kScratchSize);
	auto *record = exceptionRecord ? fromGuestPtr<EXCEPTION_RECORD>(exceptionRecord)
								   : reinterpret_cast<EXCEPTION_RECORD *>(scratch.base + kRecordOffset);
	if (!exceptionRecord) {
		record->ExceptionCode = STATUS_UNWIND;
		record->ExceptionAddress = fromGuestPtr<const DWORD>(callerSp)[4];
	}
	record->ExceptionFlags |= EXCEPTION_UNWINDING | (targetFrame ? 0 : EXCEPTION_EXIT_UNWIND);
	uint8_t *context = scratch.base + kContextOffset;
	fillContext(context, callerSp);
	const GUEST_PTR recordPtr = toGuestPtr(record);
	const GUEST_PTR contextPtr = toGuestPtr(context);

	for (GUEST_PTR regPtr = teb->Tib.ExceptionList;
		 regPtr != EXCEPTION_CHAIN_END && regPtr != GUEST_NULL && regPtr != targetFrame;) {
		if (targetFrame && regPtr > targetFrame) {
			DEBUG_LOG("RtlUnwind: target frame %#x is not on the chain (reached %#x)\n", targetFrame, regPtr);
			break;
		}
		const auto *reg = fromGuestPtr<const EXCEPTION_REGISTRATION_RECORD>(regPtr);
		DEBUG_LOG("RtlUnwind: handler %#x for frame %#x\n", reg->Handler, regPtr);
		callHandler(reg, recordPtr, contextPtr);
		regPtr = reg->Next;
		teb->Tib.ExceptionList = regPtr;
	}

	uintptr_t hostSp = 0;
	while (!g_dispatches.empty() && (!targetFrame || g_dispatches.back().raiseSp < targetFrame)) {
		hostSp = g_dispatches.back().hostSp;
		g_dispatches.pop_back();
	}
	return hostSp;
}

PVOID WINAPI AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: AddVectoredExceptionHandler(%u, %p)\n", First, Handler);
	return reinterpret_cast<PVOID>(Handler);
}

LPTOP_LEVEL_EXCEPTION_FILTER WINAPI
SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: SetUnhandledExceptionFilter(%p)\n", lpTopLevelExceptionFilter);
	LPTOP_LEVEL_EXCEPTION_FILTER previous = g_topLevelExceptionFilter;
	g_topLevelExceptionFilter = lpTopLevelExceptionFilter;
	return previous;
}

LONG WINAPI UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: UnhandledExceptionFilter(%p)\n", ExceptionInfo);
	return EXCEPTION_EXECUTE_HANDLER;
}

UINT WINAPI SetErrorMode(UINT uMode) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: SetErrorMode(%u)\n", uMode);
	UINT previous = g_processErrorMode;
	g_processErrorMode = uMode;
	return previous;
}

} // namespace kernel32
