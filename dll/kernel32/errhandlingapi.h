#pragma once

#include "types.h"

constexpr DWORD EXCEPTION_MAXIMUM_PARAMETERS = 15;

struct EXCEPTION_RECORD {
	DWORD ExceptionCode;
	DWORD ExceptionFlags;
	GUEST_PTR ExceptionRecord;
	GUEST_PTR ExceptionAddress;
	DWORD NumberParameters;
	ULONG_PTR ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
};

using PEXCEPTION_RECORD = GUEST_PTR;
using PCONTEXT = GUEST_PTR;

struct EXCEPTION_POINTERS {
	PEXCEPTION_RECORD ExceptionRecord;
	PCONTEXT ContextRecord;
};

using PEXCEPTION_POINTERS = EXCEPTION_POINTERS *;

// The x86 SEH chain: TEB.Tib.ExceptionList points at the innermost record, the last one's Next is ~0.
struct EXCEPTION_REGISTRATION_RECORD {
	GUEST_PTR Next;
	GUEST_PTR Handler;
};

constexpr GUEST_PTR EXCEPTION_CHAIN_END = 0xFFFFFFFF;
constexpr DWORD EXCEPTION_NONCONTINUABLE = 0x1;
constexpr DWORD EXCEPTION_UNWINDING = 0x2;
constexpr DWORD EXCEPTION_EXIT_UNWIND = 0x4;
constexpr DWORD STATUS_UNWIND = 0xC0000027;
constexpr DWORD STATUS_NONCONTINUABLE_EXCEPTION = 0xC0000025;
// Size of the i386 CONTEXT a handler is given.
constexpr DWORD X86_CONTEXT_SIZE = 0x2CC;

enum : DWORD {
	ExceptionContinueExecution = 0,
	ExceptionContinueSearch = 1,
	ExceptionNestedException = 2,
	ExceptionCollidedUnwind = 3,
};

typedef DWORD(_CC_CDECL *PEXCEPTION_ROUTINE)(PEXCEPTION_RECORD ExceptionRecord, PVOID EstablisherFrame,
											 PCONTEXT ContextRecord, PVOID DispatcherContext);
typedef LONG (_CC_STDCALL *PVECTORED_EXCEPTION_HANDLER)(PEXCEPTION_POINTERS ExceptionInfo);
typedef LONG (_CC_STDCALL *LPTOP_LEVEL_EXCEPTION_FILTER)(PEXCEPTION_POINTERS ExceptionInfo);

constexpr LONG EXCEPTION_CONTINUE_EXECUTION = static_cast<LONG>(-1);
constexpr LONG EXCEPTION_CONTINUE_SEARCH = 0;
constexpr LONG EXCEPTION_EXECUTE_HANDLER = 1;

namespace kernel32 {

DWORD WINAPI GetLastError();
void WINAPI SetLastError(DWORD dwErrCode);
void WINAPI RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments,
						   const ULONG_PTR *lpArguments);
PVOID WINAPI AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
LPTOP_LEVEL_EXCEPTION_FILTER WINAPI SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter);
LONG WINAPI UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo);
UINT WINAPI SetErrorMode(UINT uMode);

} // namespace kernel32
