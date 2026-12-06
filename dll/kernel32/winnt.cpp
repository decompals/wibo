#include "winnt.h"

#include "common.h"
#include "context.h"
#include "internal.h"

namespace kernel32 {

void WINAPI RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlUnwind(%p, %p, %#x, %p)\n", TargetFrame, TargetIp, ExceptionRecord, ReturnValue);
	// Our caller resumes at TargetIp (in practice the instruction after its call) by returning.
	const uintptr_t hostSp = unwindToFrame(toGuestPtr(TargetFrame), ExceptionRecord);
	if (hostSp) {
		// The trampoline that called us restores the guest's host stack pointer from rbp, which our frame saved; give
		// it the one from before the abandoned dispatch.
		*static_cast<uintptr_t *>(__builtin_frame_address(0)) = hostSp;
	}
}

} // namespace kernel32
