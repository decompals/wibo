#pragma once

#include "handles.h"
#include "internal.h"
#include "minwinbase.h"

namespace kernel32::detail {

inline HANDLE normalizedOverlappedEventHandle(const OVERLAPPED *ov) {
	if (!ov || (ov->hEvent & 1U) != 0) {
		return NO_HANDLE;
	}
	return ov->hEvent;
}

inline void signalOverlappedEvent(FileObject *file, OVERLAPPED *ov, NTSTATUS status, size_t bytesTransferred) {
	// Read this first. Once Internal is set, the caller may be done with ov.
	const HANDLE handle = normalizedOverlappedEventHandle(ov);
	{
		std::unique_lock<std::mutex> lk;
		if (file) {
			lk = std::unique_lock(file->overlappedMutex);
		}
		if (ov) {
			ov->InternalHigh = static_cast<ULONG_PTR>(bytesTransferred);
			__atomic_store_n(&ov->Internal, status, __ATOMIC_RELEASE);
		}
	}
	if (handle) {
		if (auto ev = wibo::handles().getAs<EventObject>(handle)) {
			ev->set();
		}
	}
	if (file) {
		file->overlappedCv.notify_all();
	}
}

inline void resetOverlappedEvent(OVERLAPPED *ov) {
	if (HANDLE handle = normalizedOverlappedEventHandle(ov)) {
		if (auto ev = wibo::handles().getAs<EventObject>(handle)) {
			ev->reset();
		}
	}
}

} // namespace kernel32::detail
