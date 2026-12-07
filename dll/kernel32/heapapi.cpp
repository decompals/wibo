#include "heapapi.h"
#include "heap.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "handles.h"
#include "internal.h"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <optional>
#include <sys/mman.h>

using kernel32::HeapObject;

namespace {

std::once_flag g_processHeapInitFlag;
HANDLE g_processHeapHandle = NO_HANDLE;
HeapObject *g_processHeapRecord = nullptr;

void ensureProcessHeapInitialized() {
	std::call_once(g_processHeapInitFlag, []() {
		auto record = make_pin<HeapObject>(std::nullopt);
		if (!record) {
			return;
		}
		record->isProcessHeap = true;
		g_processHeapRecord = record.get();
		g_processHeapHandle = wibo::handles().alloc(std::move(record), 0, 0);
	});
}

bool isExecutableHeap(const HeapObject *record) {
	return record && ((record->createFlags & HEAP_CREATE_ENABLE_EXECUTE) != 0);
}

LPVOID heapAllocFromRecord(HeapObject *record, DWORD dwFlags, SIZE_T dwBytes) {
	if (!record) {
		return nullptr;
	}
	if ((record->createFlags | dwFlags) & HEAP_GENERATE_EXCEPTIONS) {
		DEBUG_LOG("HeapAlloc: HEAP_GENERATE_EXCEPTIONS not supported\n");
		kernel32::setLastError(ERROR_INVALID_PARAMETER);
		return nullptr;
	}
	const bool zeroMemory = (dwFlags & HEAP_ZERO_MEMORY) != 0;
	const SIZE_T requestSize = std::max<SIZE_T>(1, dwBytes);
	void *mem = record->heap ? record->heap->mallocOnOwnerThread(requestSize, zeroMemory)
							 : wibo::heap::guestMalloc(requestSize, zeroMemory);
	if (!mem) {
		kernel32::setLastError(ERROR_NOT_ENOUGH_MEMORY);
		return nullptr;
	}
	if (isExecutableHeap(record)) {
		kernel32::tryMarkExecutable(mem);
	}
	return mem;
}

// The last heap handle this thread used, with its object, so that repeated calls on one heap skip the handle-table
// lookup (a shared lock and a reference count) and the owner check. The entry is filled only after canAccess()
// passed on this thread. What canAccess() reads does not change for the object's life, except heap, which only
// HeapDestroy clears, and HeapDestroy also releases the handle. Any release makes every thread look its handle up
// again, because a released handle's value can be given to another object. The Pin keeps the cached object alive.
struct HeapCache {
	HANDLE handle = NO_HANDLE;
	uint64_t releases = 0;
	Pin<HeapObject> record;
};
thread_local HeapCache t_heapCache;

HeapObject *accessibleHeap(HANDLE hHeap) {
	HeapCache &cache = t_heapCache;
	const uint64_t releases = wibo::handles().releases();
	if (cache.record && cache.handle == hHeap && cache.releases == releases) {
		return cache.record.get();
	}
	auto record = wibo::handles().getAs<HeapObject>(hHeap);
	if (!record || !record->canAccess()) {
		return nullptr;
	}
	cache.handle = hHeap;
	cache.releases = releases;
	cache.record = std::move(record);
	return cache.record.get();
}

} // namespace

HeapObject::~HeapObject() {
	if (isProcessHeap) {
		g_processHeapHandle = NO_HANDLE;
		g_processHeapRecord = nullptr;
	}
}

namespace kernel32 {

HANDLE WINAPI HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("HeapCreate(%u, %zu, %zu)\n", flOptions, dwInitialSize, dwMaximumSize);
	if (dwMaximumSize != 0 && dwInitialSize > dwMaximumSize) {
		setLastError(ERROR_INVALID_PARAMETER);
		return NO_HANDLE;
	}

	auto record = make_pin<HeapObject>(wibo::Heap());
	record->createFlags = flOptions;
	record->initialSize = dwInitialSize;
	record->maximumSize = dwMaximumSize;
	return wibo::handles().alloc(std::move(record), 0, 0);
}

BOOL WINAPI HeapDestroy(HANDLE hHeap) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("HeapDestroy(%p)\n", hHeap);
	auto record = wibo::handles().getAs<HeapObject>(hHeap);
	if (!record || !record->isOwner() || record->isProcessHeap) {
		setLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	record->heap.reset();
	wibo::handles().release(hHeap);
	return TRUE;
}

HANDLE WINAPI GetProcessHeap() {
	HOST_CONTEXT_GUARD();
	ensureProcessHeapInitialized();
	DEBUG_LOG("GetProcessHeap() -> %p\n", g_processHeapHandle);
	return g_processHeapHandle;
}

BOOL WINAPI HeapSetInformation(HANDLE HeapHandle, HEAP_INFORMATION_CLASS HeapInformationClass, PVOID HeapInformation,
							   SIZE_T HeapInformationLength) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("HeapSetInformation(%p, %d, %p, %zu)\n", HeapHandle, static_cast<int>(HeapInformationClass),
			  HeapInformation, HeapInformationLength);
	auto record = wibo::handles().getAs<HeapObject>(HeapHandle);
	if (!record || !record->canAccess()) {
		setLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	switch (HeapInformationClass) {
	case HeapCompatibilityInformation: {
		if (!HeapInformation || HeapInformationLength < sizeof(ULONG)) {
			setLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		record->compatibility = *static_cast<ULONG *>(HeapInformation);
		return TRUE;
	}
	case HeapEnableTerminationOnCorruption:
		return TRUE;
	case HeapOptimizeResources:
		setLastError(ERROR_CALL_NOT_IMPLEMENTED);
		return FALSE;
	default:
		setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
}

LPVOID WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("HeapAlloc(%p, 0x%x, %zu) ", hHeap, dwFlags, dwBytes);
	HeapObject *record = accessibleHeap(hHeap);
	if (!record) {
		VERBOSE_LOG("-> NULL\n");
		setLastError(ERROR_INVALID_HANDLE);
		return nullptr;
	}
	void *mem = heapAllocFromRecord(record, dwFlags, dwBytes);
	VERBOSE_LOG("-> %p\n", mem);
	return mem;
}

LPVOID WINAPI HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("HeapReAlloc(%p, 0x%x, %p, %zu) ", hHeap, dwFlags, lpMem, dwBytes);
	HeapObject *record = accessibleHeap(hHeap);
	if (!record) {
		VERBOSE_LOG("-> NULL\n");
		setLastError(ERROR_INVALID_HANDLE);
		return nullptr;
	}
	if (lpMem == nullptr) {
		void *alloc = heapAllocFromRecord(record, dwFlags, dwBytes);
		VERBOSE_LOG("-> %p (alloc)\n", alloc);
		return alloc;
	}
	if ((record->createFlags | dwFlags) & HEAP_GENERATE_EXCEPTIONS) {
		VERBOSE_LOG("-> NULL (exceptions unsupported)\n");
		setLastError(ERROR_NOT_SUPPORTED);
		return nullptr;
	}
	const bool inplaceOnly = (dwFlags & HEAP_REALLOC_IN_PLACE_ONLY) != 0;
	const bool zeroMemory = (dwFlags & HEAP_ZERO_MEMORY) != 0;
	if (dwBytes == 0) {
		if (!inplaceOnly) {
			wibo::heap::guestFree(lpMem);
			VERBOSE_LOG("-> NULL (freed)\n");
			return nullptr;
		}
		VERBOSE_LOG("-> NULL (zero size with in-place flag)\n");
		setLastError(ERROR_NOT_ENOUGH_MEMORY);
		return nullptr;
	}

	const SIZE_T requestSize = std::max<SIZE_T>(1, dwBytes);
	const SIZE_T oldSize = wibo::heap::guestSize(lpMem);
	if (inplaceOnly || requestSize <= oldSize) {
		if (requestSize > oldSize) {
			VERBOSE_LOG("-> NULL (cannot grow in place)\n");
			setLastError(ERROR_NOT_ENOUGH_MEMORY);
			return nullptr;
		}
		VERBOSE_LOG("-> %p (in-place)\n", lpMem);
		return lpMem;
	}

	void *ret = record->heap ? record->heap->reallocOnOwnerThread(lpMem, requestSize, zeroMemory)
							 : wibo::heap::guestRealloc(lpMem, requestSize, zeroMemory);
	if (isExecutableHeap(record)) {
		tryMarkExecutable(ret);
	}
	VERBOSE_LOG("-> %p\n", ret);
	return ret;
}

SIZE_T WINAPI HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("HeapSize(%p, 0x%x, %p)\n", hHeap, dwFlags, lpMem);
	(void)dwFlags;
	HeapObject *record = accessibleHeap(hHeap);
	if (!record) {
		VERBOSE_LOG("-> ERROR_INVALID_HANDLE\n");
		setLastError(ERROR_INVALID_HANDLE);
		return static_cast<SIZE_T>(-1);
	}
	if (!lpMem) {
		VERBOSE_LOG("-> ERROR_INVALID_PARAMETER\n");
		setLastError(ERROR_INVALID_PARAMETER);
		return static_cast<SIZE_T>(-1);
	}
	return static_cast<SIZE_T>(wibo::heap::guestSize(lpMem));
}

BOOL WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("HeapFree(%p, 0x%x, %p)\n", hHeap, dwFlags, lpMem);
	(void)dwFlags;
	if (lpMem == nullptr) {
		return TRUE;
	}
	HeapObject *record = accessibleHeap(hHeap);
	if (!record) {
		VERBOSE_LOG("-> ERROR_INVALID_HANDLE\n");
		setLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	bool ret = record->heap ? record->heap->free(lpMem) : wibo::heap::guestFree(lpMem);
	if (!ret) {
		VERBOSE_LOG("-> ERROR_INVALID_PARAMETER (not owned)\n");
		setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	VERBOSE_LOG("-> SUCCESS\n");
	return TRUE;
}

BOOL WINAPI HeapValidate(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("STUB: HeapValidate(0x%x, 0x%x, %p)\n", static_cast<unsigned int>(hHeap), dwFlags, lpMem);
	(void)dwFlags;
	(void)lpMem;
	auto record = wibo::handles().getAs<HeapObject>(hHeap);
	return record && record->canAccess();
}

} // namespace kernel32
