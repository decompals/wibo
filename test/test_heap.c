#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "test_assert.h"

const SIZE_T LARGE_BLOCK_SIZE = 64ULL * 1024ULL * 1024ULL; // 64 MiB
const SIZE_T SMALL_BLOCK_SIZE = 64ULL * 1024ULL;		   // 64 KiB

static void test_basics() {
	HANDLE processHeap = GetProcessHeap();
	TEST_CHECK(processHeap != NULL);

	uint8_t *block = (uint8_t *)HeapAlloc(processHeap, HEAP_ZERO_MEMORY, 32);
	TEST_CHECK(block != NULL);
	for (size_t i = 0; i < 32; i++) {
		TEST_CHECK(block[i] == 0);
	}

	SIZE_T blockSize = HeapSize(processHeap, 0, block);
	TEST_CHECK(blockSize >= 32);

	memset(block, 0xAA, 16);
	uint8_t *grown = (uint8_t *)HeapReAlloc(processHeap, HEAP_ZERO_MEMORY, block, 64);
	TEST_CHECK(grown != NULL);
	for (size_t i = 0; i < 16; i++) {
		TEST_CHECK(grown[i] == 0xAA);
	}
	for (size_t i = 16; i < 64; i++) {
		TEST_CHECK(grown[i] == 0);
	}

	SetLastError(0);
	void *inPlace = HeapReAlloc(processHeap, HEAP_REALLOC_IN_PLACE_ONLY, grown, 2048);
	TEST_CHECK(inPlace == NULL);
	TEST_CHECK_EQ(ERROR_NOT_ENOUGH_MEMORY, GetLastError());

	TEST_CHECK(HeapFree(processHeap, 0, grown));

	HANDLE privateHeap = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
	TEST_CHECK(privateHeap != NULL);

	void *privateBlock = HeapAlloc(privateHeap, 0, 8);
	TEST_CHECK(privateBlock != NULL);

	SetLastError(0);
	// Disabled temporarily; no good way to detect individual heap allocations
	// in mimalloc currently. See https://github.com/microsoft/mimalloc/issues/298
#if 0
    TEST_CHECK(!HeapFree(processHeap, 0, privateBlock));
    TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());
#endif

	TEST_CHECK(HeapFree(privateHeap, 0, privateBlock));
	TEST_CHECK(HeapDestroy(privateHeap));

	SetLastError(0);
	TEST_CHECK(!HeapDestroy(processHeap));
	TEST_CHECK_EQ(ERROR_INVALID_HANDLE, GetLastError());
}

static void test_large_alloc() {
	HANDLE heap = HeapCreate(0, 0, 0);
	TEST_CHECK(heap != NULL);

	// Test allocating a large block
	void *largeBlock = HeapAlloc(heap, 0, LARGE_BLOCK_SIZE);
	*(uint32_t *)largeBlock = 0x12345678;
	TEST_CHECK(largeBlock != NULL);
	SIZE_T blockSize = HeapSize(heap, 0, largeBlock);
	TEST_CHECK(blockSize >= LARGE_BLOCK_SIZE);

	// Test reallocating a large block to a smaller size
	void *smallBlock = HeapReAlloc(heap, 0, largeBlock, SMALL_BLOCK_SIZE);
	TEST_CHECK(smallBlock != NULL);
	TEST_CHECK(*(uint32_t *)smallBlock == 0x12345678);
	blockSize = HeapSize(heap, 0, smallBlock);
	TEST_CHECK(blockSize >= SMALL_BLOCK_SIZE);

	// Test reallocating a small block to a larger size
	largeBlock = HeapReAlloc(heap, 0, smallBlock, LARGE_BLOCK_SIZE);
	TEST_CHECK(largeBlock != NULL);
	TEST_CHECK(*(uint32_t *)largeBlock == 0x12345678);
	TEST_CHECK(HeapFree(heap, 0, largeBlock));

	TEST_CHECK(HeapDestroy(heap));
}

static void test_heap_expansion() {
	HANDLE heap = HeapCreate(0, 0, 0);
	TEST_CHECK(heap != NULL);

	// Test allocating a total of 768 MiB
	const SIZE_T TOTAL_SIZE = 768ULL * 1024ULL * 1024ULL;
	for (int i = 0; i < (int)(TOTAL_SIZE / SMALL_BLOCK_SIZE); i++) {
		void *block = HeapAlloc(heap, 0, SMALL_BLOCK_SIZE);
		TEST_CHECK(block != NULL);
	}

	TEST_CHECK(HeapDestroy(heap));
}

static BOOL isRunningUnderWine(void) {
	HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
	return hNtdll != NULL && GetProcAddress(hNtdll, "wine_get_version") != NULL;
}

// HeapAlloc and HeapFree remember the last heap a thread used. Switching between heaps, destroying one, and two threads
// sharing the process heap must all behave as without that.
static void test_switching_heaps() {
	HANDLE a = HeapCreate(0, 0, 0);
	HANDLE b = HeapCreate(0, 0, 0);
	TEST_CHECK(a != NULL && b != NULL);
	for (int i = 0; i < 1000; i++) {
		void *pa = HeapAlloc(a, 0, 24);
		void *pb = HeapAlloc(b, 0, 40);
		TEST_CHECK(pa != NULL && pb != NULL);
		TEST_CHECK(HeapFree(a, 0, pa));
		TEST_CHECK(HeapFree(b, 0, pb));
	}
	TEST_CHECK(HeapDestroy(b));
	TEST_CHECK(HeapAlloc(a, 0, 8) != NULL);
	TEST_CHECK(HeapDestroy(a));
}

static void test_destroyed_heap() {
	HANDLE heap = HeapCreate(0, 0, 0);
	TEST_CHECK(heap != NULL);
	void *block = HeapAlloc(heap, 0, 16);
	TEST_CHECK(block != NULL);
	TEST_CHECK(HeapFree(heap, 0, block));
	TEST_CHECK(HeapDestroy(heap));

	// Not valid on Windows, where it faults; wibo refuses it, and must go on refusing it once it has used the heap.
	SetLastError(0);
	TEST_CHECK(HeapAlloc(heap, 0, 16) == NULL);
	TEST_CHECK_EQ(ERROR_INVALID_HANDLE, GetLastError());
}

static DWORD WINAPI churnProcessHeap(LPVOID param) {
	volatile LONG *failures = (volatile LONG *)param;
	HANDLE heap = GetProcessHeap();
	void *keep[16] = {0};
	for (int i = 0; i < 200000; i++) {
		int slot = i & 15;
		if (keep[slot] && !HeapFree(heap, 0, keep[slot])) {
			InterlockedIncrement(failures);
		}
		keep[slot] = HeapAlloc(heap, 0, 16 + (i % 100));
		if (!keep[slot]) {
			InterlockedIncrement(failures);
		}
	}
	for (int i = 0; i < 16; i++) {
		if (keep[i]) {
			HeapFree(heap, 0, keep[i]);
		}
	}
	return 0;
}

static DWORD WINAPI allocFromAnotherThread(LPVOID param) {
	return HeapAlloc((HANDLE)param, 0, 16) == NULL && GetLastError() == ERROR_INVALID_HANDLE;
}

// A private heap is a mimalloc heap, which only its own thread may use; wibo refuses other threads (Windows allows
// them). The creating thread has used it first, so a cached owner check would show here.
static void test_private_heap_refuses_other_threads() {
	HANDLE heap = HeapCreate(0, 0, 0);
	TEST_CHECK(heap != NULL);
	void *block = HeapAlloc(heap, 0, 16);
	TEST_CHECK(block != NULL);
	HANDLE thread = CreateThread(NULL, 0, allocFromAnotherThread, heap, 0, NULL);
	TEST_CHECK(thread != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
	DWORD refused = 0;
	TEST_CHECK(GetExitCodeThread(thread, &refused));
	TEST_CHECK_EQ(1, refused);
	TEST_CHECK(CloseHandle(thread));
	TEST_CHECK(HeapFree(heap, 0, block));
	TEST_CHECK(HeapDestroy(heap));
}

static void test_process_heap_from_two_threads() {
	LONG failures = 0;
	HANDLE thread = CreateThread(NULL, 0, churnProcessHeap, (LPVOID)&failures, 0, NULL);
	TEST_CHECK(thread != NULL);
	churnProcessHeap((LPVOID)&failures);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
	TEST_CHECK(CloseHandle(thread));
	TEST_CHECK_EQ(0, failures);
}

// HeapAlloc and HeapReAlloc return 8-byte aligned blocks on 32-bit Windows, at every size. Several blocks of each
// small size are held at once, so blocks laid out back to back in one size class are checked too.
static void test_alignment_on_heap(HANDLE heap) {
	enum { kCount = 8 };
	void *blocks[kCount];
	for (SIZE_T size = 1; size <= 64; ++size) {
		for (int i = 0; i < kCount; ++i) {
			blocks[i] = HeapAlloc(heap, 0, size);
			TEST_CHECK(blocks[i] != NULL);
			TEST_CHECK(((uintptr_t)blocks[i] & 7) == 0);
		}
		for (int i = 0; i < kCount; ++i) {
			void *grown = HeapReAlloc(heap, 0, blocks[i], size * 3 + 1);
			TEST_CHECK(grown != NULL);
			TEST_CHECK(((uintptr_t)grown & 7) == 0);
			blocks[i] = grown;
		}
		for (int i = 0; i < kCount; ++i) {
			TEST_CHECK(HeapFree(heap, 0, blocks[i]));
		}
	}
	static const SIZE_T kLargeSizes[] = {1000, 1025, 2000, 4097, 70001};
	for (size_t i = 0; i < sizeof(kLargeSizes) / sizeof(kLargeSizes[0]); ++i) {
		void *block = HeapAlloc(heap, HEAP_ZERO_MEMORY, kLargeSizes[i]);
		TEST_CHECK(block != NULL);
		TEST_CHECK(((uintptr_t)block & 7) == 0);
		TEST_CHECK(HeapFree(heap, 0, block));
	}
}

static void test_alignment() {
	test_alignment_on_heap(GetProcessHeap());
	HANDLE privateHeap = HeapCreate(0, 0, 0);
	TEST_CHECK(privateHeap != NULL);
	test_alignment_on_heap(privateHeap);
	TEST_CHECK(HeapDestroy(privateHeap));
}

int main(void) {
	test_switching_heaps();
	if (!isRunningUnderWine()) {
		test_destroyed_heap(); // wibo's own behavior; it faults on Windows
	}
	test_process_heap_from_two_threads();
	if (!isRunningUnderWine()) {
		test_private_heap_refuses_other_threads(); // wibo's own behavior; Windows allows it
	}
	test_basics();
	test_large_alloc();
	test_heap_expansion();
	test_alignment();
	return EXIT_SUCCESS;
}
