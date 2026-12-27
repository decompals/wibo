#include "test_assert.h"
#include <windows.h>

#define WAITERS 3
#define ROUNDS 100000

typedef BOOL(WINAPI *WaitOnAddressFn)(volatile VOID *, PVOID, SIZE_T, DWORD);
typedef VOID(WINAPI *WakeByAddressAllFn)(PVOID);
static WaitOnAddressFn wait_on_address;
static WakeByAddressAllFn wake_all;
static volatile LONG turn;
static volatile LONG seen;

// Wait for each turn. One thread can still be leaving the last wait while another starts the next.
static DWORD WINAPI follow_turns(LPVOID param) {
	(void)param;
	for (LONG last = 0; last < ROUNDS; ++last) {
		while (turn == last) {
			wait_on_address(&turn, &last, sizeof(last), INFINITE);
		}
		InterlockedIncrement(&seen);
	}
	return 0;
}

int main(void) {
	HMODULE mod = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
	TEST_CHECK(mod != NULL);
	wait_on_address = (WaitOnAddressFn)(void *)GetProcAddress(mod, "WaitOnAddress");
	wake_all = (WakeByAddressAllFn)(void *)GetProcAddress(mod, "WakeByAddressAll");
	TEST_CHECK(wait_on_address != NULL && wake_all != NULL);
	HANDLE threads[WAITERS];
	for (int i = 0; i < WAITERS; ++i) {
		threads[i] = CreateThread(NULL, 0, follow_turns, NULL, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (LONG round = 0; round < ROUNDS; ++round) {
		InterlockedIncrement(&turn);
		wake_all((PVOID)&turn);
		DWORD start = GetTickCount();
		while (seen < WAITERS * (round + 1)) {
			TEST_CHECK_MSG(GetTickCount() - start < 5000, "a waiter wasn't woken in round %ld", round);
			Sleep(0);
		}
	}
	for (int i = 0; i < WAITERS; ++i) {
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(threads[i], 5000));
		TEST_CHECK(CloseHandle(threads[i]));
	}
	return EXIT_SUCCESS;
}
