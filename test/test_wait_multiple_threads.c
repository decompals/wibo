#include "test_assert.h"

#include <windows.h>

#define WAITS 20000
#define SINGLE_WAITS 1000

static HANDLE g_go[2];
static HANDLE g_done[2];

static DWORD WINAPI answer(LPVOID param) {
	int i = (int)(INT_PTR)param;
	for (int n = 0; n < WAITS; n++) {
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(g_go[i], 10000));
		TEST_CHECK(SetEvent(g_done[i]));
	}
	return 0;
}

// Each wait starts as soon as the one before ends, while the thread that ended it may still be inside SetEvent.
static void test_waits_in_a_row(void) {
	HANDLE threads[2];
	for (int i = 0; i < 2; i++) {
		g_go[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
		g_done[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
		TEST_CHECK(g_go[i] != NULL && g_done[i] != NULL);
		threads[i] = CreateThread(NULL, 0, answer, (LPVOID)(INT_PTR)i, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (int n = 0; n < WAITS; n++) {
		TEST_CHECK(SetEvent(g_go[0]) && SetEvent(g_go[1]));
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(2, g_done, TRUE, 10000));
	}
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(2, threads, TRUE, 10000));
}

static volatile LONG g_sets;

static DWORD WINAPI set_when_told(LPVOID param) {
	(void)param;
	for (int n = 0; n < SINGLE_WAITS; n++) {
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(g_go[0], 10000));
		InterlockedIncrement(&g_sets);
		TEST_CHECK(SetEvent(g_done[0]));
	}
	return 0;
}

// The first wait uses up the event while SetEvent is still running, so nothing is left to end the second.
static void test_event_used_up(void) {
	HANDLE thread = CreateThread(NULL, 0, set_when_told, NULL, 0, NULL);
	TEST_CHECK(thread != NULL);
	for (int n = 1; n <= SINGLE_WAITS; n++) {
		TEST_CHECK(SetEvent(g_go[0]));
		while (g_sets < n) {
			Sleep(0);
		}
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(1, g_done, FALSE, 10000));
		TEST_CHECK_EQ(WAIT_TIMEOUT, WaitForMultipleObjects(1, g_done, FALSE, 1));
	}
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, 10000));
	TEST_CHECK(CloseHandle(thread));
}

int main(void) {
	test_waits_in_a_row();
	test_event_used_up();
	return 0;
}
