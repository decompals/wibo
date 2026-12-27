#include "test_assert.h"

#include <windows.h>

#define WAITS 20000
#define SINGLE_WAITS 1000
#define SHARED_SETS 5000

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

// The first wait uses up the event, so the second should time out even if SetEvent is still running.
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

static HANDLE g_stop_or_shared[2];
static volatile LONG g_taken;

static DWORD WINAPI take_shared(LPVOID param) {
	(void)param;
	while (WaitForMultipleObjects(2, g_stop_or_shared, FALSE, 10000) == WAIT_OBJECT_0 + 1) {
		InterlockedIncrement(&g_taken);
	}
	return 0;
}

// Two threads wait on the same auto-reset event. Each SetEvent should wake only one of them.
static void test_one_wait_per_set(void) {
	HANDLE threads[2];
	g_stop_or_shared[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
	g_stop_or_shared[1] = CreateEventA(NULL, FALSE, FALSE, NULL);
	TEST_CHECK(g_stop_or_shared[0] != NULL && g_stop_or_shared[1] != NULL);
	for (int i = 0; i < 2; i++) {
		threads[i] = CreateThread(NULL, 0, take_shared, NULL, 0, NULL);
		TEST_CHECK(threads[i] != NULL);
	}
	for (LONG n = 1; n <= SHARED_SETS; n++) {
		TEST_CHECK(SetEvent(g_stop_or_shared[1]));
		DWORD start = GetTickCount();
		while (g_taken < n) {
			TEST_CHECK_MSG(GetTickCount() - start < 10000, "nobody took set %ld", n);
			Sleep(0);
		}
		TEST_CHECK_EQ(n, g_taken);
	}
	TEST_CHECK(SetEvent(g_stop_or_shared[0]));
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(2, threads, TRUE, 10000));
	TEST_CHECK_EQ(SHARED_SETS, g_taken);
}

static DWORD WINAPI wait_for_both(LPVOID events) { return WaitForMultipleObjects(2, (HANDLE *)events, TRUE, 10000); }

// Waiting for all means they're all signaled at the same time, not one after another.
static void test_wait_all_at_once(void) {
	HANDLE events[2] = {CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL)};
	TEST_CHECK(events[0] != NULL && events[1] != NULL);
	HANDLE thread = CreateThread(NULL, 0, wait_for_both, events, 0, NULL);
	TEST_CHECK(thread != NULL);
	Sleep(50);
	TEST_CHECK(SetEvent(events[0]));
	TEST_CHECK(ResetEvent(events[0]));
	TEST_CHECK(SetEvent(events[1]));
	TEST_CHECK_EQ(WAIT_TIMEOUT, WaitForSingleObject(thread, 100));
	TEST_CHECK(SetEvent(events[0]));
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, 10000));
	DWORD result = WAIT_FAILED;
	TEST_CHECK(GetExitCodeThread(thread, &result));
	TEST_CHECK_EQ(WAIT_OBJECT_0, result);
}

static DWORD WINAPI wait_single(LPVOID event) { return WaitForSingleObject(event, 2000); }

static DWORD WINAPI wait_multiple(LPVOID event) { return WaitForMultipleObjects(1, &event, FALSE, 2000); }

// SetEvent wakes waiting threads, even if the event is reset right away. We can't see when a thread starts waiting,
// so retry with longer delays. On broken code, 5 in a row got lucky 7 of 12 times, and 20 in a row 0 of 12.
static void test_set_then_reset(LPTHREAD_START_ROUTINE wait) {
	DWORD delay = 20;
	for (int in_a_row = 0; in_a_row < 20;) {
		HANDLE event = CreateEventA(NULL, TRUE, FALSE, NULL);
		TEST_CHECK(event != NULL);
		HANDLE thread = CreateThread(NULL, 0, wait, event, 0, NULL);
		TEST_CHECK(thread != NULL);
		Sleep(delay);
		TEST_CHECK(SetEvent(event));
		TEST_CHECK(ResetEvent(event));
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
		DWORD result = WAIT_FAILED;
		TEST_CHECK(GetExitCodeThread(thread, &result));
		if (result == WAIT_OBJECT_0) {
			in_a_row++;
		} else {
			in_a_row = 0;
			delay *= 2;
			TEST_CHECK_MSG(delay < 2000, "the wait keeps missing the event");
		}
		TEST_CHECK(CloseHandle(thread));
		TEST_CHECK(CloseHandle(event));
	}
}

static void test_semaphore_and_owned_mutex(void) {
	HANDLE semaphore = CreateSemaphoreA(NULL, 1, 1, NULL);
	TEST_CHECK(semaphore != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(1, &semaphore, FALSE, 0));
	TEST_CHECK_EQ(WAIT_TIMEOUT, WaitForMultipleObjects(1, &semaphore, FALSE, 0));

	HANDLE mutex = CreateMutexA(NULL, TRUE, NULL);
	TEST_CHECK(mutex != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(1, &mutex, FALSE, 0));
	TEST_CHECK(ReleaseMutex(mutex));
	TEST_CHECK(ReleaseMutex(mutex));
	TEST_CHECK(!ReleaseMutex(mutex));
}

int main(void) {
	test_waits_in_a_row();
	test_event_used_up();
	test_one_wait_per_set();
	test_wait_all_at_once();
	test_set_then_reset(wait_single);
	test_set_then_reset(wait_multiple);
	test_semaphore_and_owned_mutex();
	return 0;
}
