#include <stdint.h>
#include <windows.h>
#include <winternl.h>

#include "test_assert.h"

static uint64_t filetime_ticks(FILETIME time) { return ((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime; }

int main(void) {
	const uint64_t expected = 116444736000000000ULL + 1071482016ULL * 10000000;
	SYSTEMTIME time;
	FILETIME filetime;

	GetSystemTime(&time);
	TEST_CHECK(SystemTimeToFileTime(&time, &filetime));
	TEST_CHECK_U64_EQ(expected, filetime_ticks(filetime));

	GetLocalTime(&time);
	TEST_CHECK(SystemTimeToFileTime(&time, &filetime));
	TEST_CHECK_U64_EQ(expected, filetime_ticks(filetime));

	GetSystemTimeAsFileTime(&filetime);
	TEST_CHECK_U64_EQ(expected, filetime_ticks(filetime));

	LARGE_INTEGER nt_time;
	TEST_CHECK_EQ(0, NtQuerySystemTime(&nt_time));
	TEST_CHECK_U64_EQ(expected, nt_time.QuadPart);

	DWORD ticks = GetTickCount();
	Sleep(50);
	TEST_CHECK(GetTickCount() - ticks > 0);
	GetSystemTimeAsFileTime(&filetime);
	TEST_CHECK_U64_EQ(expected, filetime_ticks(filetime));
	return 0;
}
