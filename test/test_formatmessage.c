#include "test_assert.h"

#include <windows.h>

#include <stdarg.h>
#include <wchar.h>

static WCHAR buffer[128];

static DWORD format(DWORD flags, const WCHAR *message, ...) {
	va_list args;
	va_start(args, message);
	DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | flags, message, 0, 0, buffer, 128, &args);
	va_end(args);
	return length;
}

#define CHECK_FORMAT(expected, ...)                                                                                    \
	do {                                                                                                               \
		TEST_CHECK_EQ(wcslen(expected), format(__VA_ARGS__));                                                          \
		TEST_CHECK_MSG(wcscmp(expected, buffer) == 0, "Expected \"%ls\", got \"%ls\"", expected, buffer);              \
	} while (0)

int main(void) {
	CHECK_FORMAT(L"a.rc(12) : error", 0, L"%1(%2!u!) : error", L"a.rc", 12);
	CHECK_FORMAT(L"b a b", 0, L"%2 %1 %2", L"a", L"b");
	CHECK_FORMAT(L"5(0x1F) x", 0, L"%1!d!(0x%2!X!) %3!c!", 5, 0x1F, 'x');
	CHECK_FORMAT(L"[0005] [-5   ] [   ab] [ab   ]", 0, L"[%1!04d!] [%2!-5d!] [%3!5.2s!] [%4!-5s!]", 5, -5, L"abc", L"ab");
	CHECK_FORMAT(L"narrow wide", 0, L"%1!hs! %2!ls!", "narrow", L"wide");
	CHECK_FORMAT(L"10", 0, L"%10", 1, 2, 3, 4, 5, 6, 7, 8, 9, L"10");
	CHECK_FORMAT(L"#if 100% a\r\nb\tc", 0, L"%#if 100%% a%nb%tc%0 ignored");
	CHECK_FORMAT(L"a\r\nb\r\nc", 0, L"a\nb\r\nc");
	CHECK_FORMAT(L"%1 %2!u!", FORMAT_MESSAGE_IGNORE_INSERTS, L"%1 %2!u!");

	DWORD_PTR array[] = {(DWORD_PTR)L"one", 2};
	TEST_CHECK_EQ(5, FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, L"%1 %2!u!", 0, 0,
									buffer, 128, (va_list *)array));
	TEST_CHECK(wcscmp(L"one 2", buffer) == 0);

	TEST_CHECK_EQ(3, FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"abc", 0, 0, buffer, 4, NULL));
	SetLastError(0);
	TEST_CHECK_EQ(0, FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"abc", 0, 0, buffer, 3, NULL));
	TEST_CHECK_EQ(ERROR_INSUFFICIENT_BUFFER, GetLastError());
	SetLastError(0);
	TEST_CHECK_EQ(0, FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"%1", 0, 0, buffer, 128, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());
	return 0;
}
