#include "test_assert.h"

#include <windows.h>

int main(void) {
	HANDLE file = CreateFileA("test_getfilesizeex.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
							  FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
	TEST_CHECK(file != INVALID_HANDLE_VALUE);

	LARGE_INTEGER size = {.QuadPart = -1};
	TEST_CHECK(GetFileSizeEx(file, &size));
	TEST_CHECK_EQ(0, size.QuadPart);

	// Larger than 4 GiB, so the size needs the high 32 bits
	LARGE_INTEGER end = {.QuadPart = 0x100000001LL};
	TEST_CHECK(SetFilePointerEx(file, end, NULL, FILE_BEGIN));
	TEST_CHECK(SetEndOfFile(file));
	TEST_CHECK(GetFileSizeEx(file, &size));
	TEST_CHECK_EQ(end.QuadPart, size.QuadPart);
	TEST_CHECK(CloseHandle(file));

	TEST_CHECK(!GetFileSizeEx(INVALID_HANDLE_VALUE, &size));
	TEST_CHECK_EQ(ERROR_INVALID_HANDLE, GetLastError());
	return 0;
}
