#include "test_assert.h"

#include <windows.h>

int main(void) {
	char narrow[8];
	WCHAR wide[8];

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, NULL, -1, narrow, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, L"x", 0, narrow, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, WideCharToMultiByte(CP_ACP, 0, L"x", -1, NULL, sizeof(narrow), NULL, NULL));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	BOOL usedDefault = TRUE;
	TEST_CHECK_EQ(2, WideCharToMultiByte(CP_ACP, 0, L"x", -1, NULL, 0, NULL, &usedDefault));
	TEST_CHECK_EQ(FALSE, usedDefault);

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, NULL, -1, wide, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, "x", 0, wide, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	SetLastError(0);
	TEST_CHECK_EQ(0, MultiByteToWideChar(CP_ACP, 0, "x", -1, NULL, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());

	TEST_CHECK_EQ(5, MultiByteToWideChar(1252, 0, "a\x80\x99\xAE", -1, wide, sizeof(wide) / sizeof(wide[0])));
	TEST_CHECK_EQ('a', wide[0]);
	TEST_CHECK_EQ(0x20AC, wide[1]);
	TEST_CHECK_EQ(0x2122, wide[2]);
	TEST_CHECK_EQ(0xAE, wide[3]);
	TEST_CHECK_EQ(0, wide[4]);

	return 0;
}
