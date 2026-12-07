#include <windows.h>

#include "test_assert.h"

// A thread that is not impersonating has no token of its own.
int main(void) {
	HANDLE token = NULL;
	SetLastError(0);
	TEST_CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &token));
	TEST_CHECK_EQ(ERROR_NO_TOKEN, GetLastError());
	SetLastError(0);
	TEST_CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token));
	TEST_CHECK_EQ(ERROR_NO_TOKEN, GetLastError());
	return EXIT_SUCCESS;
}
