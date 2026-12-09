#include "test_assert.h"

#include <windows.h>

int main(void) {
	// Borland's C runtime sizes its fd table from this return value.
	TEST_CHECK_EQ(40u, SetHandleCount(40));
	TEST_CHECK_EQ(0u, SetHandleCount(0));
	TEST_CHECK_EQ(512u, SetHandleCount(512));
	return 0;
}
