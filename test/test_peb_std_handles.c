#include "test_assert.h"

#include <windows.h>
#include <winternl.h>

int main(void) {
	// Reserved2[2] to [4] are StandardInput, StandardOutput and StandardError
	PVOID *handles = &NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters->Reserved2[2];
	TEST_CHECK(handles[2] != NULL);
	TEST_CHECK(handles[0] == GetStdHandle(STD_INPUT_HANDLE));
	TEST_CHECK(handles[1] == GetStdHandle(STD_OUTPUT_HANDLE));
	TEST_CHECK(handles[2] == GetStdHandle(STD_ERROR_HANDLE));

	HANDLE original = handles[1];
	TEST_CHECK(SetStdHandle(STD_OUTPUT_HANDLE, handles[2]));
	TEST_CHECK(handles[1] == handles[2]);

	handles[1] = original;
	TEST_CHECK(GetStdHandle(STD_OUTPUT_HANDLE) == original);
	return 0;
}
