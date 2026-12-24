#include <stdio.h>
#include <string.h>
#include <windows.h>

#include "test_assert.h"

// Run from a directory entered through a symbolic link, with that path as argv[1]: the working directory keeps the
// name the shell gave it, as on Wine, rather than the link's target. Tools record it (in debug information, say).
static void hostToWindows(const char *host, char *out, size_t size) {
	snprintf(out, size, "Z:%s", host);
	for (char *p = out; *p; ++p) {
		if (*p == '/') {
			*p = '\\';
		}
	}
}

static void checkCurrentDirectory(const char *expected) {
	char cwd[MAX_PATH];
	TEST_CHECK(GetCurrentDirectoryA(MAX_PATH, cwd) > 0);
	TEST_CHECK_STR_EQ(expected, cwd);
}

int main(int argc, char **argv) {
	TEST_CHECK(argc == 2);
	char expected[MAX_PATH];
	hostToWindows(argv[1], expected, sizeof(expected));
	checkCurrentDirectory(expected);

	char full[MAX_PATH];
	char expectedFull[MAX_PATH + 16];
	TEST_CHECK(GetFullPathNameA("file.txt", MAX_PATH, full, NULL) > 0);
	snprintf(expectedFull, sizeof(expectedFull), "%s\\file.txt", expected);
	TEST_CHECK_STR_EQ(expectedFull, full);

	char sub[MAX_PATH + 32];
	snprintf(sub, sizeof(sub), "%s\\test_curdir_sub", expected);
	CreateDirectoryA("test_curdir_sub", NULL);
	TEST_CHECK(SetCurrentDirectoryA("test_curdir_sub"));
	checkCurrentDirectory(sub);
	TEST_CHECK(SetCurrentDirectoryA(".."));
	checkCurrentDirectory(expected);
	TEST_CHECK(RemoveDirectoryA("test_curdir_sub"));
	return EXIT_SUCCESS;
}
