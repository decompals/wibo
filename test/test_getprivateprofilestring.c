#include "test_assert.h"

#include <string.h>
#include <windows.h>

static const char kIni[] = ".\\test_getprivateprofilestring.ini";

static void write_ini(const char *text) {
	HANDLE file = CreateFileA(kIni, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	TEST_CHECK(file != INVALID_HANDLE_VALUE);
	DWORD written = 0;
	TEST_CHECK(WriteFile(file, text, (DWORD)strlen(text), &written, NULL));
	CloseHandle(file);
}

int main(void) {
	char buf[64];
	write_ini("; comment\r\n[Paths]\r\nInclude = C:\\BC5\\INCLUDE  \r\nquoted=\"a b\"\r\n \t\r\n[Other]\r\nx=1\r\n");

	DWORD n = GetPrivateProfileStringA("paths", "INCLUDE", "dflt", buf, sizeof(buf), kIni);
	TEST_CHECK_EQ(14u, n);
	TEST_CHECK_STR_EQ("C:\\BC5\\INCLUDE", buf);

	n = GetPrivateProfileStringA("Paths", "quoted", "", buf, sizeof(buf), kIni);
	TEST_CHECK_STR_EQ("a b", buf);
	TEST_CHECK_EQ(3u, n);

	n = GetPrivateProfileStringA("Paths", "missing", "dflt  ", buf, sizeof(buf), kIni);
	TEST_CHECK_STR_EQ("dflt", buf);
	TEST_CHECK_EQ(4u, n);

	n = GetPrivateProfileStringA("Paths", "missing", NULL, buf, sizeof(buf), kIni);
	TEST_CHECK_EQ(0u, n);
	TEST_CHECK_STR_EQ("", buf);

	n = GetPrivateProfileStringA("Paths", "Include", "", buf, 5, kIni);
	TEST_CHECK_EQ(4u, n);
	TEST_CHECK_STR_EQ("C:\\B", buf);

	n = GetPrivateProfileStringA("x", "y", "fallback", buf, sizeof(buf), ".\\no_such_file.ini");
	TEST_CHECK_EQ(8u, n);
	TEST_CHECK_STR_EQ("fallback", buf);

	n = GetPrivateProfileStringA(NULL, NULL, "", buf, sizeof(buf), kIni);
	TEST_CHECK_EQ(12u, n);
	TEST_CHECK(memcmp(buf, "Paths\0Other\0\0", 13) == 0);

	n = GetPrivateProfileStringA("Paths", NULL, "", buf, sizeof(buf), kIni);
	TEST_CHECK_EQ(15u, n);
	TEST_CHECK(memcmp(buf, "Include\0quoted\0\0", 16) == 0);

	DeleteFileA(kIni);
	return 0;
}
