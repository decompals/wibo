#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "test_assert.h"

// A DLL copied into an already-searched directory must be found by the next lookup.
int main(void) {
    static char buf[1 << 20];
    char src[MAX_PATH], dst[MAX_PATH];
    DWORD read = 0, written = 0;

    DWORD len = GetModuleFileNameA(NULL, src, MAX_PATH);
    TEST_CHECK(len > 0 && len < MAX_PATH);
    char *slash = strrchr(src, '\\');
    TEST_CHECK(slash != NULL);
    slash[1] = '\0';
    strcpy(dst, src);
    strcat(src, "external_exports.dll");
    strcat(dst, "late_exports.dll");

    DeleteFileA(dst); // left over from an aborted run
    TEST_CHECK(LoadLibraryA("LATE_EXPORTS") == NULL);

    HANDLE in = CreateFileA(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    TEST_CHECK(in != INVALID_HANDLE_VALUE);
    HANDLE out = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    TEST_CHECK(out != INVALID_HANDLE_VALUE);
    TEST_CHECK(ReadFile(in, buf, sizeof(buf), &read, NULL));
    TEST_CHECK(read > 0 && read < sizeof(buf));
    TEST_CHECK(WriteFile(out, buf, read, &written, NULL));
    TEST_CHECK_EQ(read, written);
    CloseHandle(in);
    CloseHandle(out);

    HMODULE mod = LoadLibraryA("LATE_EXPORTS");
    TEST_CHECK_MSG(mod != NULL, "LoadLibraryA failed: %lu", (unsigned long)GetLastError());
    TEST_CHECK(GetProcAddress(mod, "add_numbers@8") != NULL);
    TEST_CHECK(FreeLibrary(mod));
    TEST_CHECK(DeleteFileA(dst));
    return 0;
}
