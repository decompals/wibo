#include "test_assert.h"

#include <windows.h>

static void check_string(HMODULE module) {
	char text[64];
	TEST_CHECK_EQ(19, LoadStringA(module, 100, text, sizeof(text)));
	TEST_CHECK_STR_EQ("Resource string 100", text);
}

// resource_only.dll has no code, just resources.
static void test_resources(DWORD flags) {
	HMODULE a = LoadLibraryExA("resource_only.dll", NULL, flags);
	TEST_CHECK_MSG(a != NULL, "flags %lx: error %lu", flags, GetLastError());
	HMODULE w = LoadLibraryExW(L"resource_only.dll", NULL, flags);
	TEST_CHECK_MSG(w != NULL, "flags %lx: error %lu", flags, GetLastError());
	TEST_CHECK(a != w);

	check_string(a);
	TEST_CHECK(FreeLibrary(a));
	check_string(w);
	TEST_CHECK(FreeLibrary(w));
}

// dll_attach_failure.dll's DllMain always fails, so this only works if we don't call it.
static void test_no_dll_main(void) {
	HMODULE data = LoadLibraryExA("dll_attach_failure.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
	TEST_CHECK(data != NULL);
	TEST_CHECK(LoadLibraryA("dll_attach_failure.dll") == NULL);
	TEST_CHECK(FreeLibrary(data));
}

static void test_loaded_as_code_first(void) {
	HMODULE code = LoadLibraryA("external_exports.dll");
	TEST_CHECK(code != NULL);
	TEST_CHECK(LoadLibraryExA("external_exports.dll", NULL, LOAD_LIBRARY_AS_DATAFILE) == code);
	TEST_CHECK(FreeLibrary(code));
	TEST_CHECK(GetModuleHandleA("external_exports.dll") == code);
	TEST_CHECK(FreeLibrary(code));
	TEST_CHECK(GetModuleHandleA("external_exports.dll") == NULL);
}

// fixed_address.dll can't be relocated, so the data copy has to stay out of its way.
static void test_loaded_as_data_first(void) {
	HMODULE data = LoadLibraryExA("fixed_address.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
	TEST_CHECK(data != NULL);
	HMODULE code = LoadLibraryA("fixed_address.dll");
	TEST_CHECK_MSG(code != NULL, "error %lu", GetLastError());
	TEST_CHECK(code != data);
	TEST_CHECK(FreeLibrary(code));
	TEST_CHECK(FreeLibrary(data));
}

int main(void) {
	test_resources(LOAD_LIBRARY_AS_DATAFILE);
	test_resources(LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE);
	test_resources(LOAD_LIBRARY_AS_IMAGE_RESOURCE);
	test_resources(LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
	test_no_dll_main();
	test_loaded_as_code_first();
	test_loaded_as_data_first();

	TEST_CHECK(LoadLibraryExA("no_such_file.dll", NULL, LOAD_LIBRARY_AS_DATAFILE) == NULL);
	TEST_CHECK(LoadLibraryExA("test_load_as_data.c", NULL, LOAD_LIBRARY_AS_DATAFILE) == NULL);
	return 0;
}
