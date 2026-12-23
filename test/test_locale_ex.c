#include "test_assert.h"

#include <windows.h>

struct locale_list {
	int calls;
	int found_en_us;
	BOOL keep_going;
};

static BOOL CALLBACK record_locale(LPWSTR name, DWORD flags, LPARAM lparam) {
	struct locale_list *list = (struct locale_list *)lparam;
	list->calls++;
	if (wcscmp(name, L"en-US") == 0) {
		list->found_en_us = 1;
		TEST_CHECK_EQ(LOCALE_WINDOWS | LOCALE_SPECIFICDATA, flags);
	}
	return list->keep_going;
}

static void test_enumsystemlocalesex(void) {
	const DWORD listing_en_us[] = {LOCALE_ALL, LOCALE_WINDOWS, LOCALE_SPECIFICDATA};
	for (int i = 0; i < 3; i++) {
		struct locale_list all = {0, 0, TRUE};
		TEST_CHECK(EnumSystemLocalesEx(record_locale, listing_en_us[i], (LPARAM)&all, NULL));
		TEST_CHECK(all.found_en_us);
	}

	struct locale_list sorts = {0, 0, TRUE};
	TEST_CHECK(EnumSystemLocalesEx(record_locale, LOCALE_ALTERNATE_SORTS, (LPARAM)&sorts, NULL));
	TEST_CHECK(!sorts.found_en_us);

	struct locale_list stopped = {0, 0, FALSE};
	TEST_CHECK(EnumSystemLocalesEx(record_locale, LOCALE_ALL, (LPARAM)&stopped, NULL));
	TEST_CHECK_EQ(1, stopped.calls);

	struct locale_list refused = {0, 0, TRUE};
	SetLastError(ERROR_SUCCESS);
	TEST_CHECK(!EnumSystemLocalesEx(record_locale, LOCALE_ALL, (LPARAM)&refused, &refused));
	TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());
	TEST_CHECK_EQ(0, refused.calls);
}

int main(void) {
	TEST_CHECK(IsValidLocaleName(L"en-US"));

	WCHAR upper[16] = {0};
	int length = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"abc", 4, upper, 16, NULL, NULL, 0);
	TEST_CHECK_EQ(4, length);
	TEST_CHECK(wcscmp(upper, L"ABC") == 0);

	TEST_CHECK_EQ(4, LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"abc", 4, NULL, 0, NULL, NULL, 0));

	TEST_CHECK_EQ(CSTR_EQUAL, CompareStringEx(L"en-US", 0, L"abc", -1, L"abc", -1, NULL, NULL, 0));
	TEST_CHECK_EQ(CSTR_LESS_THAN, CompareStringEx(L"en-US", 0, L"abc", -1, L"abd", -1, NULL, NULL, 0));
	TEST_CHECK_EQ(CSTR_GREATER_THAN, CompareStringEx(L"en-US", 0, L"abd", -1, L"abc", -1, NULL, NULL, 0));
	TEST_CHECK_EQ(CSTR_EQUAL, CompareStringEx(L"en-US", NORM_IGNORECASE, L"ABC", -1, L"abc", -1, NULL, NULL, 0));
	test_enumsystemlocalesex();
	return 0;
}
