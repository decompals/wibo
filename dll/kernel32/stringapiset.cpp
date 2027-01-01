#include "stringapiset.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "internal.h"
#include "strutil.h"

#include <cstring>
#include <cwctype>
#include <string>
#include <vector>

namespace {

// Windows-1252 differs from Latin-1 in 0x80-0x9F only
constexpr uint16_t kWindows1252[32] = {
	0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
	0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
	0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};

} // namespace

namespace kernel32 {

int WINAPI WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar,
							   LPSTR lpMultiByteStr, int cbMultiByte, LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("WideCharToMultiByte(%u, %u, %p, %d, %p, %d, %p, %p)\n", CodePage, dwFlags, lpWideCharStr, cchWideChar,
				lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);

	(void)CodePage;
	(void)dwFlags;
	(void)lpDefaultChar;

	if (!lpWideCharStr || cchWideChar == 0 || cchWideChar < -1 || cbMultiByte < 0 ||
		(cbMultiByte > 0 && !lpMultiByteStr)) {
		setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (lpUsedDefaultChar) {
		*lpUsedDefaultChar = FALSE;
	}
	if (cchWideChar == -1) {
		cchWideChar = static_cast<int>(wstrlen(lpWideCharStr)) + 1;
	}
	if (cbMultiByte == 0) {
		return cchWideChar;
	}
	if (cbMultiByte < cchWideChar) {
		setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}
	for (int i = 0; i < cchWideChar; i++) {
		lpMultiByteStr[i] = static_cast<char>(lpWideCharStr[i] & 0xFF);
	}

	if (wibo::debugEnabled) {
		std::string s(lpMultiByteStr, lpMultiByteStr + cchWideChar);
		VERBOSE_LOG("Converted string: [%s] (len %d)\n", s.c_str(), cchWideChar);
	}

	return cchWideChar;
}

int WINAPI MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCCH lpMultiByteStr, int cbMultiByte,
							   LPWSTR lpWideCharStr, int cchWideChar) {
	HOST_CONTEXT_GUARD();
	VERBOSE_LOG("MultiByteToWideChar(%u, %u, %d, %d)\n", CodePage, dwFlags, cbMultiByte, cchWideChar);

	(void)dwFlags;

	if (!lpMultiByteStr || cbMultiByte == 0 || cbMultiByte < -1 || cchWideChar < 0 ||
		(cchWideChar > 0 && !lpWideCharStr)) {
		setLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (cbMultiByte == -1) {
		cbMultiByte = static_cast<int>(strlen(lpMultiByteStr)) + 1;
	}

	if (cchWideChar == 0) {
		return cbMultiByte;
	}
	if (cchWideChar < cbMultiByte) {
		setLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}
	if (wibo::debugEnabled) {
		std::string s(lpMultiByteStr, lpMultiByteStr + cbMultiByte);
		VERBOSE_LOG("Converting string: [%s] (len %d)\n", s.c_str(), cbMultiByte);
	}

	for (int i = 0; i < cbMultiByte; i++) {
		const auto ch = static_cast<uint8_t>(lpMultiByteStr[i]);
		lpWideCharStr[i] = CodePage == 1252 && ch >= 0x80 && ch <= 0x9F ? kWindows1252[ch - 0x80] : ch;
	}
	return cbMultiByte;
}

BOOL WINAPI GetStringTypeW(DWORD dwInfoType, LPCWCH lpSrcStr, int cchSrc, LPWORD lpCharType) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetStringTypeW(%u, %p, %i, %p)\n", dwInfoType, lpSrcStr, cchSrc, lpCharType);

	assert(dwInfoType == 1); // CT_CTYPE1

	if (!lpSrcStr || !lpCharType) {
		setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	if (cchSrc < 0) {
		cchSrc = static_cast<int>(wstrlen(lpSrcStr));
	}

	for (int i = 0; i < cchSrc; i++) {
		wint_t c = lpSrcStr[i];
		bool upper = std::iswupper(c);
		bool lower = std::iswlower(c);
		bool alpha = std::iswalpha(c);
		bool digit = std::iswdigit(c);
		bool space = std::iswspace(c);
		bool blank = (c == L' ' || c == L'\t');
		bool hex = std::iswxdigit(c);
		bool cntrl = std::iswcntrl(c);
		bool punct = std::iswpunct(c);
		lpCharType[i] = (upper ? 1 : 0) | (lower ? 2 : 0) | (digit ? 4 : 0) | (space ? 8 : 0) | (punct ? 0x10 : 0) |
						(cntrl ? 0x20 : 0) | (blank ? 0x40 : 0) | (hex ? 0x80 : 0) | (alpha ? 0x100 : 0);
	}

	return TRUE;
}

BOOL WINAPI GetStringTypeA(LCID Locale, DWORD dwInfoType, LPCSTR lpSrcStr, int cchSrc, LPWORD lpCharType) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetStringTypeA(%u, %u, %p, %d, %p)\n", Locale, dwInfoType, lpSrcStr, cchSrc, lpCharType);
	(void)Locale;

	if (!lpSrcStr || !lpCharType) {
		setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (dwInfoType != 1) {
		setLastError(ERROR_NOT_SUPPORTED);
		return FALSE;
	}

	int length = cchSrc;
	if (length < 0) {
		length = static_cast<int>(strlen(lpSrcStr));
	}
	if (length < 0) {
		length = 0;
	}

	std::vector<uint16_t> wide;
	wide.reserve(static_cast<size_t>(length));
	for (int i = 0; i < length; ++i) {
		wide.push_back(static_cast<unsigned char>(lpSrcStr[i]));
	}

	if (length > 0) {
		return GetStringTypeW(dwInfoType, wide.data(), length, lpCharType);
	}
	return TRUE;
}

} // namespace kernel32
