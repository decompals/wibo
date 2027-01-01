#include "test_assert.h"

#include <windows.h>

#include <wincrypt.h>

int main(void) {
	static const BYTE expected[16] = {0x90, 0x01, 0x50, 0x98, 0x3C, 0xD2, 0x4F, 0xB0,
									  0xD6, 0x96, 0x3F, 0x7D, 0x28, 0xE1, 0x7F, 0x72};
	HCRYPTPROV provider = 0;
	HCRYPTHASH hash = 0;
	BYTE digest[16];
	DWORD size = sizeof(digest);

	TEST_CHECK(CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
	TEST_CHECK(CryptCreateHash(provider, CALG_MD5, 0, 0, &hash));
	TEST_CHECK(CryptHashData(hash, (const BYTE *)"abc", 3, 0));
	TEST_CHECK(CryptGetHashParam(hash, HP_HASHVAL, digest, &size, 0));
	TEST_CHECK_EQ(16, size);
	TEST_CHECK(memcmp(expected, digest, sizeof(digest)) == 0);
	TEST_CHECK(CryptDestroyHash(hash));
	TEST_CHECK(CryptReleaseContext(provider, 0));
	return 0;
}
