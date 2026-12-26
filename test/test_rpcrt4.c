#include "test_assert.h"

#include <windows.h>

#include <rpc.h>
#include <string.h>

int main(void) {
	UUID first, second;
	TEST_CHECK_EQ(RPC_S_OK, UuidCreate(&first));
	TEST_CHECK_EQ(RPC_S_OK, UuidCreate(&second));
	TEST_CHECK(memcmp(&first, &second, sizeof(first)) != 0);
	TEST_CHECK_EQ(4, first.Data3 >> 12);
	TEST_CHECK_EQ(0x80, first.Data4[0] & 0xC0);
	return 0;
}
