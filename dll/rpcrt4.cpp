#include "rpcrt4.h"

#include "common.h"
#include "context.h"
#include "heap.h"
#include "modules.h"
#include "types.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <sys/random.h>
#include <unordered_map>

namespace {

constexpr RPC_STATUS RPC_S_OK = 0;
constexpr RPC_STATUS RPC_S_INVALID_STRING_BINDING = 1700;
constexpr RPC_STATUS RPC_S_INVALID_BINDING = 1702;
constexpr RPC_STATUS RPC_S_SERVER_UNAVAILABLE = 1722;
constexpr RPC_STATUS RPC_S_UUID_NO_ADDRESS = 1739;
constexpr RPC_STATUS RPC_S_INVALID_ARG = 87;
constexpr RPC_STATUS RPC_S_OUT_OF_MEMORY = 14;

struct BindingComponents {
	std::u16string objectUuid;
	std::u16string protocolSequence;
	std::u16string networkAddress;
	std::u16string endpoint;
	std::u16string options;
};

struct BindingHandleData {
	BindingComponents components;
	std::u16string bindingString;
	std::u16string serverPrincipalName;
	unsigned long authnLevel = 0;
	unsigned long authnService = 0;
	RPC_AUTH_IDENTITY_HANDLE authIdentity = nullptr;
	unsigned long authzService = 0;
	bool hasAuthInfo = false;
	bool hasSecurityQos = false;
	RPC_SECURITY_QOS securityQos = {};
	bool serverReachable = false;
};

std::unordered_map<RPC_WSTR, BindingComponents> g_stringBindings;
std::unordered_map<RPC_BINDING_HANDLE, wibo::heap::guest_ptr<BindingHandleData>> g_bindingHandles;

std::u16string toU16(RPC_WSTR str) {
	if (!str) {
		return {};
	}
	auto *ptr = reinterpret_cast<const char16_t *>(str);
	size_t length = 0;
	while (ptr[length] != 0) {
		++length;
	}
	return std::u16string(ptr, ptr + length);
}

std::string narrow(const std::u16string &value) {
	std::string out;
	out.reserve(value.size());
	for (char16_t ch : value) {
		if (ch <= 0x7F) {
			out.push_back(static_cast<char>(ch));
		} else {
			out.push_back('?');
		}
	}
	return out;
}

std::u16string composeString(const BindingComponents &components) {
	std::u16string result;
	if (!components.objectUuid.empty()) {
		result += components.objectUuid;
		result += u"@";
	}
	if (!components.protocolSequence.empty()) {
		result += components.protocolSequence;
	}
	if (!components.networkAddress.empty()) {
		if (!components.protocolSequence.empty()) {
			result += u":";
		}
		result += components.networkAddress;
	}
	if (!components.endpoint.empty()) {
		result += u"[";
		result += components.endpoint;
		result += u"]";
	}
	if (!components.options.empty()) {
		result += u"{";
		result += components.options;
		result += u"}";
	}
	return result;
}

BindingHandleData *getBinding(RPC_BINDING_HANDLE handle) {
	auto it = g_bindingHandles.find(handle);
	if (it == g_bindingHandles.end()) {
		return nullptr;
	}
	return it->second.get();
}

} // namespace

namespace rpcrt4 {

RPC_STATUS WINAPI RpcStringBindingComposeW(RPC_WSTR objUuid, RPC_WSTR protSeq, RPC_WSTR networkAddr, RPC_WSTR endpoint,
										   RPC_WSTR options, GUEST_PTR *stringBinding) {
	HOST_CONTEXT_GUARD();
	BindingComponents components;
	components.objectUuid = toU16(objUuid);
	components.protocolSequence = toU16(protSeq);
	components.networkAddress = toU16(networkAddr);
	components.endpoint = toU16(endpoint);
	components.options = toU16(options);

	std::u16string encoded = composeString(components);
	DEBUG_LOG("RpcStringBindingComposeW -> %s\n", narrow(encoded).c_str());

	if (stringBinding) {
		size_t length = encoded.size();
		auto *buffer = static_cast<char16_t *>(wibo::heap::guestMalloc((length + 1) * sizeof(char16_t)));
		if (!buffer) {
			return RPC_S_OUT_OF_MEMORY;
		}
		if (length > 0) {
			std::memcpy(buffer, encoded.data(), length * sizeof(char16_t));
		}
		buffer[length] = 0;
		RPC_WSTR result = reinterpret_cast<RPC_WSTR>(buffer);
		g_stringBindings[result] = components;
		*stringBinding = toGuestPtr(result);
	}

	return RPC_S_OK;
}

RPC_STATUS WINAPI RpcBindingFromStringBindingW(RPC_WSTR stringBinding, GUEST_PTR *binding) {
	HOST_CONTEXT_GUARD();
	if (!binding) {
		return RPC_S_INVALID_ARG;
	}
	*binding = GUEST_NULL;
	if (!stringBinding) {
		return RPC_S_INVALID_STRING_BINDING;
	}
	auto it = g_stringBindings.find(stringBinding);
	if (it == g_stringBindings.end()) {
		return RPC_S_INVALID_STRING_BINDING;
	}
	auto handleData = wibo::heap::make_guest_unique<BindingHandleData>();
	handleData->components = it->second;
	handleData->bindingString = composeString(handleData->components);
	handleData->serverReachable = false;
	RPC_BINDING_HANDLE handle = reinterpret_cast<RPC_BINDING_HANDLE>(handleData.get());
	g_bindingHandles.emplace(handle, std::move(handleData));
	*binding = toGuestPtr(handle);
	DEBUG_LOG("RpcBindingFromStringBindingW(handle=%p)\n", handle);
	return RPC_S_OK;
}

RPC_STATUS WINAPI RpcBindingSetAuthInfoExW(RPC_BINDING_HANDLE binding, RPC_WSTR serverPrincName, ULONG authnLevel,
										   ULONG authnSvc, RPC_AUTH_IDENTITY_HANDLE authIdentity, ULONG authzSvc,
										   RPC_SECURITY_QOS *securityQos) {
	HOST_CONTEXT_GUARD();
	BindingHandleData *data = getBinding(binding);
	if (!data) {
		return RPC_S_INVALID_BINDING;
	}
	data->serverPrincipalName = toU16(serverPrincName);
	data->authnLevel = authnLevel;
	data->authnService = authnSvc;
	data->authIdentity = authIdentity;
	data->authzService = authzSvc;
	data->hasAuthInfo = true;
	if (securityQos) {
		data->securityQos = *securityQos;
		data->hasSecurityQos = true;
	} else {
		data->hasSecurityQos = false;
	}
	DEBUG_LOG("RpcBindingSetAuthInfoExW(handle=%p, authnSvc=%lu, authnLevel=%lu)\n", binding, authnSvc, authnLevel);
	return RPC_S_OK;
}

RPC_STATUS WINAPI RpcBindingFree(GUEST_PTR *binding) {
	HOST_CONTEXT_GUARD();
	if (!binding) {
		return RPC_S_INVALID_ARG;
	}
	RPC_BINDING_HANDLE handle = fromGuestPtr(*binding);
	if (!handle) {
		return RPC_S_INVALID_BINDING;
	}
	auto it = g_bindingHandles.find(handle);
	if (it == g_bindingHandles.end()) {
		return RPC_S_INVALID_BINDING;
	}
	g_bindingHandles.erase(it);
	*binding = GUEST_NULL;
	DEBUG_LOG("RpcBindingFree\n");
	return RPC_S_OK;
}

RPC_STATUS WINAPI RpcStringFreeW(GUEST_PTR *string) {
	HOST_CONTEXT_GUARD();
	if (!string) {
		return RPC_S_INVALID_ARG;
	}
	RPC_WSTR value = fromGuestPtr<WCHAR>(*string);
	if (!value) {
		return RPC_S_OK;
	}
	auto it = g_stringBindings.find(value);
	if (it != g_stringBindings.end()) {
		g_stringBindings.erase(it);
	}
	wibo::heap::guestFree(reinterpret_cast<void *>(value));
	*string = GUEST_NULL;
	return RPC_S_OK;
}

LONG_PTR CDECL NdrClientCall2(PMIDL_STUB_DESC stubDescriptor, PFORMAT_STRING format) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: NdrClientCall2(%p, %p)\n", stubDescriptor, format);
	return RPC_S_SERVER_UNAVAILABLE;
}

RPC_STATUS WINAPI UuidCreate(GUID *uuid) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("UuidCreate(%p)\n", uuid);
	if (getentropy(uuid, sizeof(*uuid)) != 0) {
		return RPC_S_UUID_NO_ADDRESS;
	}
	uuid->Data3 = static_cast<USHORT>((uuid->Data3 & 0x0FFF) | 0x4000);
	uuid->Data4[0] = static_cast<UCHAR>((uuid->Data4[0] & 0x3F) | 0x80);
	return RPC_S_OK;
}

VOID WINAPI NdrServerCall2(PRPC_MESSAGE message) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("STUB: NdrServerCall2 message=%p\n", message);
}

} // namespace rpcrt4

#include "rpcrt4_trampolines.h"

extern const wibo::ModuleStub lib_rpcrt4 = {
	(const char *[]){"rpcrt4", nullptr},
	rpcrt4ThunkByName,
	nullptr,
};
