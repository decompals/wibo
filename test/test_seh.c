#include <excpt.h>
#include <windows.h>

#include "test_assert.h"

// Structured exception dispatch as MSVC's runtime uses it: RaiseException walks the fs:[0] handler chain, and a
// handler that catches calls RtlUnwind on the frames below it and then resumes in its own frame without returning
// (MSVC's _JumpToContinuation; __builtin_longjmp here, which only restores registers).

typedef struct Registration {
	struct Registration *Next;
	void *Handler;
} Registration;

static Registration *getExceptionList(void) {
	Registration *p;
	__asm__ volatile("movl %%fs:0, %0" : "=r"(p));
	return p;
}

static void setExceptionList(Registration *p) { __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory"); }

#define TEST_CODE 0xE0001234u

static int g_calls;
static DWORD g_lastCode;
static DWORD g_lastFlags;
static DWORD g_lastParams[3];
static DWORD g_lastParamCount;
static void *g_lastFrame;
static int g_order[8];

static EXCEPTION_DISPOSITION continueHandler(struct _EXCEPTION_RECORD *rec, void *frame, struct _CONTEXT *ctx,
											 void *dispatcher) {
	(void)ctx;
	(void)dispatcher;
	g_order[g_calls++] = 2;
	g_lastCode = rec->ExceptionCode;
	g_lastFlags = rec->ExceptionFlags;
	g_lastParamCount = rec->NumberParameters;
	for (DWORD i = 0; i < 3 && i < rec->NumberParameters; ++i) {
		g_lastParams[i] = (DWORD)rec->ExceptionInformation[i];
	}
	g_lastFrame = frame;
	return ExceptionContinueExecution;
}

static EXCEPTION_DISPOSITION searchHandler(struct _EXCEPTION_RECORD *rec, void *frame, struct _CONTEXT *ctx,
										   void *dispatcher) {
	(void)rec;
	(void)frame;
	(void)ctx;
	(void)dispatcher;
	g_order[g_calls++] = 1;
	return ExceptionContinueSearch;
}

static void testContinuableException(void) {
	Registration reg = {getExceptionList(), (void *)continueHandler};
	setExceptionList(&reg);
	g_calls = 0;
	ULONG_PTR params[3] = {11, 22, 33};
	RaiseException(TEST_CODE, 0, 3, params);
	setExceptionList(reg.Next);
	TEST_CHECK_EQ(1, g_calls);
	TEST_CHECK_EQ(TEST_CODE, g_lastCode);
	TEST_CHECK_EQ(0, g_lastFlags);
	TEST_CHECK_EQ(3, g_lastParamCount);
	TEST_CHECK_EQ(11, g_lastParams[0]);
	TEST_CHECK_EQ(33, g_lastParams[2]);
	TEST_CHECK(g_lastFrame == &reg);
}

static void testSearchesTheChainInOrder(void) {
	Registration outer = {getExceptionList(), (void *)continueHandler};
	setExceptionList(&outer);
	Registration inner = {&outer, (void *)searchHandler};
	setExceptionList(&inner);
	g_calls = 0;
	RaiseException(TEST_CODE, 0, 0, NULL);
	setExceptionList(outer.Next);
	TEST_CHECK_EQ(2, g_calls);
	TEST_CHECK_EQ(1, g_order[0]);
	TEST_CHECK_EQ(2, g_order[1]);
	TEST_CHECK(g_lastFrame == &outer);
}

static void *g_resume[5];
static int g_unwindCalls;
static DWORD g_unwindFlags;

static EXCEPTION_DISPOSITION unwindingHandler(struct _EXCEPTION_RECORD *rec, void *frame, struct _CONTEXT *ctx,
											  void *dispatcher) {
	(void)frame;
	(void)ctx;
	(void)dispatcher;
	if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
		++g_unwindCalls;
		g_unwindFlags = rec->ExceptionFlags;
	}
	return ExceptionContinueSearch;
}

static EXCEPTION_DISPOSITION catchingHandler(struct _EXCEPTION_RECORD *rec, void *frame, struct _CONTEXT *ctx,
											 void *dispatcher) {
	(void)ctx;
	(void)dispatcher;
	if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
		return ExceptionContinueSearch;
	}
	++g_calls;
	RtlUnwind(frame, NULL, rec, NULL);
	__builtin_longjmp(g_resume, 1);
}

static void __attribute__((noinline)) raiseFromBelow(void) {
	Registration inner = {getExceptionList(), (void *)unwindingHandler};
	setExceptionList(&inner);
	RaiseException(TEST_CODE, EXCEPTION_NONCONTINUABLE, 0, NULL);
	TEST_CHECK(!"RaiseException returned from a caught exception");
}

static int __attribute__((noinline)) catchOnce(void) {
	volatile Registration outer = {getExceptionList(), (void *)catchingHandler};
	setExceptionList((Registration *)&outer);
	int caught = 0;
	if (__builtin_setjmp(g_resume) == 0) {
		raiseFromBelow();
	} else {
		caught = getExceptionList() == &outer;
	}
	setExceptionList(outer.Next);
	return caught;
}

static void testUnwindsAndResumesInTheCatchingFrame(void) {
	g_calls = 0;
	g_unwindCalls = 0;
	Registration *before = getExceptionList();
	TEST_CHECK(catchOnce());
	TEST_CHECK_EQ(1, g_calls);
	TEST_CHECK_EQ(1, g_unwindCalls);
	TEST_CHECK(g_unwindFlags & EXCEPTION_UNWINDING);
	TEST_CHECK(getExceptionList() == before);
}

// Each caught exception abandons the frames RaiseException's dispatch was running in; enough of them to exhaust
// any stack those frames were left on.
static void testManyCaughtExceptions(void) {
	g_calls = 0;
	for (int i = 0; i < 200000; ++i) {
		if (!catchOnce()) {
			TEST_CHECK(!"an exception was not caught in its frame");
		}
	}
	TEST_CHECK_EQ(200000, g_calls);
}

int main(void) {
	testContinuableException();
	testSearchesTheChainInOrder();
	testUnwindsAndResumesInTheCatchingFrame();
	testManyCaughtExceptions();
	return EXIT_SUCCESS;
}
