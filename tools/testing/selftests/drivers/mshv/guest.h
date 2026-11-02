/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_GUEST_H
#define MSHV_SELFTEST_GUEST_H

#define MSHV_TEST_CODE_GPA	0x1000
#define MSHV_TEST_CONTROL_GPA	0x2000
#define MSHV_TEST_IO_PORT		0xe9
#define MSHV_TEST_IO_VALUE	0xa5
#define MSHV_TEST_COW_GPA		0x2000
#define MSHV_TEST_COW_VALUE	0x12345678U
#define MSHV_TEST_LOOP_STOP	0
#define MSHV_TEST_LOOP_STARTED	4
#define MSHV_TEST_LOOP_EXITS	8
#define MSHV_TEST_CPUID_FUNCTION	0
#define MSHV_TEST_CPUID_INDEX	4
#define MSHV_TEST_CPUID_EAX	8
#define MSHV_TEST_CPUID_EBX	12
#define MSHV_TEST_CPUID_ECX	16
#define MSHV_TEST_CPUID_EDX	20
#define MSHV_TEST_CPUID_COMPLETED	24

#ifndef __ASSEMBLER__
#include <stddef.h>
#include <linux/types.h>

struct mshv_test_program {
	const unsigned char *start;
	size_t size;
};

struct mshv_test_loop_control {
	__u32 stop;
	__u32 started;
	__u32 exits;
};

_Static_assert(offsetof(struct mshv_test_loop_control, stop) ==
	       MSHV_TEST_LOOP_STOP, "guest stop offset");
_Static_assert(offsetof(struct mshv_test_loop_control, started) ==
	       MSHV_TEST_LOOP_STARTED, "guest started offset");
_Static_assert(offsetof(struct mshv_test_loop_control, exits) ==
	       MSHV_TEST_LOOP_EXITS, "guest exit count offset");

struct mshv_test_cpuid_control {
	__u32 function;
	__u32 index;
	__u32 eax;
	__u32 ebx;
	__u32 ecx;
	__u32 edx;
	__u32 completed;
};

_Static_assert(offsetof(struct mshv_test_cpuid_control, function) ==
	       MSHV_TEST_CPUID_FUNCTION, "guest CPUID function offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, index) ==
	       MSHV_TEST_CPUID_INDEX, "guest CPUID index offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, eax) ==
	       MSHV_TEST_CPUID_EAX, "guest CPUID EAX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, ebx) ==
	       MSHV_TEST_CPUID_EBX, "guest CPUID EBX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, ecx) ==
	       MSHV_TEST_CPUID_ECX, "guest CPUID ECX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, edx) ==
	       MSHV_TEST_CPUID_EDX, "guest CPUID EDX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_control, completed) ==
	       MSHV_TEST_CPUID_COMPLETED, "guest CPUID completion offset");

#if defined(__x86_64__)
extern const unsigned char mshv_guest_io_start[], mshv_guest_io_end[];
extern const unsigned char mshv_guest_loop_start[], mshv_guest_loop_end[];
extern const unsigned char mshv_guest_cow_start[], mshv_guest_cow_write[];
extern const unsigned char mshv_guest_cow_end[];
extern const unsigned char mshv_guest_cpuid_start[], mshv_guest_cpuid_end[];
#endif
#endif

#endif
