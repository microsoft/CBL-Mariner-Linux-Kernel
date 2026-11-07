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
#define MSHV_TEST_MSR_INDEX	0
#define MSHV_TEST_MSR_VALUE_LOW	4
#define MSHV_TEST_MSR_VALUE_HIGH	8
#define MSHV_TEST_MSR_RESULT_LOW	12
#define MSHV_TEST_MSR_RESULT_HIGH	16
#define MSHV_TEST_MSR_COMPLETED	20
#define MSHV_TEST_IVT_GPA		0
#define MSHV_TEST_IVT_ENTRIES	256
#define MSHV_TEST_INTERRUPT_VECTOR	0x40
#define MSHV_TEST_INTERRUPT_UNEXPECTED	0xffffffff
#define MSHV_TEST_INTERRUPT_COUNT	12
#define MSHV_TEST_INTERRUPT_RECEIVED	16
#define MSHV_TEST_IOEVENTFD_GPA		0x3000
#define MSHV_TEST_IOEVENTFD_OFFSET	(MSHV_TEST_IOEVENTFD_GPA - MSHV_TEST_CONTROL_GPA)
#define MSHV_TEST_IOEVENTFD_VALUE		12

#ifndef __ASSEMBLER__
#include <stddef.h>
#include <linux/types.h>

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

struct mshv_test_ivt_entry {
	__u16 offset;
	__u16 segment;
};

struct mshv_test_interrupt_control {
	struct mshv_test_loop_control loop;
	__u32 count;
	__u32 vector;
};

_Static_assert(sizeof(struct mshv_test_ivt_entry) == 4, "real-mode IVT entry");
_Static_assert(offsetof(struct mshv_test_interrupt_control, loop) == 0,
	       "interrupt guest runner control offset");
_Static_assert(offsetof(struct mshv_test_interrupt_control, count) ==
	       MSHV_TEST_INTERRUPT_COUNT, "guest interrupt count offset");
_Static_assert(offsetof(struct mshv_test_interrupt_control, vector) ==
	       MSHV_TEST_INTERRUPT_RECEIVED, "guest interrupt vector offset");

struct mshv_test_ioeventfd_control {
	struct mshv_test_loop_control loop;
	__u32 value;
};

_Static_assert(offsetof(struct mshv_test_ioeventfd_control, loop) == 0,
	       "IOEVENTFD guest runner control offset");
_Static_assert(offsetof(struct mshv_test_ioeventfd_control, value) ==
	       MSHV_TEST_IOEVENTFD_VALUE, "guest IOEVENTFD value offset");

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

struct mshv_test_msr_control {
	__u32 index;
	__u32 value_low;
	__u32 value_high;
	__u32 result_low;
	__u32 result_high;
	__u32 completed;
};

_Static_assert(offsetof(struct mshv_test_msr_control, index) ==
	       MSHV_TEST_MSR_INDEX, "guest MSR index offset");
_Static_assert(offsetof(struct mshv_test_msr_control, value_low) ==
	       MSHV_TEST_MSR_VALUE_LOW, "guest MSR write low offset");
_Static_assert(offsetof(struct mshv_test_msr_control, value_high) ==
	       MSHV_TEST_MSR_VALUE_HIGH, "guest MSR write high offset");
_Static_assert(offsetof(struct mshv_test_msr_control, result_low) ==
	       MSHV_TEST_MSR_RESULT_LOW, "guest MSR read low offset");
_Static_assert(offsetof(struct mshv_test_msr_control, result_high) ==
	       MSHV_TEST_MSR_RESULT_HIGH, "guest MSR read high offset");
_Static_assert(offsetof(struct mshv_test_msr_control, completed) ==
	       MSHV_TEST_MSR_COMPLETED, "guest MSR completion offset");

#if defined(__x86_64__)
extern const unsigned char mshv_guest_code_start[], mshv_guest_code_end[];

/* All guest entry points and CS-relative RIPs use the same code image. */
#define MSHV_TEST_CODE_OFFSET(entry) ((__u64)((entry) - mshv_guest_code_start))
#define MSHV_TEST_START_CODE(entry) \
	(MSHV_TEST_CODE_GPA + MSHV_TEST_CODE_OFFSET(entry))

extern const unsigned char mshv_guest_io_start[], mshv_guest_io_end[];
extern const unsigned char mshv_guest_loop_start[], mshv_guest_loop_end[];
extern const unsigned char mshv_guest_cow_start[], mshv_guest_cow_write[];
extern const unsigned char mshv_guest_cow_end[];
extern const unsigned char mshv_guest_cpuid_start[], mshv_guest_cpuid_end[];
extern const unsigned char mshv_guest_msr_start[], mshv_guest_msr_end[];
extern const unsigned char mshv_guest_msr_read[], mshv_guest_msr_write[];
extern const unsigned char mshv_guest_msr_rdmsr[], mshv_guest_msr_wrmsr[];
extern const unsigned char mshv_guest_interrupt_start[], mshv_guest_interrupt_end[];
extern const unsigned char mshv_guest_interrupt_handler[], mshv_guest_interrupt_unexpected[];
extern const unsigned char mshv_guest_interrupt_exit[];
extern const unsigned char mshv_guest_ioeventfd_start[], mshv_guest_ioeventfd_end[];
extern const unsigned char mshv_guest_ioeventfd_write8[], mshv_guest_ioeventfd_store8[];
extern const unsigned char mshv_guest_ioeventfd_write16[], mshv_guest_ioeventfd_store16[];
extern const unsigned char mshv_guest_ioeventfd_write32[], mshv_guest_ioeventfd_store32[];
extern const unsigned char mshv_guest_ioeventfd_exit[];
#endif
#endif

#endif
