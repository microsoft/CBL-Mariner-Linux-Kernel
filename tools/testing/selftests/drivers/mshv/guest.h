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

#if defined(__x86_64__)
extern const unsigned char mshv_guest_io_start[], mshv_guest_io_end[];
extern const unsigned char mshv_guest_loop_start[], mshv_guest_loop_end[];
extern const unsigned char mshv_guest_cow_start[], mshv_guest_cow_write[];
extern const unsigned char mshv_guest_cow_end[];
#endif
#endif

#endif
