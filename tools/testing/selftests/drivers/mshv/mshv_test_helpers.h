/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_TEST_HELPERS_H
#define MSHV_SELFTEST_TEST_HELPERS_H

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../../kselftest_harness.h"
#include "mshv_vp.h"

#define MSHV_TEST_POISON_BYTE	0xa5
#define MSHV_TEST_POISON_BYTE_ALT	0x5a
#define MSHV_TEST_POISON_U32	0xa5a5a5a5U
#define MSHV_TEST_POISON_U32_ALT	0x5a5a5a5aU

/* On a recorded skip, the caller must also return from fixture setup. */
static inline bool mshv_test_open_dev_mshv(struct __test_metadata *_metadata,
					 int *fd, bool require_4k_pages)
{
	if (geteuid())
		SKIP(return false, "MSHV tests require root");
	if (require_4k_pages && sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return false, "This fixture requires 4 KiB host pages");

	*fd = open(MSHV_PATH, O_RDWR | O_CLOEXEC);
	if (*fd < 0 &&
	    (errno == ENOENT || errno == ENODEV || errno == ENXIO))
		SKIP(return false, "%s is unavailable", MSHV_PATH);

	ASSERT_GE(*fd, 0)
		TH_LOG("open(%s) failed: %s", MSHV_PATH, strerror(errno));
	return true;
}

static inline void expect_ioctl_errno(struct __test_metadata *_metadata, int fd,
				      unsigned long request, void *arg,
				      int expected_errno)
{
	int ret;

	errno = 0;
	ret = ioctl(fd, request, arg);
	EXPECT_EQ(-1, ret);
	EXPECT_EQ(expected_errno, errno);
}

/*
 * MSHV_CREATE_PARTITION returns a partition fd on success, so a negative
 * subcase that unexpectedly succeeds would leak a live partition. Close it.
 */
static inline void expect_create_partition_einval(struct __test_metadata *_metadata,
						  int mshv_fd, void *args)
{
	int ret;

	errno = 0;
	ret = ioctl(mshv_fd, MSHV_CREATE_PARTITION, args);
	EXPECT_EQ(-1, ret);
	EXPECT_EQ(EINVAL, errno);

	if (ret >= 0)
		close(ret);
}

static inline void expect_cloexec(struct __test_metadata *_metadata, int fd)
{
	int flags;

	flags = fcntl(fd, F_GETFD);
	ASSERT_GE(flags, 0);
	EXPECT_NE(0, flags & FD_CLOEXEC);
}

#if defined(__x86_64__)
static inline void mshv_test_log_exit(struct __test_metadata *_metadata,
				      const struct mshv_run_vp *exit)
{
	struct mshv_test_memory_exit memory;

	memcpy(&memory, exit->msg_buf, sizeof(memory));
	TH_LOG("guest exit type=%#x payload_size=%u",
	       memory.message_type, memory.payload_size);
	if ((memory.message_type == MSHV_TEST_UNMAPPED_GPA ||
	     memory.message_type == MSHV_TEST_GPA_INTERCEPT) &&
	    memory.payload_size >= sizeof(memory.payload))
		TH_LOG("VP%u memory exit: access=%u GPA=%#llx GVA=%#llx CS.base=%#llx RIP=%#llx",
		       memory.payload.vp_index, memory.payload.access_type,
		       (unsigned long long)memory.payload.gpa,
		       (unsigned long long)memory.payload.gva,
		       (unsigned long long)memory.payload.cs.base,
		       (unsigned long long)memory.payload.rip);
}

static inline void mshv_test_expect_loop_started(struct __test_metadata *_metadata,
						 struct mshv_test_runner *runner)
{
	int ret = mshv_test_loop_wait_started(runner, 2000);
	int error = errno;

	ASSERT_EQ(0, ret) {
		TH_LOG("waiting for guest loop: %s", strerror(error));
		if (__atomic_load_n(&runner->done, __ATOMIC_ACQUIRE)) {
			TH_LOG("RUN returned %d, errno=%d (%s)", runner->result,
			       runner->error, strerror(runner->error));
			if (!runner->result)
				mshv_test_log_exit(_metadata, &runner->exit);
		} else {
			TH_LOG("RUN is still active; guest startup was not observed");
		}
	}
}

static inline void mshv_test_expect_io(struct __test_metadata *_metadata,
				       struct mshv_test_vp *vp,
				       const struct mshv_run_vp *exit)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };
	__u32 message_type;

	memcpy(&message_type, exit->msg_buf, sizeof(message_type));
	ASSERT_EQ(MSHV_TEST_IO_INTERCEPT, message_type) {
		TH_LOG("expected I/O exit %u, control GPA=%#llx",
		       vp->expected_exits + 1,
		       (unsigned long long)vp->control_gpa);
		mshv_test_log_exit(_metadata, exit);
	}
	ASSERT_EQ(0, ioctl(vp->fd, MSHV_GET_VP_REGISTERS, &args));
	ASSERT_EQ(MSHV_TEST_IO_VALUE, (__u8)reg.value.reg64);
	vp->expected_exits++;
	ASSERT_EQ(vp->expected_exits,
		  __atomic_load_n(&vp->control->exits, __ATOMIC_ACQUIRE));
}
#endif

#endif
