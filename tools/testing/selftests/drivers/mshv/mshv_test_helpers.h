/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_TEST_HELPERS_H
#define MSHV_SELFTEST_TEST_HELPERS_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "../../kselftest_harness.h"
#include "mshv_vp.h"

#define MSHV_TEST_POISON_BYTE	0xa5
#define MSHV_TEST_POISON_BYTE_ALT	0x5a
#define MSHV_TEST_POISON_U32	0xa5a5a5a5U
#define MSHV_TEST_POISON_U32_ALT	0x5a5a5a5aU
#define MSHV_TEST_IOEVENTFD_TIMEOUT_MS	2000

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
static inline void translate_expect(struct __test_metadata *_metadata, int vp_fd,
				    __u64 gva, __u64 flags,
				    enum hv_translate_gva_result_code expected,
				    __u64 expected_gpa)
{
	struct {
		__u32 before;
		enum hv_translate_gva_result_code value;
		__u32 after;
	} result = { UINT32_MAX, HV_TRANSLATE_GVA_INTERCEPT, UINT32_MAX };
	struct {
		__u64 before;
		__u64 value;
		__u64 after;
	} gpa = { UINT64_MAX, UINT64_MAX, UINT64_MAX };
	struct mshv_translate_gva args = {
		.gva = gva,
		.flags = flags,
		.result = &result.value,
		.gpa = &gpa.value,
	};
	const struct mshv_translate_gva original = args;

	ASSERT_EQ(0, ioctl(vp_fd, MSHV_TRANSLATE_GVA, &args))
		TH_LOG("translate gva=%#llx flags=%#llx: %s",
		       (unsigned long long)gva, (unsigned long long)flags,
		       strerror(errno));
	EXPECT_EQ(expected, result.value)
		TH_LOG("gva=%#llx flags=%#llx", (unsigned long long)gva,
		       (unsigned long long)flags);
	if (expected == HV_TRANSLATE_GVA_SUCCESS &&
	    result.value == HV_TRANSLATE_GVA_SUCCESS)
		EXPECT_EQ(expected_gpa, gpa.value);
	EXPECT_EQ(UINT32_MAX, result.before);
	EXPECT_EQ(UINT32_MAX, result.after);
	EXPECT_EQ(UINT64_MAX, gpa.before);
	EXPECT_EQ(UINT64_MAX, gpa.after);
	EXPECT_EQ(0, memcmp(&original, &args, sizeof(args)));
}
#endif

#if defined(MSHV_GET_GPAP_RANGE_ACCESS)
#define MSHV_TEST_RANGE_SENTINEL	MSHV_TEST_POISON_BYTE
#define MSHV_TEST_RANGE_BASE	0x100
#define MSHV_TEST_RANGE_PAGES	(MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE + 1)

static inline void gpap_expect_completed(struct __test_metadata *_metadata,
					 __u64 status, unsigned int count)
{
	ASSERT_EQ(0U, mshv_test_hv_result(status))
		TH_LOG("range hypercall status=%#llx", (unsigned long long)status);
	ASSERT_EQ(count, mshv_test_hv_repcomp(status));
}

static inline bool gpap_range_prepare(struct __test_metadata *_metadata,
				      int fd, struct mshv_test_memory *memory,
				      size_t pages)
{
	struct mshv_gpap_range_access_states args = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
		.range_count = 1,
		.gpap_base = MSHV_TEST_RANGE_BASE,
		.hvcall_status = UINT64_MAX,
	};
	__u16 status;
	__u8 state;
	int ret, error;

	ret = enable_gpap_range_tracking(fd, &status);
	error = errno;
	/*
	 * Only explicit unsupported configuration results justify a skip:
	 * unknown property, property value out of range, feature unavailable.
	 * Generic invalid-parameter and operation-denied errors must fail.
	 */
	if (ret < 0 && gpap_tracking_status_unsupported(status)) {
		TH_LOG("range tracking configuration unsupported: status=%#x errno=%d",
		       status, error);
		return false;
	}
	ASSERT_EQ(0, ret)
		TH_LOG("enabling range tracking: status=%#x errno=%d (%s)",
		       status, error, strerror(error));
	ASSERT_EQ(0, status);

	memory->region = (struct mshv_user_mem_region) {
		.size = pages * MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_RANGE_BASE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(fd, memory, true))
		TH_LOG("mapping tracking memory: %s", strerror(errno));
	args.output_buffer = (uintptr_t)&state;
	ret = ioctl(fd, MSHV_GET_GPAP_RANGE_ACCESS, &args);
	error = errno;
	/* Invalid hypercall code or unavailable feature, with no completions. */
	if (ret < 0 && !mshv_test_hv_repcomp(args.hvcall_status) &&
	    (mshv_test_hv_result(args.hvcall_status) == 0x2 ||
	     mshv_test_hv_result(args.hvcall_status) == 0x1e)) {
		TH_LOG("range query unsupported: status=%#llx errno=%d",
		       (unsigned long long)args.hvcall_status, error);
		return false;
	}
	ASSERT_EQ(0, ret)
		TH_LOG("range query probe: status=%#llx errno=%d (%s)",
		       (unsigned long long)args.hvcall_status, error, strerror(error));
	gpap_expect_completed(_metadata, args.hvcall_status, 1);
	return true;
}

static inline void gpap_expect_invalid(struct __test_metadata *_metadata,
				       int fd,
				       struct mshv_gpap_range_access_states *args,
				       const __u8 *output, size_t size)
{
	struct mshv_gpap_range_access_states before = *args;
	size_t i;

	expect_ioctl_errno(_metadata, fd, MSHV_GET_GPAP_RANGE_ACCESS, args, EINVAL);
	EXPECT_EQ(0, memcmp(&before, args, sizeof(before)));
	for (i = 0; i < size; i++) {
		EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[i])
			TH_LOG("rejected request modified output byte %zu", i);
	}
}
#endif

#define MSHV_TEST_BITMAP_PAGES	4096

static inline void gpap_bitmap_update(struct __test_metadata *_metadata, int fd,
				      __u64 base, __u64 count,
				      __u8 type, __u8 op)
{
	__u8 bitmap[(MSHV_TEST_BITMAP_PAGES + 7) / 8] = {};
	struct mshv_gpap_access_bitmap args = {
		.access_type = type,
		.access_op = op,
		.page_count = count,
		.gpap_base = base,
		.bitmap_ptr = (uintptr_t)bitmap,
	};

	ASSERT_LE(count, (__u64)MSHV_TEST_BITMAP_PAGES);
	ASSERT_EQ(0, ioctl(fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
		TH_LOG("setting bitmap baseline: %s", strerror(errno));
}

static inline void gpap_bitmap_expect(struct __test_metadata *_metadata, int fd,
				      __u64 base, const __u8 *expected,
				      size_t count)
{
	__u8 bitmap[(MSHV_TEST_BITMAP_PAGES + 7) / 8];
	struct mshv_gpap_access_bitmap args = {
		.access_op = MSHV_GPAP_ACCESS_OP_NOOP,
		.page_count = count,
		.gpap_base = base,
		.bitmap_ptr = (uintptr_t)bitmap,
	};
	size_t i;

	ASSERT_LE(count, (size_t)MSHV_TEST_BITMAP_PAGES);
	for (args.access_type = MSHV_GPAP_ACCESS_TYPE_ACCESSED;
	     args.access_type <= MSHV_GPAP_ACCESS_TYPE_DIRTY; args.access_type++) {
		memset(bitmap, MSHV_TEST_POISON_BYTE, sizeof(bitmap));
		ASSERT_EQ(0, ioctl(fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
		for (i = 0; i < count; i++) {
			EXPECT_EQ((expected[i] >> args.access_type) & 1,
				  (bitmap[i / 8] >> (i % 8)) & 1)
				TH_LOG("page %zu PFN %#llx access type %u",
				       i, (unsigned long long)(base + i), args.access_type);
		}
	}
}

#if defined(__x86_64__)
static inline void cow_setup_vp(struct __test_metadata *_metadata, int vp_fd)
{
	ASSERT_EQ(0, mshv_test_vp_setup(vp_fd, MSHV_HV_PAGE_SIZE, 0))
		TH_LOG("setting real-mode registers failed: %s", strerror(errno));
}

static inline void cow_run_guest(struct __test_metadata *_metadata, int vp_fd,
				 __u64 rip, __u32 expected_type,
				 struct mshv_run_vp *run)
{
	__u32 message_type;

	ASSERT_EQ(0, mshv_test_vp_set_entry(vp_fd, MSHV_HV_PAGE_SIZE + rip));
	memset(run, 0, sizeof(*run));
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_RUN_VP, run))
		TH_LOG("running COW guest failed: %s", strerror(errno));
	memcpy(&message_type, run->msg_buf, sizeof(message_type));
	ASSERT_EQ(expected_type, message_type)
		TH_LOG("unexpected guest exit %#x at entry RIP %#llx",
		       message_type, (unsigned long long)rip);
}

static inline void cow_expect_guest_value(struct __test_metadata *_metadata,
					  int vp_fd, __u32 expected)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = {
		.count = 1,
		.regs = &reg,
	};
	struct mshv_run_vp run;

	cow_run_guest(_metadata, vp_fd, 0, MSHV_TEST_IO_INTERCEPT, &run);
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
	ASSERT_EQ(expected, (__u32)reg.value.reg64);
}

static inline void gpa_prepare_write(struct __test_metadata *_metadata,
				     struct mshv_test_vm *vm, int vp_fd,
				     void *memory)
{
	const struct mshv_test_program program = {
		.start = mshv_guest_cow_start,
		.size = mshv_guest_cow_end - mshv_guest_cow_start,
	};
	const __u32 value = MSHV_TEST_COW_VALUE;
	__u8 expected[MSHV_HV_PAGE_SIZE];
	struct mshv_run_vp run;

	memcpy(expected, memory, sizeof(expected));
	memcpy(expected, &value, sizeof(value));
	ASSERT_EQ(0, mshv_test_vm_load_program(vm, &program, MSHV_TEST_CODE_GPA));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(vm));
	cow_run_guest(_metadata, vp_fd,
		      mshv_guest_cow_write - mshv_guest_cow_start,
		      MSHV_TEST_IO_INTERCEPT, &run);
	ASSERT_EQ(0, memcmp(expected, memory, sizeof(expected)))
		TH_LOG("guest write did not establish the expected GPA contents");
}

static inline void gpa_expect_read(struct __test_metadata *_metadata,
				   const struct mshv_read_write_gpa *original,
				   const struct mshv_read_write_gpa *result,
				   const void *expected)
{
	struct mshv_read_write_gpa wanted = *original;

	ASSERT_LE(original->byte_count, sizeof(wanted.data));
	memcpy(wanted.data, expected, original->byte_count);
	EXPECT_EQ(0, memcmp(&wanted, result, sizeof(wanted)))
		TH_LOG("read GPA=%#llx count=%u: data, tail, or request fields differ",
		       (unsigned long long)original->base_gpa, original->byte_count);
}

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

static inline void cpuid_run_guest(struct __test_metadata *_metadata, int vp_fd,
				   struct mshv_test_cpuid_control *control,
				   __u32 function, __u32 index)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };
	struct mshv_run_vp run;
	__u32 message_type;

	*control = (struct mshv_test_cpuid_control) {
		.function = function,
		.index = index,
		.eax = MSHV_TEST_POISON_U32,
		.ebx = MSHV_TEST_POISON_U32,
		.ecx = MSHV_TEST_POISON_U32,
		.edx = MSHV_TEST_POISON_U32,
	};
	ASSERT_EQ(0, mshv_test_vp_set_entry(vp_fd, MSHV_TEST_CODE_GPA));
	ASSERT_EQ(0, mshv_test_vp_run(vp_fd, &run))
		TH_LOG("running CPUID leaf=%#x index=%#x: %s",
		       function, index, strerror(errno));
	memcpy(&message_type, run.msg_buf, sizeof(message_type));
	ASSERT_EQ(MSHV_TEST_IO_INTERCEPT, message_type) {
		TH_LOG("CPUID leaf=%#x index=%#x", function, index);
		mshv_test_log_exit(_metadata, &run);
	}
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
	ASSERT_EQ(MSHV_TEST_IO_VALUE, (__u8)reg.value.reg64);
	ASSERT_EQ(1U, control->completed);
	ASSERT_EQ(function, control->function);
	ASSERT_EQ(index, control->index);
}

struct mshv_test_cpuid_target {
	struct mshv_test_cpuid_control reference;
	struct mshv_test_cpuid_control target;
};

static inline bool cpuid_find_subleaf_pair(struct __test_metadata *_metadata,
					   int vp_fd,
					   struct mshv_test_cpuid_control *control,
					   struct mshv_test_cpuid_target *pair)
{
	const __u32 candidates[] = { 7, 4 };
	__u32 max_basic;
	size_t i;

	cpuid_run_guest(_metadata, vp_fd, control, 0, 0);
	max_basic = control->eax;
	TH_LOG("guest CPUID(0,0): eax=%#x ebx=%#x ecx=%#x edx=%#x",
	       control->eax, control->ebx, control->ecx, control->edx);
	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		__u32 function = candidates[i];

		if (max_basic < function)
			continue;
		cpuid_run_guest(_metadata, vp_fd, control, function, 0);
		TH_LOG("guest CPUID(%#x,0): eax=%#x ebx=%#x ecx=%#x edx=%#x",
		       function, control->eax, control->ebx, control->ecx, control->edx);
		/* Leaf seven advertises a maximum; leaf four terminates at cache type zero. */
		if ((function == 7 && control->eax < 1) ||
		    (function == 4 && !(control->eax & 0x1f)))
			continue;
		pair->reference = *control;
		cpuid_run_guest(_metadata, vp_fd, control, function, 1);
		TH_LOG("guest CPUID(%#x,1): eax=%#x ebx=%#x ecx=%#x edx=%#x",
		       function, control->eax, control->ebx, control->ecx, control->edx);
		if (function == 4 && !(control->eax & 0x1f))
			continue;
		pair->target = *control;
		return true;
	}
	return false;
}

static inline void cpuid_expect_result(struct __test_metadata *_metadata,
				       const struct mshv_get_vp_cpuid_values *original,
				       const struct mshv_get_vp_cpuid_values *result,
				       const struct mshv_test_cpuid_control *expected)
{
	EXPECT_EQ(expected->eax, result->eax)
		TH_LOG("CPUID leaf=%#x index=%#x EAX", original->function, original->index);
	EXPECT_EQ(expected->ebx, result->ebx)
		TH_LOG("CPUID leaf=%#x index=%#x EBX", original->function, original->index);
	EXPECT_EQ(expected->ecx, result->ecx)
		TH_LOG("CPUID leaf=%#x index=%#x ECX", original->function, original->index);
	EXPECT_EQ(expected->edx, result->edx)
		TH_LOG("CPUID leaf=%#x index=%#x EDX", original->function, original->index);
	EXPECT_EQ(original->function, result->function);
	EXPECT_EQ(original->index, result->index);
	EXPECT_EQ(original->xfem, result->xfem);
	EXPECT_EQ(original->xss, result->xss);
}

static inline void cpuid_expect_guest_result(struct __test_metadata *_metadata,
					     int vp_fd,
					     struct mshv_test_cpuid_control *control,
					     const struct mshv_test_cpuid_control *expected)
{
	cpuid_run_guest(_metadata, vp_fd, control, expected->function, expected->index);
	EXPECT_EQ(expected->eax, control->eax)
		TH_LOG("guest CPUID leaf=%#x index=%#x EAX", expected->function, expected->index);
	EXPECT_EQ(expected->ebx, control->ebx)
		TH_LOG("guest CPUID leaf=%#x index=%#x EBX", expected->function, expected->index);
	EXPECT_EQ(expected->ecx, control->ecx)
		TH_LOG("guest CPUID leaf=%#x index=%#x ECX", expected->function, expected->index);
	EXPECT_EQ(expected->edx, control->edx)
		TH_LOG("guest CPUID leaf=%#x index=%#x EDX", expected->function, expected->index);
}

static inline bool msr_set_default_action(struct __test_metadata *_metadata,
					   struct mshv_test_vm *vm, __u32 action)
{
	struct mshv_partition_property property = {
		.property_code = MSHV_TEST_PROPERTY_MSR_ACTION,
	};
	__u16 status = UINT16_MAX;
	int ret, error;

	ret = mshv_test_vm_set_msr_action(vm, action, &status);
	error = errno;
	/* Unknown property, unavailable policy value, or unavailable feature. */
	if (ret < 0 && (status == 0x9 || status == 0xa || status == 0x1e)) {
		TH_LOG("MSR default action %u unavailable: status=%#x errno=%d",
		       action, status, error);
		return false;
	}
	ASSERT_EQ(0, ret)
		TH_LOG("setting MSR default action %u: status=%#x errno=%d (%s)",
		       action, status, error, strerror(error));
	ASSERT_EQ(0, status);
	ASSERT_EQ(0, ioctl(vm->partition_fd, MSHV_GET_PARTITION_PROPERTY, &property))
		TH_LOG("reading MSR default action: %s", strerror(errno));
	ASSERT_EQ((__u64)action, property.property_value);
	return true;
}

static inline void msr_new_vp(struct __test_metadata *_metadata,
			       struct mshv_test_vm *vm, int *vp_fd, __u32 *vp_index)
{
	struct mshv_create_vp create;
	int ret;

	if (*vp_fd >= 0) {
		ret = close(*vp_fd);
		*vp_fd = -1;
		ASSERT_EQ(0, ret);
		/* Closing a VP fd does not free its index until partition teardown. */
		(*vp_index)++;
	}
	create = (struct mshv_create_vp) { .vp_index = *vp_index };
	*vp_fd = ioctl(vm->partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(*vp_fd, 0)
		TH_LOG("creating MSR VP%u: %s", *vp_index, strerror(errno));
	ASSERT_EQ(0, mshv_test_vp_setup(*vp_fd, MSHV_TEST_CODE_GPA,
				      MSHV_TEST_CONTROL_GPA))
		TH_LOG("initializing MSR VP%u: %s", *vp_index, strerror(errno));
}

/* Return true only for an intercepted #GP at the requested MSR instruction. */
static inline bool msr_run_guest(struct __test_metadata *_metadata,
				  int vp_fd, __u32 vp_index,
				  struct mshv_test_msr_control *control,
				  __u32 index, bool write, __u64 value)
{
	const unsigned char *entry = write ? mshv_guest_msr_write : mshv_guest_msr_read;
	const unsigned char *instruction = write ? mshv_guest_msr_wrmsr : mshv_guest_msr_rdmsr;
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };
	struct mshv_test_exception_exit message;
	struct mshv_run_vp run;
	bool fault;

	*control = (struct mshv_test_msr_control) {
		.index = index,
		.value_low = value,
		.value_high = value >> 32,
		.result_low = MSHV_TEST_POISON_U32,
		.result_high = MSHV_TEST_POISON_U32_ALT,
	};
	ASSERT_EQ(0, mshv_test_vp_set_entry(vp_fd, MSHV_TEST_CODE_GPA +
					  (entry - mshv_guest_msr_start)));
	ASSERT_EQ(0, mshv_test_vp_run(vp_fd, &run))
		TH_LOG("VP%u %s MSR=%#x: %s", vp_index,
		       write ? "WRMSR" : "RDMSR", index, strerror(errno));
	memcpy(&message, run.msg_buf, sizeof(message));
	fault = message.message_type == MSHV_TEST_EXCEPTION_INTERCEPT;
	if (fault) {
		ASSERT_GE(message.payload_size, sizeof(message.payload));
		ASSERT_EQ(MSHV_TEST_EXCEPTION_GP, message.payload.vector);
		ASSERT_EQ((__u64)MSHV_TEST_CODE_GPA, message.payload.cs.base);
		ASSERT_EQ((__u64)(instruction - mshv_guest_msr_start), message.payload.rip);
		ASSERT_EQ(0U, message.payload.exception_info & 2U);
		if (message.payload.exception_info & 1U)
			ASSERT_EQ(0U, message.payload.error_code);
		ASSERT_EQ(0U, control->completed);
	} else {
		ASSERT_EQ(MSHV_TEST_IO_INTERCEPT, message.message_type) {
			TH_LOG("VP%u %s MSR=%#x: unexpected exit", vp_index,
			       write ? "WRMSR" : "RDMSR", index);
			mshv_test_log_exit(_metadata, &run);
		}
		ASSERT_GE(message.payload_size, sizeof(message.payload.vp_index));
		ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
		ASSERT_EQ(MSHV_TEST_IO_VALUE, (__u8)reg.value.reg64);
		ASSERT_EQ(1U, control->completed);
	}
	ASSERT_EQ(vp_index, message.payload.vp_index);
	EXPECT_EQ(index, control->index);
	EXPECT_EQ((__u32)value, control->value_low);
	EXPECT_EQ((__u32)(value >> 32), control->value_high);
	if (write || fault) {
		EXPECT_EQ(MSHV_TEST_POISON_U32, control->result_low);
		EXPECT_EQ(MSHV_TEST_POISON_U32_ALT, control->result_high);
	}
	TH_LOG("VP%u %s MSR=%#x: %s, result=%#x:%#x", vp_index,
	       write ? "WRMSR" : "RDMSR", index, fault ? "#GP" : "completed",
	       control->result_high, control->result_low);
	return fault;
}

static inline void msr_expect_read_zero(struct __test_metadata *_metadata,
					 int vp_fd, __u32 vp_index,
					 struct mshv_test_msr_control *control,
					 __u32 index)
{
	ASSERT_FALSE(msr_run_guest(_metadata, vp_fd, vp_index, control, index, false, 0));
	EXPECT_EQ(0U, control->result_low);
	EXPECT_EQ(0U, control->result_high);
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
/* Expect that the VP has received an interrupt and handled it. */
static inline void mshv_test_expect_interrupt(struct __test_metadata *_metadata,
					       struct mshv_test_runner *runner)
{
	struct mshv_test_vp *vp = runner->vp;
	struct mshv_test_interrupt_control *control = (void *)vp->control;
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_RIP },
		{ .name = MSHV_TEST_REG_CS },
	};
	struct mshv_vp_registers args = { .count = ARRAY_SIZE(regs), .regs = regs };

	ASSERT_EQ(0, mshv_test_vp_run_wait_done(runner, 2000))
		TH_LOG("waiting for interrupt handler: %s", strerror(errno));
	ASSERT_EQ(0, mshv_test_loop_stop_and_join(runner, 2000));
	ASSERT_EQ(0, runner->result)
		TH_LOG("interrupt RUN failed: %s", strerror(runner->error));
	mshv_test_expect_io(_metadata, vp, &runner->exit);
	ASSERT_EQ(0, ioctl(vp->fd, MSHV_GET_VP_REGISTERS, &args));
	EXPECT_EQ((__u64)(mshv_guest_interrupt_exit - mshv_guest_interrupt_start),
		  regs[0].value.reg64);
	EXPECT_EQ((__u64)MSHV_TEST_CODE_GPA, regs[1].value.segment.base);
	EXPECT_EQ(1U, control->loop.started);
	EXPECT_EQ(1U, control->count);
	EXPECT_EQ((__u32)MSHV_TEST_INTERRUPT_VECTOR, control->vector)
		TH_LOG("unexpected handler marker %#x", control->vector);
}

static inline void ioeventfd_run_guest(struct __test_metadata *_metadata,
				       struct mshv_test_runner *runner,
				       const unsigned char *entry)
{
	struct mshv_test_vp *vp = runner->vp;
	struct mshv_test_ioeventfd_control *control = (void *)vp->control;
	const __u32 value = control->value;
	const size_t rip = entry - mshv_guest_ioeventfd_start;

	ASSERT_EQ(0, mshv_test_vp_set_entry(vp->fd, MSHV_TEST_CODE_GPA + rip));
	ASSERT_EQ(0, mshv_test_vp_run_start(runner, vp));
	ASSERT_EQ(0, mshv_test_vp_run_wait_done(runner, MSHV_TEST_IOEVENTFD_TIMEOUT_MS))
		TH_LOG("waiting for IOEVENTFD guest at RIP %#zx: %s", rip, strerror(errno));
	ASSERT_EQ(0, mshv_test_loop_stop_and_join(runner, MSHV_TEST_IOEVENTFD_TIMEOUT_MS));
	ASSERT_EQ(0, runner->result)
		TH_LOG("IOEVENTFD RUN failed: %s", strerror(runner->error));
	EXPECT_EQ(1U, control->loop.started);
	EXPECT_EQ(value, control->value);
}

static inline void ioeventfd_expect_completion(struct __test_metadata *_metadata,
					       struct mshv_test_runner *runner)
{
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_RIP },
		{ .name = MSHV_TEST_REG_CS },
	};
	struct mshv_vp_registers args = { .count = ARRAY_SIZE(regs), .regs = regs };

	mshv_test_expect_io(_metadata, runner->vp, &runner->exit);
	ASSERT_EQ(0, ioctl(runner->vp->fd, MSHV_GET_VP_REGISTERS, &args));
	EXPECT_EQ((__u64)(mshv_guest_ioeventfd_exit - mshv_guest_ioeventfd_start),
		  regs[0].value.reg64);
	EXPECT_EQ((__u64)MSHV_TEST_CODE_GPA, regs[1].value.segment.base);
}

static inline void ioeventfd_expect_fault(struct __test_metadata *_metadata,
					  struct mshv_test_runner *runner,
					  const unsigned char *store)
{
	struct mshv_test_memory_exit memory;

	memcpy(&memory, runner->exit.msg_buf, sizeof(memory));
	ASSERT_EQ(MSHV_TEST_UNMAPPED_GPA, memory.message_type) {
		TH_LOG("expected an unmapped IOEVENTFD write");
		mshv_test_log_exit(_metadata, &runner->exit);
	}
	ASSERT_GE(memory.payload_size, sizeof(memory.payload));
	EXPECT_EQ(0U, memory.payload.vp_index);
	EXPECT_EQ(MSHV_TEST_ACCESS_WRITE, memory.payload.access_type);
	EXPECT_EQ((__u64)MSHV_TEST_IOEVENTFD_GPA, memory.payload.gpa);
	EXPECT_EQ((__u64)MSHV_TEST_CODE_GPA, memory.payload.cs.base);
	EXPECT_EQ((__u64)(store - mshv_guest_ioeventfd_start), memory.payload.rip);
	EXPECT_EQ(runner->vp->expected_exits, runner->vp->control->exits);
}

static inline void ioeventfd_expect_notification(struct __test_metadata *_metadata,
						 int fd, bool signaled)
{
	struct pollfd event = { .fd = fd, .events = POLLIN };
	struct timespec start, now;
	int timeout = MSHV_TEST_IOEVENTFD_TIMEOUT_MS;
	int64_t elapsed_ms;
	__u64 value;
	int ret;

	ASSERT_EQ(0, clock_gettime(CLOCK_MONOTONIC, &start));
	for (;;) {
		ret = poll(&event, 1, timeout);
		if (ret >= 0)
			break;
		ASSERT_EQ(EINTR, errno)
			TH_LOG("polling IOEVENTFD: %s", strerror(errno));
		ASSERT_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
		elapsed_ms = (now.tv_sec - start.tv_sec) * 1000LL +
			     (now.tv_nsec - start.tv_nsec) / 1000000;
		if (elapsed_ms >= MSHV_TEST_IOEVENTFD_TIMEOUT_MS) {
			ret = 0;
			event.revents = 0;
			break;
		}
		timeout = MSHV_TEST_IOEVENTFD_TIMEOUT_MS - elapsed_ms;
	}
	ASSERT_EQ(signaled ? 1 : 0, ret)
		TH_LOG("IOEVENTFD notification %s", signaled ? "missing" : "unexpected");
	ASSERT_EQ(signaled ? POLLIN : 0, event.revents);
	if (signaled) {
		ASSERT_EQ((ssize_t)sizeof(value), read(fd, &value, sizeof(value)));
		EXPECT_EQ(1ULL, value);
	}
	errno = 0;
	EXPECT_EQ(-1, read(fd, &value, sizeof(value)));
	EXPECT_EQ(EAGAIN, errno);
}

/* Load the guest program into the VM and install I/O intercepts. */
static inline void scrub_load_program(struct __test_metadata *_metadata,
				      struct mshv_test_vm *vm, bool loop)
{
	struct mshv_test_program program = {
		.start = loop ? mshv_guest_loop_start : mshv_guest_io_start,
		.size = loop ? (size_t)(mshv_guest_loop_end - mshv_guest_loop_start) :
			       (size_t)(mshv_guest_io_end - mshv_guest_io_start),
	};

	ASSERT_EQ(0, mshv_test_vm_load_program(vm, &program, MSHV_TEST_CODE_GPA));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(vm));
}

static inline void scrub_expect_vp_state(struct __test_metadata *_metadata, int vp_fd)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RIP };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };

	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
}

static inline void scrub_expect_busy(struct __test_metadata *_metadata,
				     struct mshv_test_vm *vm,
				     struct mshv_test_runner *runner)
{
	int64_t start = mshv_test_now_ms(), now;
	int ret, error;

	ASSERT_GE(start, 0);
	do {
		ASSERT_EQ(0, __atomic_load_n(&runner->done, __ATOMIC_ACQUIRE));
		ret = ioctl(vm->partition_fd, MSHV_SCRUB_PARTITION, 0);
		error = errno;
		if (ret < 0 && error == EBUSY)
			return;
		ASSERT_EQ(0, ret)
			TH_LOG("unexpected scrub error: %s", strerror(error));
		usleep(1000);
		now = mshv_test_now_ms();
		ASSERT_GE(now, 0);
	} while (now - start < 2000);
	ASSERT_TRUE(false) TH_LOG("did not observe scrub overlapping RUN");
}

static inline void scrub_stop_and_resume(struct __test_metadata *_metadata,
					 struct mshv_test_vm *vm,
					 struct mshv_test_runner *runner)
{
	struct mshv_test_vp *vp = runner->vp;
	struct mshv_run_vp exit;

	ASSERT_EQ(0, mshv_test_loop_stop_and_join(runner, 2000))
		TH_LOG("stopping guest loop: %s", strerror(errno));
	ASSERT_EQ(0, runner->result)
		TH_LOG("guest RUN failed: %s", strerror(runner->error));
	mshv_test_expect_io(_metadata, vp, &runner->exit);
	ASSERT_EQ(0, ioctl(vm->partition_fd, MSHV_SCRUB_PARTITION, 0));
	__atomic_store_n(&vp->control->started, 0, __ATOMIC_RELEASE);
	/* Keep stop set, so the restarted loop immediately exits through I/O. */
	ASSERT_EQ(0, mshv_test_vp_setup(vp->fd, vm->code_gpa, vp->control_gpa));
	ASSERT_EQ(0, mshv_test_vp_run(vp->fd, &exit));
	mshv_test_expect_io(_metadata, vp, &exit);
	ASSERT_EQ(1U, __atomic_load_n(&vp->control->started, __ATOMIC_ACQUIRE));
}
#endif

#endif
