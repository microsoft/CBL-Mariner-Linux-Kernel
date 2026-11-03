/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_VP_H
#define MSHV_SELFTEST_VP_H

#include "mshv_helpers.h"

#if defined(__x86_64__)
/* Wire layout from include/hyperv/hvhdk.h; intercept type from hvgdk_mini.h. */
#define MSHV_TEST_INTERCEPT_TYPE_CPUID	2

struct mshv_test_cpuid_override {
	__u32 function;
	__u32 index;
	__u8 subleaf_specific;
	__u8 always_override;
	__u16 padding;
	__u32 eax, eax_mask;
	__u32 ebx, ebx_mask;
	__u32 ecx, ecx_mask;
	__u32 edx, edx_mask;
} __attribute__((packed));

_Static_assert(sizeof(struct mshv_test_cpuid_override) == 44, "CPUID override ABI");
_Static_assert(offsetof(struct mshv_test_cpuid_override, index) == 4,
	       "CPUID override index offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, subleaf_specific) == 8,
	       "CPUID override subleaf flag offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, always_override) == 9,
	       "CPUID override always flag offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, eax) == 12,
	       "CPUID override EAX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, ebx) == 20,
	       "CPUID override EBX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, ecx) == 28,
	       "CPUID override ECX offset");
_Static_assert(offsetof(struct mshv_test_cpuid_override, edx) == 36,
	       "CPUID override EDX offset");
_Static_assert(sizeof(struct mshv_test_cpuid_override) <=
	       sizeof(((struct mshv_register_intercept_result *)0)->parameters),
	       "CPUID override fits registration request");

/* mshv.h only forward-declares this enum; mirror include/hyperv/hvhdk.h. */
enum hv_translate_gva_result_code {
	HV_TRANSLATE_GVA_SUCCESS = 0,
	HV_TRANSLATE_GVA_PAGE_NOT_PRESENT = 1,
	HV_TRANSLATE_GVA_PRIVILEGE_VIOLATION = 2,
	HV_TRANSLATE_GVA_INVALID_PAGE_TABLE_FLAGS = 3,
	HV_TRANSLATE_GVA_GPA_UNMAPPED = 4,
	HV_TRANSLATE_GVA_GPA_NO_READ_ACCESS = 5,
	HV_TRANSLATE_GVA_GPA_NO_WRITE_ACCESS = 6,
	HV_TRANSLATE_GVA_GPA_ILLEGAL_OVERLAY_ACCESS = 7,
	HV_TRANSLATE_GVA_INTERCEPT = 8,
	HV_TRANSLATE_GVA_GPA_UNACCEPTED = 9,
};

/* TLFS HV_TRANSLATE_GVA_CONTROL_FLAGS. */
#define MSHV_TEST_TRANSLATE_READ		0x0001
#define MSHV_TEST_TRANSLATE_WRITE		0x0002
#define MSHV_TEST_TRANSLATE_EXECUTE	0x0004
#define MSHV_TEST_TRANSLATE_SUPERVISOR	0x0040
#define MSHV_TEST_TRANSLATE_USER		0x0080

_Static_assert(sizeof(enum hv_translate_gva_result_code) == 4,
	       "translation result ABI");

/*
 * The register ABI is not exported by mshv.h. These wire layouts match
 * include/hyperv/hvgdk_mini.h; the register names are defined by the TLFS:
 * https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/datatypes/hv_register_name
 */
enum mshv_test_x64_register {
	MSHV_TEST_REG_INTERNAL_ACTIVITY_STATE = 0x00000004,
	MSHV_TEST_REG_RAX = 0x00020000,
	MSHV_TEST_REG_RIP = 0x00020010,
	MSHV_TEST_REG_RFLAGS = 0x00020011,
	MSHV_TEST_REG_CR0 = 0x00040000,
	MSHV_TEST_REG_CR3 = 0x00040002,
	MSHV_TEST_REG_CR4 = 0x00040003,
	MSHV_TEST_REG_XFEM = 0x00040005,
	MSHV_TEST_REG_ES = 0x00060000,
	MSHV_TEST_REG_CS = 0x00060001,
	MSHV_TEST_REG_SS = 0x00060002,
	MSHV_TEST_REG_DS = 0x00060003,
	MSHV_TEST_REG_FS = 0x00060004,
	MSHV_TEST_REG_GS = 0x00060005,
	MSHV_TEST_REG_EFER = 0x00080001,
};

struct mshv_test_segment {
	__u64 base;
	__u32 limit;
	__u16 selector;
	__u16 attributes;
};

struct hv_register_assoc {
	__u32 name;
	__u32 reserved1;
	__u64 reserved2;
	union {
		__u64 reg64;
		struct mshv_test_segment segment;
	} value;
} __attribute__((packed));

struct mshv_test_memory_exit {
	__u32 message_type;
	__u8 payload_size;
	__u8 message_flags;
	__u16 reserved;
	__u64 sender;
	struct {
		__u32 vp_index;
		__u8 instruction_length;
		__u8 access_type;
		__u16 execution_state;
		struct mshv_test_segment cs;
		__u64 rip;
		__u64 rflags;
		__u32 cache_type;
		__u8 instruction_byte_count;
		__u8 access_info;
		__u8 tpr_priority;
		__u8 reserved;
		__u64 gva;
		__u64 gpa;
		__u8 instruction_bytes[16];
	} payload;
};

_Static_assert(sizeof(struct hv_register_assoc) == 32, "register ABI");
_Static_assert(sizeof(struct mshv_test_memory_exit) == 96, "memory exit ABI");

#define MSHV_TEST_GPA_INTERCEPT		0x80000001U
#define MSHV_TEST_UNMAPPED_GPA		0x80000000U
#define MSHV_TEST_IO_INTERCEPT		0x80010000U

struct mshv_test_vp {
	struct mshv_test_vm *vm;
	int fd;
	struct mshv_test_loop_control *control;
	__u64 control_gpa;
	__u32 expected_exits;
	bool control_registered;
};

struct mshv_test_runner {
	struct mshv_test_vp *vp;
	pthread_t thread;
	struct mshv_run_vp exit;
	int result;
	int error;
	int done;
	bool active;
};

int mshv_test_vp_set_entry(int vp_fd, __u64 entry_gpa);
int mshv_test_vp_setup(int vp_fd, __u64 entry_gpa, __u64 data_gpa);
int mshv_test_vp_setup_paging32(int vp_fd, __u64 page_directory_gpa);
int mshv_test_vp_init(struct mshv_test_vp *vp, struct mshv_test_vm *vm,
		      __u32 index, __u64 entry_gpa, __u64 control_gpa);
int mshv_test_vp_destroy(struct mshv_test_vp *vp);
int mshv_test_vp_run(int vp_fd, struct mshv_run_vp *exit);
int mshv_test_vp_run_start(struct mshv_test_runner *runner,
			   struct mshv_test_vp *vp);
int mshv_test_loop_wait_started(struct mshv_test_runner *runner,
				unsigned int timeout_ms);
int mshv_test_loop_stop_and_join(struct mshv_test_runner *runner,
				 unsigned int timeout_ms);
#endif

#endif
