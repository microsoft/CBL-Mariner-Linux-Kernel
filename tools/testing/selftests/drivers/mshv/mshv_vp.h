/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_VP_H
#define MSHV_SELFTEST_VP_H

#include "mshv_helpers.h"

#if defined(__x86_64__)
/* Wire layout from include/hyperv/hvhdk.h; intercept type from hvgdk_mini.h. */
#define MSHV_TEST_INTERCEPT_TYPE_CPUID	2

struct mshv_test_msr_policy {
	__u32 msr_index;
	__u32 access_type;
	__u32 action;
};

#define MSHV_TEST_INTERCEPT_TYPE_MSR_INDEX	12
#define MSHV_TEST_ANY_VP				((__u32)-1)
#define MSHV_TEST_HVCALL_REGISTER_INTERCEPT_RESULT	0x0091

_Static_assert(sizeof(struct mshv_test_msr_policy) == 12, "MSR policy ABI");
_Static_assert(offsetof(struct mshv_test_msr_policy, access_type) == 4,
	       "MSR policy access offset");
_Static_assert(offsetof(struct mshv_test_msr_policy, action) == 8,
	       "MSR policy action offset");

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

/*
 * MSR-index results are partition-wide (HV_ANY_VP). The legacy VP ioctl
 * supplies an individual VP index, so use this input with MSHV_ROOT_HVCALL.
 */
struct mshv_test_register_intercept_input {
	__u64 partition_id;
	__u32 vp_index;
	__u32 intercept_type;
	union {
		struct mshv_test_cpuid_override cpuid;
		struct mshv_test_msr_policy msr;
	} parameters;
} __attribute__((packed));

_Static_assert(sizeof(struct mshv_test_register_intercept_input) == 60,
	       "register intercept hypercall input ABI");
_Static_assert(offsetof(struct mshv_test_register_intercept_input, vp_index) == 8,
	       "register intercept VP offset");
_Static_assert(offsetof(struct mshv_test_register_intercept_input, intercept_type) == 12,
	       "register intercept type offset");
_Static_assert(offsetof(struct mshv_test_register_intercept_input, parameters) == 16,
	       "register intercept parameters offset");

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
	MSHV_TEST_REG_PENDING_INTERRUPTION = 0x00010002,
	MSHV_TEST_REG_RAX = 0x00020000,
	MSHV_TEST_REG_RSP = 0x00020004,
	MSHV_TEST_REG_RIP = 0x00020010,
	MSHV_TEST_REG_RFLAGS = 0x00020011,
	MSHV_TEST_REG_CR0 = 0x00040000,
	MSHV_TEST_REG_CR3 = 0x00040002,
	MSHV_TEST_REG_CR4 = 0x00040003,
	MSHV_TEST_REG_CR8 = 0x00040004,
	MSHV_TEST_REG_XFEM = 0x00040005,
	MSHV_TEST_REG_ES = 0x00060000,
	MSHV_TEST_REG_CS = 0x00060001,
	MSHV_TEST_REG_SS = 0x00060002,
	MSHV_TEST_REG_DS = 0x00060003,
	MSHV_TEST_REG_FS = 0x00060004,
	MSHV_TEST_REG_GS = 0x00060005,
	MSHV_TEST_REG_IDTR = 0x00070000,
	MSHV_TEST_REG_EFER = 0x00080001,
	MSHV_TEST_REG_APIC_BASE = 0x00080003,
};

#define MSHV_TEST_INTERRUPT_FIXED_EDGE_PHYSICAL	0ULL
#define MSHV_TEST_APIC_BASE_ENABLE		(1ULL << 11)
#define MSHV_TEST_APIC_SOFTWARE_ENABLE		(1U << 8)
#define MSHV_TEST_APIC_SPURIOUS_VECTOR		0xff
#define MSHV_TEST_APIC_BANKS			8
#define MSHV_TEST_XAPIC_ID_SHIFT			24

/*
 * Prefix of hv_local_interrupt_controller_state, not an xAPIC MMIO image.
 * Layout matches rust-vmm/mshv mshv-bindings/src/x86_64/bindings.rs.
 * GET/SET_VP_STATE transfers a full page; preserve the unmodeled tail.
 */
struct mshv_test_lapic_state {
	__u32 apic_id;
	__u32 apic_version;
	__u32 apic_ldr;
	__u32 apic_dfr;
	__u32 apic_spurious;
	__u32 apic_isr[MSHV_TEST_APIC_BANKS];
	__u32 apic_tmr[MSHV_TEST_APIC_BANKS];
	__u32 apic_irr[MSHV_TEST_APIC_BANKS];
};

_Static_assert(sizeof(struct mshv_test_lapic_state) == 116, "LAPIC state prefix ABI");
_Static_assert(offsetof(struct mshv_test_lapic_state, apic_spurious) == 16,
	       "LAPIC spurious register offset");
_Static_assert(offsetof(struct mshv_test_lapic_state, apic_isr) == 20,
	       "LAPIC ISR offset");
_Static_assert(offsetof(struct mshv_test_lapic_state, apic_irr) == 84,
	       "LAPIC IRR offset");

struct mshv_test_interrupt_state {
	__u64 pending;
	__u32 irr[MSHV_TEST_APIC_BANKS];
	__u32 isr[MSHV_TEST_APIC_BANKS];
};

struct mshv_test_segment {
	__u64 base;
	__u32 limit;
	__u16 selector;
	__u16 attributes;
};

struct mshv_test_table {
	__u16 pad[3];
	__u16 limit;
	__u64 base;
};

struct hv_register_assoc {
	__u32 name;
	__u32 reserved1;
	__u64 reserved2;
	union {
		__u64 reg64;
		struct mshv_test_segment segment;
		struct mshv_test_table table;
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

/*
 * Prefix of HV_X64_EXCEPTION_INTERCEPT_MESSAGE, including the message header.
 * The remaining exception payload is not needed to identify an MSR fault.
 */
struct mshv_test_exception_exit {
	__u32 message_type;
	__u8 payload_size;
	__u8 message_flags;
	__u16 reserved;
	__u64 sender;
	struct {
		__u32 vp_index;
		__u8 instruction_length_and_cr8;
		__u8 access_type;
		__u16 execution_state;
		struct mshv_test_segment cs;
		__u64 rip;
		__u64 rflags;
		__u16 vector;
		__u8 exception_info;
		__u8 instruction_byte_count;
		__u32 error_code;
	} payload;
};

_Static_assert(sizeof(struct hv_register_assoc) == 32, "register ABI");
_Static_assert(sizeof(struct mshv_test_table) == 16, "table register ABI");
_Static_assert(offsetof(struct mshv_test_table, limit) == 6, "table limit offset");
_Static_assert(offsetof(struct mshv_test_table, base) == 8, "table base offset");
_Static_assert(sizeof(struct mshv_test_memory_exit) == 96, "memory exit ABI");
_Static_assert(sizeof(struct mshv_test_exception_exit) == 64, "exception exit prefix ABI");
_Static_assert(offsetof(struct mshv_test_exception_exit, payload.vector) == 56,
	       "exception vector offset");
_Static_assert(offsetof(struct mshv_test_exception_exit, payload.error_code) == 60,
	       "exception error code offset");

#define MSHV_TEST_GPA_INTERCEPT		0x80000001U
#define MSHV_TEST_UNMAPPED_GPA		0x80000000U
#define MSHV_TEST_IO_INTERCEPT		0x80010000U
#define MSHV_TEST_EXCEPTION_INTERCEPT	0x80010003U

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
int mshv_test_vp_setup_interrupts(int vp_fd, __u64 ivt_gpa, __u32 *apic_id,
				 const char **step);
int mshv_test_vp_get_interrupt_state(int vp_fd, struct mshv_test_interrupt_state *state,
				    const char **step);
int mshv_test_vp_init(struct mshv_test_vp *vp, struct mshv_test_vm *vm,
		      __u32 index, __u64 entry_gpa, __u64 control_gpa);
int mshv_test_vp_destroy(struct mshv_test_vp *vp);
int mshv_test_vp_run(int vp_fd, struct mshv_run_vp *exit);
/* Select an entry and run once; leave exit interpretation to the caller. */
int mshv_test_vp_run_at(int vp_fd, __u64 entry_gpa, struct mshv_run_vp *exit,
			const char **step);
int mshv_test_vp_run_start(struct mshv_test_runner *runner,
			   struct mshv_test_vp *vp);
int mshv_test_vp_run_wait_done(struct mshv_test_runner *runner, unsigned int timeout_ms);
int mshv_test_loop_wait_started(struct mshv_test_runner *runner,
				unsigned int timeout_ms);
int mshv_test_loop_stop_and_join(struct mshv_test_runner *runner,
				 unsigned int timeout_ms);
#endif

#endif
