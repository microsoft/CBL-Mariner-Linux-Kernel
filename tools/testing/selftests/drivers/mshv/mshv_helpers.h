/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MSHV_SELFTEST_HELPERS_H
#define MSHV_SELFTEST_HELPERS_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "guest.h"

/*
 * mshv.h references a non-UAPI Hyper-V SNP type. Mirror its packed wire
 * layout from include/hyperv/hvhdk_mini.h; these tests do not use SNP.
 */
union hv_partition_complete_isolated_import_data {
	__u64 reserved;
	struct {
		__u8 id_block[96];
		__u8 id_auth_info[4096];
		__u8 host_data[32];
		__u8 id_block_enabled;
		__u8 author_key_enabled;
	} __attribute__((packed)) psp_parameters;
} __attribute__((packed));

#include <linux/mshv.h>

#define MSHV_PATH "/dev/mshv"

/* Exclusive upper bound for the tests' real-mode low-memory layout. */
#define MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT 0x100000ULL

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

struct irqfd_writer {
	pthread_barrier_t *barrier;
	int event_fd;
	int error;
	int iterations;
};

void *write_irqfd(void *data);
int create_partition(int mshv_fd, __u64 flags);
int create_initialized_partition(int mshv_fd, __u64 flags);
int create_cow_file(off_t size);

/*
 * A private tracefs instance recording mshv_handle_gpa_intercept events,
 * isolated from the global trace buffer and from other tracing users.
 */
struct mshv_test_gpa_trace {
	char dir[96];
};

int mshv_test_gpa_trace_create(struct mshv_test_gpa_trace *trace);
void mshv_test_gpa_trace_destroy(struct mshv_test_gpa_trace *trace);
int mshv_test_gpa_trace_clear(const struct mshv_test_gpa_trace *trace);
/* Count recorded intercepts of @access ('R', 'W' or 'X') on @gfn. */
int mshv_test_gpa_trace_count(const struct mshv_test_gpa_trace *trace,
			      __u64 gfn, char access);

/* Return poll's readiness count or -1; retry EINTR within the original timeout. */
int mshv_test_wait_readable(int fd, int timeout_ms, short *revents);
int64_t mshv_test_now_ms(void);

struct mshv_test_alloc_site {
	char *tag;
	long long bytes;
	long long calls;
	bool shared_deposit;
};

struct mshv_test_alloc_snapshot {
	struct mshv_test_alloc_site *sites;
	size_t count;
};

/* Snapshots must initially be zeroed; reads replace their previous contents. */
int mshv_test_parse_allocinfo(FILE *stream,
			    struct mshv_test_alloc_snapshot *snapshot);
int mshv_test_read_allocinfo(struct mshv_test_alloc_snapshot *snapshot);
void mshv_test_free_allocinfo(struct mshv_test_alloc_snapshot *snapshot);
const struct mshv_test_alloc_site *
mshv_test_find_alloc_site(const struct mshv_test_alloc_snapshot *snapshot,
			 const char *tag);
/* Shared Hyper-V deposit pools are diagnostic only, not a reclamation oracle. */
bool mshv_test_allocations_match(const struct mshv_test_alloc_snapshot *before,
				const struct mshv_test_alloc_snapshot *after);

#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)
int create_guest_memfd(int partition_fd, __u64 size, __u64 flags);
#endif

int enable_gpap_tracking(int partition_fd, __u16 *status);
bool gpap_tracking_unsupported(int err);
bool gpap_tracking_status_unsupported(__u16 status);

struct mshv_test_memory {
	struct mshv_user_mem_region region;
	void *addr;
	bool registered;
};

/* prefault touches every page before registration; otherwise leave it demand-paged. */
int mshv_test_memory_map(int partition_fd, struct mshv_test_memory *memory,
			 bool prefault);

#if defined(MSHV_GET_GPAP_RANGE_ACCESS)
int enable_gpap_range_tracking(int partition_fd, __u16 *status);

/* Hypercall result and repetition fields from asm-generic/hyperv-tlfs.h. */
static inline unsigned int mshv_test_hv_result(__u64 status)
{
	return status & 0xffff;
}

static inline unsigned int mshv_test_hv_repcomp(__u64 status)
{
	return (status >> 32) & 0xfff;
}
#endif

#if defined(__x86_64__)
#define MSHV_TEST_ACCESS_READ		0
#define MSHV_TEST_ACCESS_WRITE		1
#define MSHV_TEST_MSR_FAULT		0
#define MSHV_TEST_MSR_READ_ZERO		1
#define MSHV_TEST_EXCEPTION_GP		13
#define MSHV_TEST_PROPERTY_MSR_ACTION	0x00050017

struct mshv_test_vm {
	int partition_fd;
	void *code;
};

int mshv_test_vm_init(struct mshv_test_vm *vm, int mshv_fd);
/* Map the complete shared code image at MSHV_TEST_CODE_GPA. */
int mshv_test_vm_load_code(struct mshv_test_vm *vm);
int mshv_test_vm_install_io_intercept(struct mshv_test_vm *vm);
int mshv_test_vm_install_exception_intercept(struct mshv_test_vm *vm,
					     __u16 vector);
int mshv_test_vm_set_msr_action(struct mshv_test_vm *vm, __u32 action,
				__u16 *status);
int mshv_test_vm_destroy(struct mshv_test_vm *vm);
#endif

#endif
