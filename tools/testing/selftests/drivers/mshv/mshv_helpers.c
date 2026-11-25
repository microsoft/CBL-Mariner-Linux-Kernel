// SPDX-License-Identifier: GPL-2.0-only
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "mshv_helpers.h"

void mshv_test_free_allocinfo(struct mshv_test_alloc_snapshot *snapshot)
{
	size_t i;

	for (i = 0; i < snapshot->count; i++)
		free(snapshot->sites[i].tag);
	free(snapshot->sites);
	memset(snapshot, 0, sizeof(*snapshot));
}

const struct mshv_test_alloc_site *
mshv_test_find_alloc_site(const struct mshv_test_alloc_snapshot *snapshot,
			 const char *tag)
{
	size_t i;

	for (i = 0; i < snapshot->count; i++)
		if (!strcmp(snapshot->sites[i].tag, tag))
			return &snapshot->sites[i];
	return NULL;
}

int mshv_test_parse_allocinfo(FILE *stream,
			    struct mshv_test_alloc_snapshot *snapshot)
{
	struct mshv_test_alloc_site *sites, *site;
	char *line = NULL, *tag, *end, *next;
	long long bytes, calls;
	size_t capacity = 0, i;
	int error = EPROTO;

	mshv_test_free_allocinfo(snapshot);
	if (getline(&line, &capacity, stream) < 0)
		goto fail;
	if (strcmp(line, "allocinfo - version: 2.0\n")) {
		error = EOPNOTSUPP;
		goto fail;
	}

	while (getline(&line, &capacity, stream) >= 0) {
		if (line[0] == '#')
			continue;
		tag = strstr(line, "drivers/hv/mshv");
		if (!tag)
			tag = strstr(line, "drivers/hv/hv_proc.c:");
		if (!tag)
			continue;
		errno = 0;
		bytes = strtoll(line, &end, 10);
		calls = strtoll(end, &next, 10);
		if (errno || end == line || !isspace((unsigned char)*end) || next == end ||
		    bytes < 0 || calls < 0 || next >= tag)
			goto fail;
		while (isspace((unsigned char)*next))
			next++;
		/* Allow an absolute build path, but not a malformed numeric field. */
		if (next != tag && *next != '/')
			goto fail;
		if (strstr(tag, " accurate:no")) {
			error = EOPNOTSUPP;
			goto fail;
		}
		end = tag + strlen(tag);
		while (end > tag && isspace((unsigned char)end[-1]))
			*--end = '\0';
		if (!strstr(tag, ".c:") || !strstr(tag, " func:"))
			goto fail;
		for (i = 0; i < snapshot->count; i++)
			if (!strcmp(snapshot->sites[i].tag, tag))
				break;
		if (i == snapshot->count) {
			sites = realloc(snapshot->sites,
					(i + 1) * sizeof(*sites));
			if (!sites) {
				error = ENOMEM;
				goto fail;
			}
			snapshot->sites = sites;
			site = &sites[i];
			memset(site, 0, sizeof(*site));
			site->tag = strdup(tag);
			if (!site->tag) {
				error = ENOMEM;
				goto fail;
			}
			site->shared_deposit =
				strstr(tag, "drivers/hv/hv_proc.c:") &&
				!strcmp(strstr(tag, " func:") + 6,
					"hv_alloc_dep_pages");
			snapshot->count++;
		}
		site = &snapshot->sites[i];
		if (bytes > LLONG_MAX - site->bytes ||
		    calls > LLONG_MAX - site->calls)
			goto fail;
		site->bytes += bytes;
		site->calls += calls;
	}
	if (ferror(stream)) {
		error = EIO;
		goto fail;
	}
	free(line);
	if (snapshot->count)
		return 0;
	errno = ENODATA;
	return -1;

fail:
	if (ferror(stream))
		error = EIO;
	free(line);
	mshv_test_free_allocinfo(snapshot);
	errno = error;
	return -1;
}

int mshv_test_read_allocinfo(struct mshv_test_alloc_snapshot *snapshot)
{
	FILE *stream;
	int ret, error, enabled;

	stream = fopen("/proc/sys/vm/mem_profiling", "re");
	if (!stream)
		return -1;
	ret = fscanf(stream, "%d", &enabled);
	error = ferror(stream) ? EIO : EPROTO;
	if (fclose(stream))
		return -1;
	if (ret != 1 || enabled != 1) {
		errno = ret == 1 ? EOPNOTSUPP : error;
		return -1;
	}
	stream = fopen("/proc/allocinfo", "re");
	if (!stream)
		return -1;
	ret = mshv_test_parse_allocinfo(stream, snapshot);
	error = errno;
	if (fclose(stream) && !ret)
		return -1;
	errno = error;
	return ret;
}

bool mshv_test_allocations_match(const struct mshv_test_alloc_snapshot *before,
				const struct mshv_test_alloc_snapshot *after)
{
	const struct mshv_test_alloc_site *old, *site;
	size_t i;

	for (i = 0; i < after->count; i++) {
		site = &after->sites[i];
		if (site->shared_deposit)
			continue;
		old = mshv_test_find_alloc_site(before, site->tag);
		if (site->bytes != (old ? old->bytes : 0) ||
		    site->calls != (old ? old->calls : 0))
			return false;
	}
	for (i = 0; i < before->count; i++) {
		site = &before->sites[i];
		if (!site->shared_deposit && (site->bytes || site->calls) &&
		    !mshv_test_find_alloc_site(after, site->tag))
			return false;
	}
	return true;
}

int mshv_test_wait_readable(int fd, int timeout_ms, short *revents)
{
	struct pollfd event = { .fd = fd, .events = POLLIN };
	struct timespec start, now;
	int remaining = timeout_ms;
	int64_t elapsed_ms;
	int ret;

	*revents = 0;
	if (timeout_ms < 0) {
		errno = EINVAL;
		return -1;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &start))
		return -1;
	for (;;) {
		ret = poll(&event, 1, remaining);
		if (ret >= 0) {
			*revents = event.revents;
			return ret;
		}
		if (errno != EINTR)
			return -1;
		if (clock_gettime(CLOCK_MONOTONIC, &now))
			return -1;
		elapsed_ms = (now.tv_sec - start.tv_sec) * 1000LL +
			     (now.tv_nsec - start.tv_nsec) / 1000000;
		if (elapsed_ms >= timeout_ms)
			return 0;
		remaining = timeout_ms - elapsed_ms;
	}
}

/* Thread function to write to an IRQFD repeatedly. */
void *write_irqfd(void *data)
{
	struct irqfd_writer *writer = data;
	__u64 value = 1;
	int i;

	pthread_barrier_wait(writer->barrier);
	for (i = 0; i < writer->iterations; i++) {
		if (write(writer->event_fd, &value, sizeof(value)) < 0) {
			writer->error = errno;
			break;
		}
		sched_yield();
	}

	return NULL;
}

int create_partition(int mshv_fd, __u64 flags)
{
	struct mshv_create_partition args = {
		.pt_flags = flags,
	};

	return ioctl(mshv_fd, MSHV_CREATE_PARTITION, &args);
}

int create_initialized_partition(int mshv_fd, __u64 flags)
{
	int partition_fd;
	int saved_errno;

	partition_fd = create_partition(mshv_fd, flags);
	if (partition_fd < 0)
		return -1;

	if (!ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL))
		return partition_fd;

	saved_errno = errno;
	close(partition_fd);
	errno = saved_errno;
	return -1;
}

int create_cow_file(off_t size)
{
	char path[] = "/tmp/mshv-cow-XXXXXX";
	int fd, saved_errno;

	fd = mkostemp(path, O_CLOEXEC);
	if (fd < 0)
		return -1;

	/* Keep the file alive through its fd, with no pathname left to clean up. */
	if (unlink(path))
		goto fail;

	/* Extending a new file supplies exactly @size zero-filled bytes. */
	if (ftruncate(fd, size))
		goto fail;

	return fd;

fail:
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return -1;
}

#define MSHV_TEST_TRACEFS "/sys/kernel/tracing"
#define MSHV_TEST_GPA_EVENT "events/mshv/mshv_handle_gpa_intercept/enable"

static int mshv_test_trace_write(const struct mshv_test_gpa_trace *trace,
				 const char *file, const char *value,
				 int flags)
{
	char path[160];
	ssize_t len = strlen(value);
	int fd, saved_errno;

	snprintf(path, sizeof(path), "%s/%s", trace->dir, file);
	fd = open(path, O_WRONLY | O_CLOEXEC | flags);
	if (fd < 0)
		return -1;
	if (write(fd, value, len) != len) {
		saved_errno = errno;
		close(fd);
		errno = saved_errno ? saved_errno : EIO;
		return -1;
	}
	return close(fd);
}

int mshv_test_gpa_trace_create(struct mshv_test_gpa_trace *trace)
{
	int saved_errno;

	snprintf(trace->dir, sizeof(trace->dir),
		 MSHV_TEST_TRACEFS "/instances/mshv-test-%d", getpid());
	if (mkdir(trace->dir, 0700)) {
		trace->dir[0] = '\0';
		return -1;
	}
	if (!mshv_test_trace_write(trace, MSHV_TEST_GPA_EVENT, "1", 0))
		return 0;

	saved_errno = errno;
	mshv_test_gpa_trace_destroy(trace);
	errno = saved_errno;
	return -1;
}

void mshv_test_gpa_trace_destroy(struct mshv_test_gpa_trace *trace)
{
	if (!trace->dir[0])
		return;
	mshv_test_trace_write(trace, MSHV_TEST_GPA_EVENT, "0", 0);
	rmdir(trace->dir);
	trace->dir[0] = '\0';
}

int mshv_test_gpa_trace_clear(const struct mshv_test_gpa_trace *trace)
{
	return mshv_test_trace_write(trace, "trace", "", O_TRUNC);
}

int mshv_test_gpa_trace_count(const struct mshv_test_gpa_trace *trace,
			      __u64 gfn, char access)
{
	char path[160], needle[64], line[512];
	int count = 0;
	FILE *file;

	snprintf(path, sizeof(path), "%s/trace", trace->dir);
	/* The trailing space keeps gfn=0x2 from matching gfn=0x20. */
	snprintf(needle, sizeof(needle), "gfn=0x%llx access_type=%c ",
		 (unsigned long long)gfn, access);
	file = fopen(path, "re");
	if (!file)
		return -1;
	while (fgets(line, sizeof(line), file))
		if (strstr(line, needle))
			count++;
	fclose(file);
	return count;
}

#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)
int create_guest_memfd(int partition_fd, __u64 size, __u64 flags)
{
	struct mshv_create_guest_memfd args = {
		.size = size,
		.flags = flags,
	};

	return ioctl(partition_fd, MSHV_CREATE_GUEST_MEMFD, &args);
}
#endif

/*
 * The hypervisor rejects HVCALL_GET_GPA_PAGES_ACCESS_STATES with
 * HV_STATUS_OPERATION_DENIED - surfaced by the driver as -EIO - for every
 * access flag combination, including a pure query, until GPA page access
 * tracking is enabled for the partition. The property defaults to 0 and must
 * be set after MSHV_INITIALIZE_PARTITION. Neither code is exported to
 * userspace, so spell them out here.
 */
#define HVCALL_SET_PARTITION_PROPERTY			0x0045
#define HV_PARTITION_PROPERTY_GPA_PAGE_ACCESS_TRACKING	0x00050005

static int set_partition_property(int partition_fd, __u32 property,
				  __u64 value, __u16 *status)
{
	struct {
		__u64 partition_id;
		__u32 property_code;
		__u32 pad;
		__u64 property_value;
	} input = {
		.property_code = property,
		.property_value = value,
	};
	struct mshv_root_hvcall hvcall = {
		.code = HVCALL_SET_PARTITION_PROPERTY,
		.in_sz = sizeof(input),
		.in_ptr = (uintptr_t)&input,
	};
	int ret;

	/* The kernel fills in the partition id for a partition fd */
	ret = ioctl(partition_fd, MSHV_ROOT_HVCALL, &hvcall);
	if (status)
		*status = hvcall.status;
	return ret;
}

int enable_gpap_tracking(int partition_fd, __u16 *status)
{
	return set_partition_property(partition_fd,
				       HV_PARTITION_PROPERTY_GPA_PAGE_ACCESS_TRACKING,
				       1, status);
}

bool gpap_tracking_status_unsupported(__u16 status)
{
	/* Unknown property, property value out of range, or feature unavailable. */
	return status == 0x9 || status == 0xa || status == 0x1e;
}

#if defined(MSHV_GET_GPAP_RANGE_ACCESS)
int enable_gpap_range_tracking(int partition_fd, __u16 *status)
{
	/*
	 * hv_partition_page_access_tracking_config in hyperv/hvhdk_mini.h:
	 * enabled = 1, small-page granularity = 0, range_enabled = 1.
	 */
	return set_partition_property(partition_fd,
				       HV_PARTITION_PROPERTY_GPA_PAGE_ACCESS_TRACKING,
				       (1ULL << 0) | (1ULL << 3), status);
}
#endif

int mshv_test_memory_map(int partition_fd, struct mshv_test_memory *memory,
			 bool prefault)
{
	int saved_errno;

	memory->registered = false;
	memory->addr = mmap(NULL, memory->region.size, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (memory->addr == MAP_FAILED)
		return -1;
	if (prefault)
		memset(memory->addr, 0, memory->region.size);
	memory->region.userspace_addr = (uintptr_t)memory->addr;
	if (ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory->region)) {
		saved_errno = errno;
		munmap(memory->addr, memory->region.size);
		memory->addr = MAP_FAILED;
		memory->region.userspace_addr = 0;
		errno = saved_errno;
		return -1;
	}
	memory->registered = true;
	return 0;
}

/*
 * Not every hypervisor build - or every partition configuration - supports
 * GPA page access tracking. An unsupported property is rejected before the
 * hypervisor ever looks at the value, so treat only the unambiguous
 * "unsupported" errnos as a reason to skip; everything else is a real bug and
 * must fail the test.
 */
bool gpap_tracking_unsupported(int err)
{
	return err == EINVAL || err == EOPNOTSUPP;
}

#if defined(__x86_64__)
/* Initialize a test VM with a single LAPIC and return 0 on success, -1 on failure. */
int mshv_test_vm_init(struct mshv_test_vm *vm, int mshv_fd)
{
	vm->code = MAP_FAILED;
	vm->partition_fd = create_initialized_partition(mshv_fd,
						1ULL << MSHV_PT_BIT_LAPIC);
	return vm->partition_fd < 0 ? -1 : 0;
}

int mshv_test_vm_load_code(struct mshv_test_vm *vm)
{
	const size_t code_size = mshv_guest_code_end - mshv_guest_code_start;
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CODE_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_EXECUTABLE,
	};
	int saved_errno;

	if (!code_size || code_size > mem.size || vm->code != MAP_FAILED) {
		errno = EINVAL;
		return -1;
	}
	vm->code = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (vm->code == MAP_FAILED)
		return -1;
	memcpy(vm->code, mshv_guest_code_start, code_size);
	mem.userspace_addr = (uintptr_t)vm->code;
	if (ioctl(vm->partition_fd, MSHV_SET_GUEST_MEMORY, &mem)) {
		saved_errno = errno;
		munmap(vm->code, mem.size);
		vm->code = MAP_FAILED;
		errno = saved_errno;
		return -1;
	}
	return 0;
}

/* Install an I/O intercept for the test VM at the specified I/O port
   MSHV_TEST_IO_PORT for both read and write accesses */
int mshv_test_vm_install_io_intercept(struct mshv_test_vm *vm)
{
	struct mshv_install_intercept intercept = {
		.access_type_mask = (1U << MSHV_TEST_ACCESS_READ) |
				    (1U << MSHV_TEST_ACCESS_WRITE),
		.intercept_type = 0,
		.intercept_parameter = MSHV_TEST_IO_PORT,
	};

	return ioctl(vm->partition_fd, MSHV_INSTALL_INTERCEPT, &intercept);
}

int mshv_test_vm_install_exception_intercept(struct mshv_test_vm *vm,
					     __u16 vector)
{
	struct mshv_install_intercept intercept = {
		.access_type_mask = 1U << 2, /* HV_INTERCEPT_ACCESS_EXECUTE */
		.intercept_type = 3, /* HV_INTERCEPT_TYPE_EXCEPTION */
		.intercept_parameter = vector,
	};

	return ioctl(vm->partition_fd, MSHV_INSTALL_INTERCEPT, &intercept);
}

int mshv_test_vm_set_msr_action(struct mshv_test_vm *vm, __u32 action,
				__u16 *status)
{
	return set_partition_property(vm->partition_fd, MSHV_TEST_PROPERTY_MSR_ACTION,
				       action, status);
}

int mshv_test_vm_destroy(struct mshv_test_vm *vm)
{
	int error = 0;

	if (vm->partition_fd >= 0 && close(vm->partition_fd))
		error = errno;
	vm->partition_fd = -1;
	if (vm->code != MAP_FAILED && munmap(vm->code, MSHV_HV_PAGE_SIZE) &&
	    !error)
		error = errno;
	vm->code = MAP_FAILED;
	if (error)
		errno = error;
	return error ? -1 : 0;
}
#endif

/*
 * Return the current time in milliseconds since an unspecified starting point.
 */
int64_t mshv_test_now_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -1;
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
