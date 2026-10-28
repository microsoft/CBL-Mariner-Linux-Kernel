// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tests for the Microsoft Hypervisor root partition driver.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/memfd.h>
#include <linux/falloc.h>
#include <linux/types.h>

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

#include "../../kselftest_harness.h"

#define MSHV_PATH "/dev/mshv"
#define MSHV_INVALID_IOCTL _IO(MSHV_IOCTL, 0xff)
#define MSHV_TEST_MAX_GSI 4095
#define MSHV_TEST_COW_VALUE 0x12345678U

TEST(abi_layout)
{
	EXPECT_EQ((size_t)16, sizeof(struct mshv_create_partition));
	EXPECT_EQ((size_t)64, sizeof(struct mshv_create_partition_v2));
	EXPECT_EQ((size_t)32, sizeof(struct mshv_user_mem_region));
#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)
	EXPECT_EQ((size_t)48, sizeof(struct mshv_create_guest_memfd));
	EXPECT_EQ((size_t)48, sizeof(struct mshv_guest_memfd_region));
#endif
	EXPECT_EQ((size_t)16, sizeof(struct mshv_user_irqfd));
	EXPECT_EQ((size_t)32, sizeof(struct mshv_user_ioeventfd));
	EXPECT_EQ((size_t)16, sizeof(struct mshv_user_irq_entry));
	EXPECT_EQ((size_t)8, sizeof(struct mshv_user_irq_table));
	EXPECT_EQ((size_t)32, sizeof(struct mshv_gpap_access_bitmap));
	EXPECT_EQ((size_t)32, sizeof(struct mshv_root_hvcall));
	EXPECT_EQ((size_t)4, sizeof(struct mshv_create_vp));
	EXPECT_EQ((size_t)MSHV_RUN_VP_BUF_SZ, sizeof(struct mshv_run_vp));
	EXPECT_EQ((size_t)16, sizeof(struct mshv_get_set_vp_state));

	EXPECT_EQ((unsigned int)MSHV_IOCTL,
		  _IOC_TYPE(MSHV_CREATE_PARTITION));
	EXPECT_EQ((unsigned int)sizeof(struct mshv_create_partition),
		  _IOC_SIZE(MSHV_CREATE_PARTITION));
	EXPECT_EQ((unsigned int)sizeof(struct mshv_root_hvcall),
		  _IOC_SIZE(MSHV_ROOT_HVCALL));
}

TEST(abi_constants)
{
	EXPECT_EQ(0U, _IOC_NR(MSHV_CREATE_PARTITION));
	EXPECT_EQ(0U, _IOC_NR(MSHV_INITIALIZE_PARTITION));
	EXPECT_EQ(1U, _IOC_NR(MSHV_CREATE_VP));
	EXPECT_EQ(2U, _IOC_NR(MSHV_SET_GUEST_MEMORY));
	EXPECT_EQ(3U, _IOC_NR(MSHV_IRQFD));
	EXPECT_EQ(4U, _IOC_NR(MSHV_IOEVENTFD));
	EXPECT_EQ(5U, _IOC_NR(MSHV_SET_MSI_ROUTING));
	EXPECT_EQ(6U, _IOC_NR(MSHV_GET_GPAP_ACCESS_BITMAP));
	EXPECT_EQ(7U, _IOC_NR(MSHV_ROOT_HVCALL));

	EXPECT_EQ((unsigned int)((1U << MSHV_PT_BIT_COUNT) - 1),
		  (unsigned int)MSHV_PT_FLAGS_MASK);
	EXPECT_EQ((unsigned int)((1U << MSHV_SET_MEM_BIT_COUNT) - 1),
		  (unsigned int)MSHV_SET_MEM_FLAGS_MASK);
	EXPECT_EQ((unsigned int)((1U << MSHV_IRQFD_BIT_COUNT) - 1),
		  (unsigned int)MSHV_IRQFD_FLAGS_MASK);
	EXPECT_EQ((unsigned int)((1U << MSHV_IOEVENTFD_BIT_COUNT) - 1),
		  (unsigned int)MSHV_IOEVENTFD_FLAGS_MASK);
	EXPECT_EQ(3U, (unsigned int)MSHV_VP_MMAP_OFFSET_COUNT);
	EXPECT_EQ(5U, (unsigned int)MSHV_VP_STATE_COUNT);
}

struct mshv_test_irq_table {
	__u32 nr;
	__u32 rsvd;
	struct mshv_user_irq_entry entries[2];
};

struct irqfd_writer {
	pthread_barrier_t *barrier;
	int event_fd;
	int error;
	int iterations;
};

static void *write_irqfd(void *data)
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

FIXTURE(mshv)
{
	int fd;
};

FIXTURE_SETUP(mshv)
{
	self->fd = -1;

	if (geteuid())
		SKIP(return, "MSHV tests require root");

	self->fd = open(MSHV_PATH, O_RDWR | O_CLOEXEC);
	if (self->fd < 0 &&
	    (errno == ENOENT || errno == ENODEV || errno == ENXIO))
		SKIP(return, "%s is unavailable", MSHV_PATH);

	ASSERT_GE(self->fd, 0)
		TH_LOG("open(%s) failed: %s", MSHV_PATH, strerror(errno));
}

FIXTURE_TEARDOWN(mshv)
{
	if (self->fd >= 0)
		close(self->fd);
}

static void expect_ioctl_errno(struct __test_metadata *_metadata, int fd,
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
static void expect_create_partition_einval(struct __test_metadata *_metadata,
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

static int create_partition(int mshv_fd, __u64 flags)
{
	struct mshv_create_partition args = {
		.pt_flags = flags,
	};

	return ioctl(mshv_fd, MSHV_CREATE_PARTITION, &args);
}

static int create_initialized_partition(int mshv_fd, __u64 flags)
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

static int create_cow_file(void)
{
	char path[] = "/tmp/mshv-cow-XXXXXX";
	int fd, saved_errno;

	fd = mkostemp(path, O_CLOEXEC);
	if (fd < 0)
		return -1;

	/* Keep the file alive through its fd, with no pathname left to clean up. */
	if (unlink(path))
		goto fail;

	/* Extending a new file supplies exactly two zero-filled 4 KiB pages. */
	if (ftruncate(fd, 2 * MSHV_HV_PAGE_SIZE))
		goto fail;

	return fd;

fail:
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return -1;
}

TEST(cow_file_creation)
{
	const __u8 zeros[2 * MSHV_HV_PAGE_SIZE] = {};
	struct stat st;
	void *mapping;
	int fd;

	fd = create_cow_file();
	ASSERT_GE(fd, 0)
		TH_LOG("creating COW backing file failed: %s", strerror(errno));
	ASSERT_EQ(0, fstat(fd, &st));
	ASSERT_EQ((off_t)sizeof(zeros), st.st_size);
	ASSERT_EQ((nlink_t)0, st.st_nlink);
	mapping = mmap(NULL, sizeof(zeros), PROT_READ, MAP_PRIVATE, fd, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	ASSERT_EQ(0, memcmp(mapping, zeros, sizeof(zeros)));
	EXPECT_EQ(0, munmap(mapping, sizeof(zeros)));
	EXPECT_EQ(0, close(fd));
}

#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)
static int create_guest_memfd(int partition_fd, __u64 size, __u64 flags)
{
	struct mshv_create_guest_memfd args = {
		.size = size,
		.flags = flags,
	};

	return ioctl(partition_fd, MSHV_CREATE_GUEST_MEMFD, &args);
}

TEST_F(mshv, guest_memfd_creation_validation)
{
	struct mshv_create_guest_memfd args = {
		.size = MSHV_HV_PAGE_SIZE,
	};
	int partition_fd, fd;
	const __u64 sizes[] = { 0, 1, MSHV_HV_PAGE_SIZE + 1, 1ULL << 63 };
	size_t i;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   NULL, EFAULT);
	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		errno = 0;
		fd = create_guest_memfd(partition_fd, sizes[i], 0);
		EXPECT_EQ(-1, fd);
		EXPECT_EQ(EINVAL, errno);
		if (fd >= 0)
			close(fd);
	}
	args.flags = 1ULL << 63;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   &args, EINVAL);
	args.flags = 0;
	args.reserved[3] = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   &args, EINVAL);
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memfd_mmap_and_punch)
{
	struct mshv_guest_memfd_region region = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
		.guest_memfd_offset = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	const size_t size = 3 * MSHV_HV_PAGE_SIZE;
	unsigned char *mem;
	int partition_fd, fd, restricted;
	size_t i;
	char byte;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0);
	restricted = create_guest_memfd(partition_fd, size, 0);
	ASSERT_GE(restricted, 0);
	errno = 0;
	EXPECT_EQ(MAP_FAILED, mmap(NULL, size, PROT_READ | PROT_WRITE,
				   MAP_SHARED, restricted, 0));
	EXPECT_EQ(ENODEV, errno);
	EXPECT_EQ(0, close(restricted));
	fd = create_guest_memfd(partition_fd, size, MSHV_GUEST_MEMFD_MMAP);
	ASSERT_GE(fd, 0);
	EXPECT_NE(0, fcntl(fd, F_GETFD) & FD_CLOEXEC);
	EXPECT_EQ(-1, read(fd, &byte, 1));
	EXPECT_EQ(-1, write(fd, &byte, 1));
	EXPECT_EQ(-1, ftruncate(fd, size * 2));
	EXPECT_EQ(MAP_FAILED, mmap(NULL, size, PROT_READ | PROT_WRITE,
				   MAP_PRIVATE, fd, 0));
	mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ASSERT_NE(MAP_FAILED, mem);
	for (i = 0; i < size; i++)
		ASSERT_EQ(0, mem[i]);
	memset(mem, 0x5a, size);
	region.guest_memfd = fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	ASSERT_EQ(0, fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
			       MSHV_HV_PAGE_SIZE, MSHV_HV_PAGE_SIZE));
	for (i = 0; i < size; i++)
		ASSERT_EQ(i / MSHV_HV_PAGE_SIZE == 1 ? 0 : 0x5a, mem[i]);
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, munmap(mem, size));
	EXPECT_EQ(0, close(fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memfd_binding_validation)
{
	struct mshv_guest_memfd_region region = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
		.guest_memfd_offset = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region legacy = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
		.flags = 1U << MSHV_SET_MEM_BIT_UNMAP,
	};
	int partition_fd, other_partition, fd, other_fd, ordinary;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0);
	other_partition = create_partition(self->fd, 0);
	ASSERT_GE(other_partition, 0);
	fd = create_guest_memfd(partition_fd, 4 * MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(fd, 0);
	other_fd = create_guest_memfd(other_partition, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(other_fd, 0);
	ordinary = memfd_create("not-guest-memory", MFD_CLOEXEC);
	ASSERT_GE(ordinary, 0);

	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   NULL, EFAULT);
	region.guest_memfd = -1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EBADF);
	region.guest_memfd = ordinary;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd = other_fd;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd = fd;
	region.reserved[1] = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.reserved[1] = 0;
	region.flags = 1U << 31;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE;
	region.guest_memfd_offset = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = 4 * MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = MSHV_HV_PAGE_SIZE;
	region.guest_pfn = UINT64_MAX >> 12;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_pfn = 0x100;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &legacy, EINVAL);
	region.guest_pfn = 0x200;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	region.guest_memfd_offset = 2 * MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	region.guest_memfd_offset = 0;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = 2 * MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.guest_pfn = 0x100;
	region.guest_memfd_offset = MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(ordinary));
	EXPECT_EQ(0, close(other_fd));
	EXPECT_EQ(0, close(other_partition));
	EXPECT_EQ(0, close(fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memfd_close_and_rebind)
{
	struct mshv_guest_memfd_region region = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
	};
	int partition_fd, fd, replacement, duplicate;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0);
	fd = create_guest_memfd(partition_fd, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(fd, 0);
	replacement = create_guest_memfd(partition_fd, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(replacement, 0);
	duplicate = dup(fd);
	ASSERT_GE(duplicate, 0);
	region.guest_memfd = fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(fd));
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 0;
	region.guest_memfd = duplicate;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(duplicate));
	region.guest_memfd = replacement;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	/* The memory fd must keep the partition alive without a reference cycle. */
	EXPECT_EQ(0, close(partition_fd));
	EXPECT_EQ(0, close(replacement));
}
#else
TEST_F(mshv, guest_memfd_creation_validation)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv, guest_memfd_mmap_and_punch)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv, guest_memfd_binding_validation)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv, guest_memfd_close_and_rebind)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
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

static int enable_gpap_tracking(int partition_fd)
{
	struct {
		__u64 partition_id;
		__u32 property_code;
		__u32 pad;
		__u64 property_value;
	} input = {
		.property_code = HV_PARTITION_PROPERTY_GPA_PAGE_ACCESS_TRACKING,
		.property_value = 1,
	};
	struct mshv_root_hvcall hvcall = {
		.code = HVCALL_SET_PARTITION_PROPERTY,
		.in_sz = sizeof(input),
		.in_ptr = (uintptr_t)&input,
	};

	/* The kernel fills in the partition id for a partition fd */
	return ioctl(partition_fd, MSHV_ROOT_HVCALL, &hvcall);
}

/*
 * Not every hypervisor build - or every partition configuration - supports
 * GPA page access tracking. An unsupported property is rejected before the
 * hypervisor ever looks at the value, so treat only the unambiguous
 * "unsupported" errnos as a reason to skip; everything else is a real bug and
 * must fail the test.
 */
static bool gpap_tracking_unsupported(int err)
{
	return err == EINVAL || err == EOPNOTSUPP;
}

static void expect_cloexec(struct __test_metadata *_metadata, int fd)
{
	int flags;

	flags = fcntl(fd, F_GETFD);
	ASSERT_GE(flags, 0);
	EXPECT_NE(0, flags & FD_CLOEXEC);
}

TEST_F(mshv, device_ioctls)
{
	struct mshv_root_hvcall hvcall = {};
	__u64 input = 0;
	__u64 output;

	expect_ioctl_errno(_metadata, self->fd, MSHV_INVALID_IOCTL, NULL,
			   ENOTTY);
	expect_ioctl_errno(_metadata, self->fd, MSHV_CREATE_PARTITION, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);

	hvcall.in_ptr = (uintptr_t)&input;
	hvcall.in_sz = sizeof(input);
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);

	hvcall.status = 1;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.status = 0;

	hvcall.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.rsvd[0] = 0;

	hvcall.in_sz = sizeof(input) - 1;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.in_sz = MSHV_HV_PAGE_SIZE + 1;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.in_sz = sizeof(input);

	hvcall.out_sz = sizeof(output);
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.out_sz = 0;

	hvcall.out_ptr = (uintptr_t)&output;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
	hvcall.out_sz = MSHV_HV_PAGE_SIZE + 1;
	expect_ioctl_errno(_metadata, self->fd, MSHV_ROOT_HVCALL, &hvcall,
			   EINVAL);
}

TEST_F(mshv, ioctl_encoding)
{
	const unsigned long ioctls[] = {
		_IO(MSHV_IOCTL, _IOC_NR(MSHV_CREATE_PARTITION)),
		_IOR(MSHV_IOCTL, _IOC_NR(MSHV_CREATE_PARTITION),
		     struct mshv_create_partition),
		_IOW(MSHV_IOCTL, _IOC_NR(MSHV_CREATE_PARTITION), __u32),
		_IOW(0xff, _IOC_NR(MSHV_CREATE_PARTITION),
		     struct mshv_create_partition),
	};
	struct mshv_create_partition args = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(ioctls); i++)
		expect_ioctl_errno(_metadata, self->fd, ioctls[i], &args,
				   ENOTTY);
}

TEST_F(mshv, create_partition_validation)
{
	struct mshv_create_partition args = {};
	struct mshv_create_partition_v2 args_v2 = {};

	args.pt_flags = 1ULL << MSHV_PT_BIT_COUNT;
	expect_create_partition_einval(_metadata, self->fd, &args);

	args.pt_flags = 0;
	args.pt_isolation = MSHV_PT_ISOLATION_COUNT;
	expect_create_partition_einval(_metadata, self->fd, &args);

	/* Too many feature banks; fewer than the maximum is accepted */
	args_v2.pt_flags = 1ULL << MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES;
	args_v2.pt_num_cpu_fbanks = MSHV_NUM_CPU_FEATURES_BANKS + 1;
	expect_create_partition_einval(_metadata, self->fd, &args_v2);

	args_v2.pt_num_cpu_fbanks = MSHV_NUM_CPU_FEATURES_BANKS;
	args_v2.pt_rsvd[0] = 1;
	expect_create_partition_einval(_metadata, self->fd, &args_v2);

	args_v2.pt_rsvd[0] = 0;
	args_v2.pt_rsvd1[0] = 1;
	expect_create_partition_einval(_metadata, self->fd, &args_v2);
}

TEST_F(mshv, create_partition_v2_fault)
{
	struct mshv_create_partition *args;
	void *mapping;
	long page_size;

	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, (long)sizeof(struct mshv_create_partition_v2));

	mapping = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	ASSERT_EQ(0, mprotect((char *)mapping + page_size, page_size,
			      PROT_NONE));

	args = (void *)((char *)mapping + page_size - sizeof(*args));
	*args = (struct mshv_create_partition) {
		.pt_flags = 1ULL << MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
	};
	expect_ioctl_errno(_metadata, self->fd, MSHV_CREATE_PARTITION, args,
			   EFAULT);

	EXPECT_EQ(0, munmap(mapping, 2 * page_size));
}

TEST_F(mshv, create_partition_v2)
{
	struct mshv_create_partition_v2 args = {
		.pt_flags = 1ULL << MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES,
		.pt_num_cpu_fbanks = MSHV_NUM_CPU_FEATURES_BANKS,
	};
	int partition_fd;

	partition_fd = ioctl(self->fd, MSHV_CREATE_PARTITION, &args);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	expect_cloexec(_metadata, partition_fd);
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, multiple_partitions)
{
	int partition_fd[2];

	partition_fd[0] = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd[0], 0)
		TH_LOG("creating partition 0 failed: %s", strerror(errno));
	partition_fd[1] = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd[1], 0)
		TH_LOG("creating partition 1 failed: %s", strerror(errno));

	expect_cloexec(_metadata, partition_fd[0]);
	expect_cloexec(_metadata, partition_fd[1]);
	EXPECT_NE(partition_fd[0], partition_fd[1]);

	EXPECT_EQ(0, close(partition_fd[1]));
	EXPECT_EQ(0, close(partition_fd[0]));
}

TEST_F(mshv, partition_survives_device_close)
{
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	ASSERT_EQ(0, close(self->fd));
	self->fd = -1;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL))
		TH_LOG("MSHV_INITIALIZE_PARTITION failed: %s", strerror(errno));

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, derived_fd_duplication)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *state_page;
	int partition_dup;
	int partition_fd;
	int vp_dup;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	partition_dup = fcntl(partition_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(partition_dup, 0);

	vp_fd = ioctl(partition_dup, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	vp_dup = fcntl(vp_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(vp_dup, 0);

	EXPECT_EQ(0, close(partition_fd));
	EXPECT_EQ(0, close(partition_dup));
	EXPECT_EQ(0, close(vp_fd));

	state_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, state_page);
	state.buf_ptr = (uintptr_t)state_page;
	ASSERT_EQ(0, ioctl(vp_dup, MSHV_GET_VP_STATE, &state))
		TH_LOG("MSHV_GET_VP_STATE through duplicate fd failed: %s",
		       strerror(errno));

	EXPECT_EQ(0, munmap(state_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(vp_dup));
}

TEST_F(mshv, partition_ioctl_validation)
{
	struct mshv_user_mem_region mem = {};
	struct mshv_user_irq_table routing = {};
	struct mshv_gpap_access_bitmap bitmap = {};
	struct mshv_user_irqfd irqfd = {};
	struct mshv_user_ioeventfd ioeventfd = {};
	__u8 bitmap_buf;
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	expect_ioctl_errno(_metadata, partition_fd, MSHV_INVALID_IOCTL, NULL,
			   ENOTTY);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   NULL, EFAULT);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_VP, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_ROOT_HVCALL, NULL,
			   EFAULT);

	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.size = MSHV_HV_PAGE_SIZE;
	mem.userspace_addr = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.userspace_addr = 0;
	mem.guest_pfn = UINT64_MAX;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.guest_pfn = 0;
	mem.size = 2 * MSHV_HV_PAGE_SIZE;
	mem.userspace_addr = UINT64_MAX & ~(MSHV_HV_PAGE_SIZE - 1);
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.size--;
	mem.userspace_addr = 0;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.size = MSHV_HV_PAGE_SIZE;
	mem.flags = 1U << MSHV_SET_MEM_BIT_COUNT;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.flags = 0;
	mem.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EINVAL);

	mem.rsvd[0] = 0;
	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, ENOENT);

	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   NULL, EFAULT);
	routing.rsvd = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, NULL, EFAULT);
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, EINVAL);

	bitmap.page_count = 1;
	bitmap.bitmap_ptr = (uintptr_t)&bitmap_buf;
	bitmap.access_type = MSHV_GPAP_ACCESS_TYPE_COUNT;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, EINVAL);
	bitmap.access_type = MSHV_GPAP_ACCESS_TYPE_ACCESSED;
	bitmap.access_op = MSHV_GPAP_ACCESS_OP_COUNT;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, EINVAL);
	bitmap.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	bitmap.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, EINVAL);
	bitmap.rsvd[0] = 0;
	bitmap.gpap_base = UINT64_MAX;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, EINVAL);
	bitmap.gpap_base = 0;
	bitmap.page_count = UINT64_MAX;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &bitmap, E2BIG);

	irqfd.flags = 1U << MSHV_IRQFD_BIT_COUNT;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EINVAL);

	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_COUNT;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memory_lifecycle)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.flags = (1U << MSHV_SET_MEM_BIT_WRITABLE) |
			 (1U << MSHV_SET_MEM_BIT_EXECUTABLE),
	};
	struct mshv_user_mem_region unmap;
	void *guest_mem;
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL))
		TH_LOG("MSHV_INITIALIZE_PARTITION failed: %s", strerror(errno));

	guest_mem = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);

	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem))
		TH_LOG("MSHV_SET_GUEST_MEMORY failed: %s", strerror(errno));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &mem, EEXIST);

	unmap = mem;
	unmap.size += MSHV_HV_PAGE_SIZE;
	unmap.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &unmap, EINVAL);

	unmap = mem;
	unmap.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &unmap));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &unmap, ENOENT);

	EXPECT_EQ(0, munmap(guest_mem, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memory_cleanup)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	__u32 *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	guest_mem = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	ASSERT_EQ(0, close(partition_fd));
	*guest_mem = 0x12345678;
	EXPECT_EQ((__u32)0x12345678, *guest_mem);
	EXPECT_EQ(0, munmap(guest_mem, MSHV_HV_PAGE_SIZE));
}

TEST_F(mshv, guest_memory_munmap_invalidation)
{
	struct mshv_user_mem_region mem = {
		.size = 2 * MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	void *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	ASSERT_EQ(0, munmap(guest_mem, mem.size));
	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memory_partial_invalidation)
{
	struct mshv_user_mem_region mem = {
		.size = 3 * MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	void *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	ASSERT_EQ(0, mprotect((char *)guest_mem + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
	EXPECT_EQ(0, close(partition_fd));
}

#if defined(__x86_64__)
/*
 * The register ABI is not exported by mshv.h. These wire layouts match
 * include/hyperv/hvgdk_mini.h; the register names are defined by the TLFS:
 * https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/datatypes/hv_register_name
 */
enum mshv_test_x64_register {
	MSHV_TEST_REG_RAX = 0x00020000,
	MSHV_TEST_REG_RIP = 0x00020010,
	MSHV_TEST_REG_RFLAGS = 0x00020011,
	MSHV_TEST_REG_CR0 = 0x00040000,
	MSHV_TEST_REG_CR3 = 0x00040002,
	MSHV_TEST_REG_CR4 = 0x00040003,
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
#define MSHV_TEST_IO_INTERCEPT		0x80010000U
#define MSHV_TEST_ACCESS_READ		0
#define MSHV_TEST_ACCESS_WRITE		1

static void cow_setup_vp(struct __test_metadata *_metadata, int vp_fd)
{
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_CR0, .value.reg64 = 0x60000010 },
		{ .name = MSHV_TEST_REG_CR3 },
		{ .name = MSHV_TEST_REG_CR4 },
		{ .name = MSHV_TEST_REG_EFER },
		{ .name = MSHV_TEST_REG_RFLAGS, .value.reg64 = 2 },
		{ .name = MSHV_TEST_REG_RIP },
		{
			.name = MSHV_TEST_REG_CS,
			.value.segment = {
				.base = MSHV_HV_PAGE_SIZE,
				.limit = 0xffff,
				.selector = MSHV_HV_PAGE_SIZE >> 4,
				.attributes = 0x9b,
			},
		},
		{ .name = MSHV_TEST_REG_ES },
		{ .name = MSHV_TEST_REG_SS },
		{ .name = MSHV_TEST_REG_DS },
		{ .name = MSHV_TEST_REG_FS },
		{ .name = MSHV_TEST_REG_GS },
	};
	struct mshv_vp_registers args = {
		.count = ARRAY_SIZE(regs),
		.regs = regs,
	};
	size_t i;

	for (i = 7; i < ARRAY_SIZE(regs); i++) {
		regs[i].value.segment.limit = 0xffff;
		regs[i].value.segment.attributes = 0x93;
	}

	ASSERT_EQ(0, ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args))
		TH_LOG("setting real-mode registers failed: %s", strerror(errno));
}

static void cow_run_guest(struct __test_metadata *_metadata, int vp_fd,
			  __u64 rip, __u32 expected_type,
			  struct mshv_run_vp *run)
{
	struct hv_register_assoc reg = {
		.name = MSHV_TEST_REG_RIP,
		.value.reg64 = rip,
	};
	struct mshv_vp_registers args = {
		.count = 1,
		.regs = &reg,
	};
	__u32 message_type;

	ASSERT_EQ(0, ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args));
	memset(run, 0, sizeof(*run));
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_RUN_VP, run))
		TH_LOG("running COW guest failed: %s", strerror(errno));
	memcpy(&message_type, run->msg_buf, sizeof(message_type));
	ASSERT_EQ(expected_type, message_type)
		TH_LOG("unexpected guest exit %#x at entry RIP %#llx",
		       message_type, (unsigned long long)rip);
}

static void cow_expect_guest_value(struct __test_metadata *_metadata,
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

TEST_F(mshv, guest_memory_file_backed_cow)
{
	/*
	 * Real-mode guest, CS base 0x1000 and DS base 0:
	 * entry 0 reads a dword at GPA 0x2000 into EAX;
	 * entry 6 writes 0x12345678 there. Each exits via OUT 0xe9.
	 * A denied write returns a GPA intercept, not an ioctl errno.
	 */
	static const __u8 code[] = {
		0x66, 0xa1, 0x00, 0x20,		/* mov eax, [0x2000] */
		0xe6, 0xe9,			/* out 0xe9, al */
		0x66, 0xc7, 0x06, 0x00, 0x20,	/* mov dword [0x2000], imm32 */
		0x78, 0x56, 0x34, 0x12,
		0xe6, 0xe9,			/* out 0xe9, al */
	};
	const __u8 zeros[2 * MSHV_HV_PAGE_SIZE] = {};
	struct mshv_user_mem_region mem = {
		.size = sizeof(zeros),
		.guest_pfn = 2,
	};
	struct mshv_user_mem_region code_mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 1,
		.flags = 1U << MSHV_SET_MEM_BIT_EXECUTABLE,
	};
	struct mshv_install_intercept intercept = {
		/* Hyper-V rejects single-direction I/O intercept masks. */
		.access_type_mask = (1U << MSHV_TEST_ACCESS_READ) |
				    (1U << MSHV_TEST_ACCESS_WRITE),
		.intercept_type = 0, /* HV_INTERCEPT_TYPE_X64_IO_PORT */
		.intercept_parameter = 0xe9,
	};
	struct mshv_create_vp create_vp = {};
	struct mshv_test_memory_exit denied;
	struct mshv_run_vp run;
	struct stat st;
	__u32 value;
	void *guest_mem, *guest_code, *file_mem;
	int partition_fd, vp_fd, file_fd;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return, "COW guest requires 4 KiB host pages");

	file_fd = create_cow_file();
	ASSERT_GE(file_fd, 0)
		TH_LOG("creating COW backing file failed: %s", strerror(errno));
	ASSERT_EQ(0, fstat(file_fd, &st));
	ASSERT_EQ((off_t)sizeof(zeros), st.st_size);
	/* Keep host write access so only the MSHV region denies guest writes. */
	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	ASSERT_EQ(0, memcmp(guest_mem, zeros, sizeof(zeros)));

	partition_fd = create_initialized_partition(self->fd,
						    1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	guest_code = mmap(NULL, code_mem.size, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_code);
	memcpy(guest_code, code, sizeof(code));
	code_mem.userspace_addr = (uintptr_t)guest_code;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &code_mem));
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INSTALL_INTERCEPT, &intercept))
		TH_LOG("installing COW I/O intercept failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0);
	cow_setup_vp(_metadata, vp_fd);

	cow_expect_guest_value(_metadata, vp_fd, 0);
	cow_run_guest(_metadata, vp_fd, 6, MSHV_TEST_GPA_INTERCEPT, &run);
	memcpy(&denied, run.msg_buf, sizeof(denied));
	ASSERT_GE(denied.payload_size, sizeof(denied.payload));
	ASSERT_EQ(MSHV_TEST_ACCESS_WRITE, denied.payload.access_type);
	ASSERT_EQ(2ULL * MSHV_HV_PAGE_SIZE, denied.payload.gpa);
	ASSERT_EQ(0, memcmp(guest_mem, zeros, sizeof(zeros)));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	mem.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	cow_expect_guest_value(_metadata, vp_fd, 0);
	cow_run_guest(_metadata, vp_fd, 6, MSHV_TEST_IO_INTERCEPT, &run);
	cow_expect_guest_value(_metadata, vp_fd, MSHV_TEST_COW_VALUE);
	memcpy(&value, guest_mem, sizeof(value));
	ASSERT_EQ(MSHV_TEST_COW_VALUE, value);
	ASSERT_EQ(0, memcmp((__u8 *)guest_mem + sizeof(value), zeros,
			    sizeof(zeros) - sizeof(value)));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	ASSERT_EQ(0, close(vp_fd));
	ASSERT_EQ(0, close(partition_fd));
	ASSERT_EQ(0, munmap(guest_code, code_mem.size));
	ASSERT_EQ(0, munmap(guest_mem, mem.size));

	file_mem = mmap(NULL, mem.size, PROT_READ, MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, file_mem);
	ASSERT_EQ(0, memcmp(file_mem, zeros, sizeof(zeros)))
		TH_LOG("guest write modified the backing file");
	EXPECT_EQ(0, munmap(file_mem, mem.size));
	EXPECT_EQ(0, close(file_fd));
}
#else
TEST_F(mshv, guest_memory_file_backed_cow)
{
	SKIP(return, "COW guest currently requires x86-64");
}
#endif

TEST_F(mshv, guest_memory_file_backed_cow_host)
{
	const __u8 zeros[2 * MSHV_HV_PAGE_SIZE] = {};
	struct mshv_user_mem_region mem = {
		.size = sizeof(zeros),
	};
	volatile __u32 *data;
	struct stat st;
	void *mapping;
	pid_t child;
	int partition_fd, file_fd, status;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return, "COW mapping requires 4 KiB host pages");

	file_fd = create_cow_file();
	ASSERT_GE(file_fd, 0)
		TH_LOG("creating COW backing file failed: %s", strerror(errno));
	ASSERT_EQ(0, fstat(file_fd, &st));
	ASSERT_EQ((off_t)sizeof(zeros), st.st_size);
	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	/* MSHV region permissions do not restrict direct host-process writes. */
	mapping = mmap(NULL, mem.size, PROT_READ, MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	mem.userspace_addr = (uintptr_t)mapping;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	data = mapping;
	ASSERT_EQ(0U, data[0]);
	ASSERT_EQ(0, memcmp(mapping, zeros, sizeof(zeros)));

	/* Isolate the expected protection fault without terminating this test. */
	child = fork();
	ASSERT_GE(child, 0);
	if (!child) {
		const struct rlimit no_core = {};

		if (setrlimit(RLIMIT_CORE, &no_core)) {
			perror("setrlimit(RLIMIT_CORE)");
			_exit(1);
		}
		data[0] = MSHV_TEST_COW_VALUE;
		_exit(0);
	}
	ASSERT_EQ(child, waitpid(child, &status, 0));
	ASSERT_TRUE(WIFSIGNALED(status))
		TH_LOG("write to read-only mmap did not fault (status %#x)", status);
	ASSERT_EQ(SIGSEGV, WTERMSIG(status));
	ASSERT_EQ(0, memcmp(mapping, zeros, sizeof(zeros)));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	ASSERT_EQ(0, munmap(mapping, mem.size));

	mapping = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	mem.userspace_addr = (uintptr_t)mapping;
	mem.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	data = mapping;
	ASSERT_EQ(0U, data[0]);
	data[0] = MSHV_TEST_COW_VALUE;
	ASSERT_EQ(MSHV_TEST_COW_VALUE, data[0]);
	ASSERT_EQ(0, memcmp((__u8 *)mapping + sizeof(*data), zeros,
			    sizeof(zeros) - sizeof(*data)));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	ASSERT_EQ(0, close(partition_fd));
	ASSERT_EQ(0, munmap(mapping, mem.size));

	mapping = mmap(NULL, mem.size, PROT_READ, MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	ASSERT_EQ(0, memcmp(mapping, zeros, sizeof(zeros)))
		TH_LOG("host write modified the backing file");
	EXPECT_EQ(0, munmap(mapping, mem.size));
	EXPECT_EQ(0, close(file_fd));
}

TEST_F(mshv, guest_memory_file_backed_readonly)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
	};
	void *guest_mem;
	int partition_fd;
	int mem_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	mem_fd = memfd_create("mshv-selftest", MFD_CLOEXEC);
	ASSERT_GE(mem_fd, 0);
	ASSERT_EQ(0, ftruncate(mem_fd, MSHV_HV_PAGE_SIZE));
	guest_mem = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
			 mem_fd, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(mem_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memory_aliases)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region alias;
	struct mshv_user_mem_region overlap;
	void *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	guest_mem = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE,
			 PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);

	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	overlap = mem;
	overlap.userspace_addr += MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &overlap, EEXIST);

	alias = mem;
	alias.guest_pfn = 1;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &alias));

	alias.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &alias));
	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	EXPECT_EQ(0, munmap(guest_mem, 2 * MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, guest_memory_boundaries)
{
	struct mshv_user_mem_region mem = {
		.size = 2 * MSHV_HV_PAGE_SIZE,
		.guest_pfn = 4,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region adjacent;
	struct mshv_user_mem_region overlap;
	struct mshv_user_mem_region subset;
	void *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	guest_mem = mmap(NULL, 3 * MSHV_HV_PAGE_SIZE,
			 PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	subset = mem;
	subset.size = MSHV_HV_PAGE_SIZE;
	subset.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &subset, EINVAL);

	overlap = mem;
	overlap.size = MSHV_HV_PAGE_SIZE;
	overlap.guest_pfn = 5;
	overlap.userspace_addr += 2 * MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &overlap, EEXIST);

	adjacent = overlap;
	adjacent.guest_pfn = 6;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &adjacent));

	adjacent.flags = (1U << MSHV_SET_MEM_BIT_UNMAP) |
			 (1U << MSHV_SET_MEM_BIT_WRITABLE) |
			 (1U << MSHV_SET_MEM_BIT_EXECUTABLE);
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &adjacent));

	mem.flags = (1U << MSHV_SET_MEM_BIT_UNMAP) |
		    (1U << MSHV_SET_MEM_BIT_WRITABLE);
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	EXPECT_EQ(0, munmap(guest_mem, 3 * MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, msi_routing)
{
	struct mshv_test_irq_table routing = {};
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.nr = UINT32_MAX;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing = (struct mshv_test_irq_table) {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.entries[0].address_hi = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);
	routing.entries[0].address_hi = 0;

	routing.entries[0].gsi = UINT32_MAX;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);
	routing.entries[0].gsi = 1;

	routing.nr = 2;
	routing.entries[1] = routing.entries[0];
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing.entries[0].gsi = 0;
	routing.entries[1] = routing.entries[0];
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing.nr = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, msi_routing_boundaries)
{
	struct mshv_test_irq_table routing = {
		.nr = 2,
		.entries = {
			{
				.gsi = 0,
				.address_lo = 0xfee00000,
				.data = 0x40,
			},
			{
				.gsi = MSHV_TEST_MAX_GSI,
				.address_lo = 0xfee00000,
				.data = 0x41,
			},
		},
	};
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));
	routing.nr = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, msi_routing_maximum)
{
	const __u32 route_count = MSHV_TEST_MAX_GSI + 1;
	struct mshv_user_irq_table *routing;
	size_t routing_size;
	int partition_fd;
	__u32 i;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	routing_size = sizeof(*routing) +
		       route_count * sizeof(routing->entries[0]);
	routing = calloc(1, routing_size);
	ASSERT_NE(NULL, routing);
	routing->nr = route_count;
	for (i = 0; i < route_count; i++) {
		routing->entries[i].gsi = i;
		routing->entries[i].address_lo = 0xfee00000;
		routing->entries[i].data = 0x40;
	}

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, routing));
	routing->nr = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, routing));

	free(routing);
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, msi_routing_entries_fault)
{
	struct mshv_user_irq_table *routing;
	void *mapping;
	int partition_fd;
	long page_size;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, (long)sizeof(*routing));
	mapping = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, mapping);
	ASSERT_EQ(0, mprotect((char *)mapping + page_size, page_size,
			      PROT_NONE));

	routing = (void *)((char *)mapping + page_size - sizeof(*routing));
	routing->nr = 1;
	routing->rsvd = 0;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_MSI_ROUTING,
			   routing, EFAULT);

	EXPECT_EQ(0, munmap(mapping, 2 * page_size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_routing_updates)
{
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	int partition_fd;
	int event_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.entries[0].data++;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.nr = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_gsi_boundaries)
{
	struct mshv_user_irqfd irqfd = {
		.gsi = MSHV_TEST_MAX_GSI,
	};
	int partition_fd;
	int event_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.gsi++;
	irqfd.flags = 0;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EINVAL);

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_signal_before_vp)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	struct mshv_create_vp create_vp = {};
	__u64 value = 1;
	ssize_t ret;
	int partition_fd;
	int event_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	ret = write(event_fd, &value, sizeof(value));
	ASSERT_EQ((ssize_t)sizeof(value), ret);
	errno = 0;
	ret = read(event_fd, &value, sizeof(value));
	EXPECT_EQ((ssize_t)-1, ret);
	EXPECT_EQ(EAGAIN, errno);

	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed after IRQFD signal: %s",
		       strerror(errno));

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_vp_creation_race)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	struct mshv_create_vp create_vp = {};
	struct irqfd_writer writer = {};
	pthread_barrier_t barrier;
	pthread_t thread;
	int partition_fd;
	int event_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	ASSERT_EQ(0, pthread_barrier_init(&barrier, NULL, 2));
	writer.barrier = &barrier;
	writer.event_fd = event_fd;
	writer.iterations = 256;
	ASSERT_EQ(0, pthread_create(&thread, NULL, write_irqfd, &writer));

	pthread_barrier_wait(&barrier);
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed during IRQFD writes: %s",
		       strerror(errno));

	ASSERT_EQ(0, pthread_join(thread, NULL));
	EXPECT_EQ(0, writer.error);
	EXPECT_EQ(0, pthread_barrier_destroy(&barrier));

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_routing_race)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	struct mshv_create_vp create_vp = {};
	struct irqfd_writer writer = {};
	pthread_barrier_t barrier;
	pthread_t thread;
	int partition_fd;
	int event_fd;
	int vp_fd;
	int i;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	ASSERT_EQ(0, pthread_barrier_init(&barrier, NULL, 2));
	writer.barrier = &barrier;
	writer.event_fd = event_fd;
	writer.iterations = 128;
	ASSERT_EQ(0, pthread_create(&thread, NULL, write_irqfd, &writer));

	pthread_barrier_wait(&barrier);
	for (i = 0; i < 32; i++) {
		routing.entries[0].data = 0x40 + (i & 1);
		ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING,
				   &routing));
	}

	ASSERT_EQ(0, pthread_join(thread, NULL));
	EXPECT_EQ(0, writer.error);
	EXPECT_EQ(0, pthread_barrier_destroy(&barrier));

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_resample)
{
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.resamplefd = -1,
		.gsi = 1,
		.flags = 1U << MSHV_IRQFD_BIT_RESAMPLE,
	};
	int partition_fd;
	int resample_fd;
	int event_fd;
	int null_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EBADF);

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_GE(null_fd, 0);
	irqfd.resamplefd = null_fd;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EINVAL);
	EXPECT_EQ(0, close(null_fd));

	resample_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(resample_fd, 0);
	irqfd.resamplefd = resample_fd;

#if defined(__x86_64__)
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EINVAL);
	routing.entries[0].data |= 1U << 15;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));
#endif

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.flags |= 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(resample_fd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_shared_resampler)
{
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40 | (1U << 15),
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
		.flags = 1U << MSHV_IRQFD_BIT_RESAMPLE,
	};
	int resample_fd[2];
	int partition_fd;
	int event_fd[2];
	int i;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	for (i = 0; i < 2; i++) {
		event_fd[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		ASSERT_GE(event_fd[i], 0);
		resample_fd[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		ASSERT_GE(resample_fd[i], 0);
		irqfd.fd = event_fd[i];
		irqfd.resamplefd = resample_fd[i];
		ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	}

	irqfd.flags |= 1U << MSHV_IRQFD_BIT_DEASSIGN;
	for (i = 0; i < 2; i++) {
		irqfd.fd = event_fd[i];
		irqfd.resamplefd = resample_fd[i];
		ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
		EXPECT_EQ(0, close(resample_fd[i]));
		EXPECT_EQ(0, close(event_fd[i]));
	}

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_signal)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	struct mshv_create_vp create_vp = {};
	__u64 value = 1;
	ssize_t ret;
	int partition_fd;
	int event_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	ret = write(event_fd, &value, sizeof(value));
	ASSERT_EQ((ssize_t)sizeof(value), ret);
	errno = 0;
	ret = read(event_fd, &value, sizeof(value));
	EXPECT_EQ((ssize_t)-1, ret);
	EXPECT_EQ(EAGAIN, errno);

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_pending_event)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	struct mshv_create_vp create_vp = {};
	int partition_fd;
	int event_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	event_fd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, shared_irqfd_rejected)
{
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	int partition_fd[2];
	int event_fd;

	partition_fd[0] = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd[0], 0)
		TH_LOG("creating partition 0 failed: %s", strerror(errno));
	partition_fd[1] = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd[1], 0)
		TH_LOG("creating partition 1 failed: %s", strerror(errno));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;

	ASSERT_EQ(0, ioctl(partition_fd[0], MSHV_IRQFD, &irqfd));
	expect_ioctl_errno(_metadata, partition_fd[1], MSHV_IRQFD, &irqfd,
			   EBUSY);

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd[0], MSHV_IRQFD, &irqfd));
	irqfd.flags = 0;
	ASSERT_EQ(0, ioctl(partition_fd[1], MSHV_IRQFD, &irqfd));
	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd[1], MSHV_IRQFD, &irqfd));

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd[1]));
	EXPECT_EQ(0, close(partition_fd[0]));
}

TEST_F(mshv, duplicated_irqfd_descriptor)
{
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	int partition_fd;
	int event_dup;
	int event_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	event_dup = fcntl(event_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(event_dup, 0);

	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	irqfd.fd = event_dup;
	irqfd.gsi = 2;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EBUSY);

	irqfd.gsi = 1;
	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.flags = 0;
	irqfd.gsi = 2;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	irqfd.fd = event_fd;
	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	EXPECT_EQ(0, close(event_dup));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, irqfd_lifecycle)
{
	struct mshv_user_irqfd irqfd = {
		.fd = -1,
		.gsi = 1,
	};
	int partition_fd;
	int event_fd;
	int null_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));

	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EBADF);

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_GE(null_fd, 0);
	irqfd.fd = null_fd;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EINVAL);
	EXPECT_EQ(0, close(null_fd));

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	irqfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.gsi = 2;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IRQFD, &irqfd,
			   EBUSY);

	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	irqfd.gsi = 1;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	irqfd.flags = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));
	irqfd.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, ioeventfd_lifecycle)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x1000,
		.len = 4,
		.fd = -1,
	};
	int partition_fd;
	int event_fd;
	int null_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	ioeventfd.len = 3;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	ioeventfd.addr = UINT64_MAX;
	ioeventfd.len = 2;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	ioeventfd.addr = 0x1000;
	ioeventfd.len = 4;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EBADF);

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_GE(null_fd, 0);
	ioeventfd.fd = null_fd;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	EXPECT_EQ(0, close(null_fd));

	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_PIO;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EOPNOTSUPP);
	ioeventfd.flags = 0;

	ioeventfd.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	ioeventfd.rsvd[0] = 0;

	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	ioeventfd.fd = event_fd;
	ioeventfd.datamatch = 0x1234;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd))
		TH_LOG("MSHV_IOEVENTFD assignment failed: %s",
		       strerror(errno));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.datamatch++;
	ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, ENOENT);

	ioeventfd.datamatch--;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, ENOENT);

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, ioeventfd_any_length)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x3000,
		.len = 0,
	};
	int partition_fd;
	int event_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	ioeventfd.fd = event_fd;

	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	ioeventfd.flags = 0;

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, ioeventfd_natural_lengths)
{
	const __u32 lengths[] = { 1, 2, 4, 8 };
	struct mshv_user_ioeventfd ioeventfd = {
		.datamatch = 0x12,
		.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH,
	};
	int partition_fd;
	int event_fd;
	size_t i;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	ioeventfd.fd = event_fd;

	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		ioeventfd.addr = 0x5000 + i * MSHV_HV_PAGE_SIZE;
		ioeventfd.len = lengths[i];
		ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd))
			TH_LOG("assigning IOEVENTFD length %u failed: %s",
			       lengths[i], strerror(errno));

		ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
		ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));
		ioeventfd.flags &= ~(1U << MSHV_IOEVENTFD_BIT_DEASSIGN);
	}

	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, duplicated_ioeventfd_descriptor)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x9000,
		.len = 4,
	};
	int partition_fd;
	int event_dup;
	int event_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd, 0);
	event_dup = fcntl(event_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(event_dup, 0);

	ioeventfd.fd = event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.fd = event_dup;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.flags = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.fd = event_fd;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(event_dup));
	EXPECT_EQ(0, close(event_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, ioeventfd_zero_length_collision)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0xa000,
		.len = 0,
	};
	int partition_fd;
	int event_fd[2];

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	event_fd[0] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd[0], 0);
	event_fd[1] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd[1], 0);

	ioeventfd.fd = event_fd[0];
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = event_fd[1];
	ioeventfd.len = 4;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.fd = event_fd[0];
	ioeventfd.len = 0;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(event_fd[1]));
	EXPECT_EQ(0, close(event_fd[0]));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, ioeventfd_collisions)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.datamatch = 1,
		.addr = 0x2000,
		.len = 4,
		.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH,
	};
	int partition_fd;
	int event_fd[2];

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	event_fd[0] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd[0], 0);
	event_fd[1] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(event_fd[1], 0);

	ioeventfd.fd = event_fd[0];
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = event_fd[1];
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.datamatch = 2;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = event_fd[0];
	ioeventfd.flags = 0;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.fd = event_fd[1];
	ioeventfd.datamatch = 2;
	ioeventfd.flags = (1U << MSHV_IOEVENTFD_BIT_DATAMATCH) |
			  (1U << MSHV_IOEVENTFD_BIT_DEASSIGN);
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = event_fd[0];
	ioeventfd.datamatch = 1;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(event_fd[1]));
	EXPECT_EQ(0, close(event_fd[0]));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, eventfd_cleanup_on_partition_close)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x4000,
		.len = 4,
	};
	struct mshv_user_irqfd irqfd = {
		.gsi = 1,
	};
	int partition_fd;
	int ioevent_fd;
	int irq_event_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	irq_event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(irq_event_fd, 0);
	irqfd.fd = irq_event_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IRQFD, &irqfd));

	ioevent_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(ioevent_fd, 0);
	ioeventfd.fd = ioevent_fd;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(irq_event_fd));
	EXPECT_EQ(0, close(ioevent_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, gpap_access_bitmap)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = 1,
	};
	__u8 bitmap;
	void *fault_page;
	void *guest_mem;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	guest_mem = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	fault_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_NONE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, fault_page);
	args.bitmap_ptr = (uintptr_t)fault_page;
	expect_ioctl_errno(_metadata, partition_fd,
			   MSHV_GET_GPAP_ACCESS_BITMAP, &args, EFAULT);
	EXPECT_EQ(0, munmap(fault_page, MSHV_HV_PAGE_SIZE));

	args.bitmap_ptr = (uintptr_t)&bitmap;
	bitmap = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	bitmap = 0;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(1, bitmap & 1);

	bitmap = 0;
	args.access_op = MSHV_GPAP_ACCESS_OP_CLEAR;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(1, bitmap & 1);

	bitmap = 0xff;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(0, bitmap & 1);

	bitmap = 0;
	args.access_type = MSHV_GPAP_ACCESS_TYPE_ACCESSED;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(1, bitmap & 1);

	bitmap = 0;
	args.access_op = MSHV_GPAP_ACCESS_OP_CLEAR;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(1, bitmap & 1);

	bitmap = 0xff;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ(0, bitmap & 1);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, gpap_access_bitmap_multiple_pages)
{
	enum { PAGE_COUNT = 10 };
	struct mshv_user_mem_region mem = {
		.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	__u16 bitmap;
	void *guest_mem;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	args.bitmap_ptr = (uintptr_t)&bitmap;
	bitmap = 0;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	bitmap = UINT16_MAX;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u16)0x03ff, bitmap);

	args.access_op = MSHV_GPAP_ACCESS_OP_CLEAR;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	bitmap = UINT16_MAX;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u16)0, bitmap);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, gpap_access_bitmap_buffer_bounds)
{
	enum { PAGE_COUNT = 9 };
	struct {
		__u8 before;
		__u8 bitmap[2];
		__u8 after;
	} output = {
		.before = 0xa5,
		.bitmap = { 0, 0 },
		.after = 0x5a,
	};
	struct mshv_user_mem_region mem = {
		.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	void *guest_mem;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));
	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	args.bitmap_ptr = (uintptr_t)output.bitmap;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u8)0xa5, output.before);
	EXPECT_EQ((__u8)0x5a, output.after);
	EXPECT_EQ((__u8)0xff, output.bitmap[0]);
	EXPECT_EQ((__u8)0x01, output.bitmap[1]);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, gpap_access_bitmap_batches)
{
	enum { PAGE_COUNT = 4096 };
	struct mshv_user_mem_region mem = {
		.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	__u8 bitmap[PAGE_COUNT / 8] = {};
	void *guest_mem;
	int partition_fd;
	int gpap_ret;
	size_t i;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));
	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	args.bitmap_ptr = (uintptr_t)bitmap;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	memset(bitmap, 0, sizeof(bitmap));
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	for (i = 0; i < ARRAY_SIZE(bitmap); i++)
		ASSERT_EQ((__u8)0xff, bitmap[i]);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, gpap_access_bitmap_subrange)
{
	enum { PAGE_COUNT = 10 };
	struct mshv_user_mem_region mem = {
		.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
		.guest_pfn = 100,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
		.gpap_base = 100,
	};
	__u16 bitmap;
	void *guest_mem;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));

	args.bitmap_ptr = (uintptr_t)&bitmap;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	bitmap = 0;
	args.access_op = MSHV_GPAP_ACCESS_OP_CLEAR;
	args.page_count = 4;
	args.gpap_base = 103;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u16)0x000f, bitmap);

	bitmap = 0;
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	args.page_count = PAGE_COUNT;
	args.gpap_base = 100;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u16)0x0387, bitmap);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, vp_mmap_length)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_create_vp create_vp = {};
	long page_size;
	void *mapping;
	int partition_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, 0);

	errno = 0;
	mapping = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
		       vp_fd, MSHV_VP_MMAP_OFFSET_REGISTERS * page_size);
	EXPECT_EQ(MAP_FAILED, mapping);
	EXPECT_EQ(EINVAL, errno);

	errno = 0;
	mapping = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
		       vp_fd,
		       MSHV_VP_MMAP_OFFSET_INTERCEPT_MESSAGE * page_size);
	EXPECT_EQ(MAP_FAILED, mapping);
	EXPECT_EQ(EINVAL, errno);

	mapping = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
		       MAP_SHARED, vp_fd,
		       MSHV_VP_MMAP_OFFSET_REGISTERS * page_size);
	ASSERT_NE(MAP_FAILED, mapping);
	EXPECT_EQ(MAP_FAILED,
		  mremap(mapping, MSHV_HV_PAGE_SIZE, 2 * MSHV_HV_PAGE_SIZE,
			 MREMAP_MAYMOVE));
	EXPECT_EQ(0, munmap(mapping, MSHV_HV_PAGE_SIZE));

	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, vp_ioctl_validation)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_create_vp create_vp = {};
	int partition_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	expect_ioctl_errno(_metadata, vp_fd, MSHV_INVALID_IOCTL, NULL,
			   ENOTTY);

	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, vp_mapping_survives_fd_close)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_create_vp create_vp = {};
	long page_size;
	void *intercept_page;
	void *register_page;
	int partition_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, 0);

	intercept_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
			      vp_fd,
			      MSHV_VP_MMAP_OFFSET_INTERCEPT_MESSAGE * page_size);
	ASSERT_NE(MAP_FAILED, intercept_page);
	register_page = mmap(NULL, MSHV_HV_PAGE_SIZE,
			     PROT_READ | PROT_WRITE, MAP_SHARED, vp_fd,
			     MSHV_VP_MMAP_OFFSET_REGISTERS * page_size);
	ASSERT_NE(MAP_FAILED, register_page);

	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));

	ASSERT_EQ(0, mlock(intercept_page, MSHV_HV_PAGE_SIZE));
	ASSERT_EQ(0, mlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(intercept_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(intercept_page, MSHV_HV_PAGE_SIZE));
}

TEST_F(mshv, partition_vp_lifecycle)
{
	struct mshv_create_vp create_vp = {};
	struct mshv_get_set_vp_state state = {};
	long page_size;
	void *intercept_page;
	void *register_page;
	void *state_page;
	void *mapping;
	int partition_fd;
	int vp_fd;

	partition_fd = create_partition(self->fd,
					1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	expect_cloexec(_metadata, partition_fd);

	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL))
		TH_LOG("MSHV_INITIALIZE_PARTITION failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL));

	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	expect_cloexec(_metadata, vp_fd);

	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_VP,
			   &create_vp, EEXIST);
	create_vp.vp_index = UINT32_MAX;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_CREATE_VP,
			   &create_vp, EINVAL);

	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, NULL,
			   EFAULT);
	expect_ioctl_errno(_metadata, vp_fd, MSHV_SET_VP_STATE, NULL,
			   EFAULT);
	state.type = MSHV_VP_STATE_COUNT;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EINVAL);

	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, 0);

	errno = 0;
	mapping = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED, vp_fd,
		       MSHV_VP_MMAP_OFFSET_COUNT * page_size);
	EXPECT_EQ(MAP_FAILED, mapping);
	EXPECT_EQ(EINVAL, errno);

	errno = 0;
	mapping = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED, vp_fd,
		       MSHV_VP_MMAP_OFFSET_GHCB * page_size);
	EXPECT_EQ(MAP_FAILED, mapping);
	EXPECT_EQ(ENODEV, errno);

	intercept_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
			      vp_fd,
			      MSHV_VP_MMAP_OFFSET_INTERCEPT_MESSAGE * page_size);
	ASSERT_NE(MAP_FAILED, intercept_page);
	ASSERT_EQ(0, mlock(intercept_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(intercept_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(intercept_page, MSHV_HV_PAGE_SIZE));

	register_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ, MAP_SHARED,
			     vp_fd,
			     MSHV_VP_MMAP_OFFSET_REGISTERS * page_size);
	ASSERT_NE(MAP_FAILED, register_page);
	ASSERT_EQ(0, mlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(register_page, MSHV_HV_PAGE_SIZE));

	ASSERT_EQ(0, close(partition_fd));
	partition_fd = -1;

	state_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, state_page);

	state = (struct mshv_get_set_vp_state) {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE - 1,
		.buf_ptr = (uintptr_t)state_page,
	};
	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EINVAL);
	state.buf_sz = MSHV_HV_PAGE_SIZE;
	state.buf_ptr++;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EINVAL);
	state.buf_ptr--;
	state.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EINVAL);
	state.rsvd[0] = 0;

	state.buf_sz = MSHV_HV_PAGE_SIZE;
	state.buf_ptr = (uintptr_t)state_page;
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_STATE, &state))
		TH_LOG("MSHV_GET_VP_STATE failed: %s", strerror(errno));
	EXPECT_EQ((__u32)MSHV_HV_PAGE_SIZE, state.buf_sz);
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_SET_VP_STATE, &state))
		TH_LOG("MSHV_SET_VP_STATE failed: %s", strerror(errno));
	EXPECT_EQ(0, munmap(state_page, MSHV_HV_PAGE_SIZE));

	EXPECT_EQ(0, close(vp_fd));
}

TEST_F(mshv, vp_state_faults)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *fault_page;
	int partition_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	fault_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_NONE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, fault_page);
	state.buf_ptr = (uintptr_t)fault_page;

	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EFAULT);
	expect_ioctl_errno(_metadata, vp_fd, MSHV_SET_VP_STATE, &state,
			   EFAULT);

	state.type = MSHV_VP_STATE_SYNTHETIC_TIMERS;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EFAULT);
	state.buf_sz = MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_SET_VP_STATE, &state,
			   EFAULT);

	EXPECT_EQ(0, munmap(fault_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, vp_state_partial_mapping)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = 2 * MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *state_pages;
	int partition_fd;
	int vp_fd;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	state_pages = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE,
			   PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, state_pages);
	ASSERT_EQ(0, mprotect((char *)state_pages + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
	state.buf_ptr = (uintptr_t)state_pages;

	expect_ioctl_errno(_metadata, vp_fd, MSHV_GET_VP_STATE, &state,
			   EFAULT);
	state.buf_sz = 2 * MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, vp_fd, MSHV_SET_VP_STATE, &state,
			   EFAULT);

	EXPECT_EQ(0, munmap(state_pages, 2 * MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, multiple_vps)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_create_vp create_vp = {};
	int partition_fd;
	int vp_fd[2];

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	vp_fd[0] = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd[0], 0)
		TH_LOG("creating VP 0 failed: %s", strerror(errno));
	create_vp.vp_index = 1;
	vp_fd[1] = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd[1], 0)
		TH_LOG("creating VP 1 failed: %s", strerror(errno));

	expect_cloexec(_metadata, vp_fd[0]);
	expect_cloexec(_metadata, vp_fd[1]);
	EXPECT_NE(vp_fd[0], vp_fd[1]);

	EXPECT_EQ(0, close(vp_fd[1]));
	EXPECT_EQ(0, close(vp_fd[0]));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv, vp_state_types)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	const __u8 state_types[] = {
		MSHV_VP_STATE_SIMP,
		MSHV_VP_STATE_SIEFP,
		MSHV_VP_STATE_SYNTHETIC_TIMERS,
	};
	struct mshv_get_set_vp_state state;
	struct mshv_create_vp create_vp = {};
	void *state_page;
	int partition_fd;
	int vp_fd;
	size_t i;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	state_page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, state_page);

	for (i = 0; i < ARRAY_SIZE(state_types); i++) {
		state = (struct mshv_get_set_vp_state) {
			.type = state_types[i],
			.buf_sz = MSHV_HV_PAGE_SIZE,
			.buf_ptr = (uintptr_t)state_page,
		};
		ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_STATE, &state))
			TH_LOG("GET state type %u failed: %s",
			       state_types[i], strerror(errno));
		EXPECT_GT(state.buf_sz, (__u32)0);
		EXPECT_LE(state.buf_sz, (__u32)MSHV_HV_PAGE_SIZE);

		state.buf_sz = MSHV_HV_PAGE_SIZE;
		ASSERT_EQ(0, ioctl(vp_fd, MSHV_SET_VP_STATE, &state))
			TH_LOG("SET state type %u failed: %s",
			       state_types[i], strerror(errno));
	}

	EXPECT_EQ(0, munmap(state_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}

#if defined(__x86_64__)
TEST_F(mshv, vp_xsave_state)
{
	const __u64 partition_flags = 1ULL << MSHV_PT_BIT_LAPIC;
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_XSAVE,
	};
	struct mshv_create_vp create_vp = {};
	size_t buffer_size = MSHV_HV_PAGE_SIZE;
	void *state_buffer;
	int partition_fd;
	int vp_fd;
	int ret;

	partition_fd = create_initialized_partition(self->fd, partition_flags);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	state_buffer = mmap(NULL, buffer_size, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, state_buffer);
	state.buf_sz = buffer_size;
	state.buf_ptr = (uintptr_t)state_buffer;
	ret = ioctl(vp_fd, MSHV_GET_VP_STATE, &state);
	if (ret) {
		ASSERT_EQ(EINVAL, errno);
		ASSERT_GT(state.buf_sz, (__u32)buffer_size);
		EXPECT_EQ(0, munmap(state_buffer, buffer_size));

		buffer_size = (state.buf_sz + MSHV_HV_PAGE_SIZE - 1) &
			      ~(size_t)(MSHV_HV_PAGE_SIZE - 1);
		ASSERT_LE(buffer_size, (size_t)UINT32_MAX);
		state_buffer = mmap(NULL, buffer_size,
				    PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		ASSERT_NE(MAP_FAILED, state_buffer);
		state.buf_sz = buffer_size;
		state.buf_ptr = (uintptr_t)state_buffer;
		ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_STATE, &state))
			TH_LOG("MSHV_GET_VP_STATE(XSAVE) failed: %s",
			       strerror(errno));
	}

	EXPECT_LE(state.buf_sz, (__u32)buffer_size);
	state.buf_sz = buffer_size;
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_SET_VP_STATE, &state))
		TH_LOG("MSHV_SET_VP_STATE(XSAVE) failed: %s",
		       strerror(errno));

	EXPECT_EQ(0, munmap(state_buffer, buffer_size));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
}
#endif

TEST_HARNESS_MAIN