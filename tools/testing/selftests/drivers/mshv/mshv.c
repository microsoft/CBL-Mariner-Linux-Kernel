// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tests for the Microsoft Hypervisor root partition driver.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
#include <cpuid.h>
#endif

#include <linux/memfd.h>
#include <linux/falloc.h>
#include <linux/types.h>

#include "../../kselftest_harness.h"
#include "mshv_test_helpers.h"

#define MSHV_INVALID_IOCTL _IO(MSHV_IOCTL, 0xff)
#define MSHV_TEST_MAX_GSI 4095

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
#if defined(MSHV_GET_GPAP_RANGE_ACCESS)
	EXPECT_EQ((size_t)40, sizeof(struct mshv_gpap_range_access_states));
#endif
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

/*
 * Parse allocation-profile text without a hypervisor. Duplicate allocation
 * tags must be combined, absolute build paths normalized, and shared deposit
 * pages distinguished from allocations with a strict lifetime.
 */
TEST(allocation_profile_parser)
{
	char text[] =
		"allocinfo - version: 2.0\n"
		"# <size> <calls> <tag info>\n"
		"160 1 drivers/hv/mshv_root_main.c:10 [mshv_root] func:create\n"
		"320 2 /build/drivers/hv/mshv_root_main.c:10 [mshv_root] func:create\t\n"
		"4096 1 drivers/hv/hv_proc.c:46 func:hv_alloc_dep_pages\n"
		"4096 1 drivers/hv/hv_proc.c:100 func:hv_call_deposit_pages\n"
		"4096 1 mm/slub.c:100 func:unrelated accurate:no\n";
	struct mshv_test_alloc_snapshot snapshot = {};
	const struct mshv_test_alloc_site *site;
	FILE *stream;
	int ret;

	stream = fmemopen(text, strlen(text), "r");
	ASSERT_NE(NULL, stream);
	ret = mshv_test_parse_allocinfo(stream, &snapshot);
	EXPECT_EQ(0, fclose(stream));
	ASSERT_EQ(0, ret);
	EXPECT_EQ((size_t)3, snapshot.count);
	site = mshv_test_find_alloc_site(&snapshot,
			"drivers/hv/mshv_root_main.c:10 [mshv_root] func:create");
	ASSERT_NE(NULL, site);
	EXPECT_EQ(480LL, site->bytes);
	EXPECT_EQ(3LL, site->calls);
	EXPECT_FALSE(site->shared_deposit);
	site = mshv_test_find_alloc_site(&snapshot,
			"drivers/hv/hv_proc.c:46 func:hv_alloc_dep_pages");
	ASSERT_NE(NULL, site);
	EXPECT_TRUE(site->shared_deposit);
	site = mshv_test_find_alloc_site(&snapshot,
			"drivers/hv/hv_proc.c:100 func:hv_call_deposit_pages");
	ASSERT_NE(NULL, site);
	EXPECT_FALSE(site->shared_deposit);
	mshv_test_free_allocinfo(&snapshot);
}

/*
 * Unusable accounting must not look like a zero-allocation baseline. Reject
 * inaccurate, malformed, overflowing, or unsupported input and discard any
 * partially collected snapshot.
 */
TEST(allocation_profile_invalid_input)
{
	const struct {
		const char *text;
		int error;
	} cases[] = {
		{ "allocinfo - version: 3.0\n", EOPNOTSUPP },
		{ "allocinfo - version: 2.0\n", ENODATA },
		{ "allocinfo - version: 2.0\n"
		  "64 nope drivers/hv/mshv_root_main.c:10 func:create\n", EPROTO },
		{ "allocinfo - version: 2.0\n"
		  "64+1 drivers/hv/mshv_root_main.c:10 func:create\n", EPROTO },
		{ "allocinfo - version: 2.0\n"
		  "-64 1 drivers/hv/mshv_root_main.c:10 func:create\n", EPROTO },
		{ "allocinfo - version: 2.0\n"
		  "64 -1 drivers/hv/mshv_root_main.c:10 func:create\n", EPROTO },
		{ "allocinfo - version: 2.0\n"
		  "64 1 drivers/hv/mshv_root_main.c:10 func:create accurate:no\n",
		  EOPNOTSUPP },
		{ "allocinfo - version: 2.0\n"
		  "9223372036854775808 1 drivers/hv/mshv_root_main.c:10 func:create\n",
		  EPROTO },
		{ "allocinfo - version: 2.0\n"
		  "9223372036854775807 1 drivers/hv/mshv_root_main.c:10 func:create\n"
		  "1 1 drivers/hv/mshv_root_main.c:10 func:create\n", EPROTO },
	};
	struct mshv_test_alloc_snapshot snapshot = {};
	FILE *stream;
	size_t i;
	int ret, error;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		stream = fmemopen((void *)cases[i].text, strlen(cases[i].text), "r");
		ASSERT_NE(NULL, stream);
		ret = mshv_test_parse_allocinfo(stream, &snapshot);
		error = errno;
		EXPECT_EQ(0, fclose(stream));
		EXPECT_EQ(-1, ret)
			TH_LOG("case %zu unexpectedly accepted", i);
		EXPECT_EQ(cases[i].error, error);
		EXPECT_EQ((size_t)0, snapshot.count);
		EXPECT_EQ(NULL, snapshot.sites);
		mshv_test_free_allocinfo(&snapshot);
	}
}

/*
 * Reclamation compares individual allocation sites, not a grand total that can
 * hide one leak behind an unrelated free. Shared deposit-pool growth alone
 * must not fail the comparison, but new or missing nonzero sites must.
 */
TEST(allocation_profile_comparison)
{
	struct mshv_test_alloc_site old_sites[] = {
		{ .tag = "partition", .bytes = 64, .calls = 1 },
		{ .tag = "vp", .bytes = 64, .calls = 1 },
		{ .tag = "deposit", .shared_deposit = true },
	};
	struct mshv_test_alloc_site new_sites[] = {
		{ .tag = "vp", .bytes = 64, .calls = 1 },
		{ .tag = "partition", .bytes = 64, .calls = 1 },
		{ .tag = "deposit", .bytes = 4096, .calls = 1, .shared_deposit = true },
		{ .tag = "new" },
	};
	struct mshv_test_alloc_snapshot before = {
		.sites = old_sites, .count = ARRAY_SIZE(old_sites),
	};
	struct mshv_test_alloc_snapshot after = {
		.sites = new_sites, .count = ARRAY_SIZE(new_sites),
	};

	EXPECT_TRUE(mshv_test_allocations_match(&before, &after));
	new_sites[0].bytes++;
	new_sites[1].bytes--;
	EXPECT_FALSE(mshv_test_allocations_match(&before, &after));
	new_sites[0].bytes--;
	new_sites[1].bytes++;
	new_sites[0].calls++;
	EXPECT_FALSE(mshv_test_allocations_match(&before, &after));
	new_sites[0].calls--;
	new_sites[3].bytes = 1;
	new_sites[3].calls = 1;
	EXPECT_FALSE(mshv_test_allocations_match(&before, &after));
	new_sites[3].bytes = 0;
	new_sites[3].calls = 0;
	after.count = 1;
	EXPECT_FALSE(mshv_test_allocations_match(&before, &after));
}

FIXTURE(mshv_guest_memfd)
{
	int fd;
	int partition_fd;
};

FIXTURE_SETUP(mshv_guest_memfd)
{
	self->fd = -1;
	self->partition_fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;

#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)
	self->partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(self->partition_fd, 0);
#endif
}

FIXTURE_TEARDOWN(mshv_guest_memfd)
{
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->fd >= 0)
		close(self->fd);
}

#if defined(MSHV_CREATE_GUEST_MEMFD) && defined(MSHV_SET_GUEST_MEMFD_REGION)

TEST_F(mshv_guest_memfd, guest_memfd_creation_validation)
{
	struct mshv_create_guest_memfd args = {
		.size = MSHV_HV_PAGE_SIZE,
	};
	int fd;
	const __u64 sizes[] = { 0, 1, MSHV_HV_PAGE_SIZE + 1, 1ULL << 63 };
	size_t i;

	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   NULL, EFAULT);
	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		errno = 0;
		fd = create_guest_memfd(self->partition_fd, sizes[i], 0);
		EXPECT_EQ(-1, fd);
		EXPECT_EQ(EINVAL, errno);
		if (fd >= 0)
			close(fd);
	}
	args.flags = 1ULL << 63;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   &args, EINVAL);
	args.flags = 0;
	args.reserved[3] = 1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_GUEST_MEMFD,
			   &args, EINVAL);
}

TEST_F(mshv_guest_memfd, guest_memfd_mmap_and_punch)
{
	struct mshv_guest_memfd_region region = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
		.guest_memfd_offset = MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	const size_t size = 3 * MSHV_HV_PAGE_SIZE;
	unsigned char *mem;
	int fd, restricted;
	size_t i;
	char byte;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, NULL));
	restricted = create_guest_memfd(self->partition_fd, size, 0);
	ASSERT_GE(restricted, 0);
	errno = 0;
	EXPECT_EQ(MAP_FAILED, mmap(NULL, size, PROT_READ | PROT_WRITE,
				   MAP_SHARED, restricted, 0));
	EXPECT_EQ(ENODEV, errno);
	EXPECT_EQ(0, close(restricted));
	fd = create_guest_memfd(self->partition_fd, size, MSHV_GUEST_MEMFD_MMAP);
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
	memset(mem, MSHV_TEST_POISON_BYTE_ALT, size);
	region.guest_memfd = fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	ASSERT_EQ(0, fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
			       MSHV_HV_PAGE_SIZE, MSHV_HV_PAGE_SIZE));
	for (i = 0; i < size; i++)
		ASSERT_EQ(i / MSHV_HV_PAGE_SIZE == 1 ? 0 : MSHV_TEST_POISON_BYTE_ALT,
			  mem[i]);
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, munmap(mem, size));
	EXPECT_EQ(0, close(fd));
}

TEST_F(mshv_guest_memfd, guest_memfd_binding_validation)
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
	int other_partition, fd, other_fd, ordinary;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, NULL));
	other_partition = create_partition(self->fd, 0);
	ASSERT_GE(other_partition, 0);
	fd = create_guest_memfd(self->partition_fd, 4 * MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(fd, 0);
	other_fd = create_guest_memfd(other_partition, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(other_fd, 0);
	ordinary = memfd_create("not-guest-memory", MFD_CLOEXEC);
	ASSERT_GE(ordinary, 0);

	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   NULL, EFAULT);
	region.guest_memfd = -1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EBADF);
	region.guest_memfd = ordinary;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd = other_fd;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd = fd;
	region.reserved[1] = 1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.reserved[1] = 0;
	region.flags = 1U << 31;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE;
	region.guest_memfd_offset = 1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = 4 * MSHV_HV_PAGE_SIZE;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = MSHV_HV_PAGE_SIZE;
	region.guest_pfn = UINT64_MAX >> 12;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_pfn = 0x100;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMORY,
			   &legacy, EINVAL);
	region.guest_pfn = 0x200;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	region.guest_memfd_offset = 2 * MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	region.guest_memfd_offset = 0;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EINVAL);
	region.guest_memfd_offset = 2 * MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.guest_pfn = 0x100;
	region.guest_memfd_offset = MSHV_HV_PAGE_SIZE;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(ordinary));
	EXPECT_EQ(0, close(other_fd));
	EXPECT_EQ(0, close(other_partition));
	EXPECT_EQ(0, close(fd));
}

TEST_F(mshv_guest_memfd, guest_memfd_close_and_rebind)
{
	struct mshv_guest_memfd_region region = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = 0x100,
	};
	int fd, replacement, duplicate;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, NULL));
	fd = create_guest_memfd(self->partition_fd, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(fd, 0);
	replacement = create_guest_memfd(self->partition_fd, MSHV_HV_PAGE_SIZE, 0);
	ASSERT_GE(replacement, 0);
	duplicate = dup(fd);
	ASSERT_GE(duplicate, 0);
	region.guest_memfd = fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(fd));
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 0;
	region.guest_memfd = duplicate;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	EXPECT_EQ(0, close(duplicate));
	region.guest_memfd = replacement;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION,
			   &region, EEXIST);
	region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	region.flags = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMFD_REGION, &region));
	/* The memory fd must keep the partition alive without a reference cycle. */
	EXPECT_EQ(0, close(self->partition_fd));
	self->partition_fd = -1;
	EXPECT_EQ(0, close(replacement));
}
#else
TEST_F(mshv_guest_memfd, guest_memfd_creation_validation)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv_guest_memfd, guest_memfd_mmap_and_punch)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv_guest_memfd, guest_memfd_binding_validation)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}

TEST_F(mshv_guest_memfd, guest_memfd_close_and_rebind)
{
	SKIP(return, "Kernel headers do not provide the guest-memory-fd API");
}
#endif

FIXTURE(mshv)
{
	int fd;
};

FIXTURE_SETUP(mshv)
{
	self->fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv)
{
	if (self->fd >= 0)
		close(self->fd);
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

FIXTURE(mshv_partition)
{
	int fd;
};

FIXTURE_SETUP(mshv_partition)
{
	self->fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv_partition)
{
	if (self->fd >= 0)
		close(self->fd);
}

TEST_F(mshv_partition, create_partition_validation)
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

TEST_F(mshv_partition, create_partition_v2_fault)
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

TEST_F(mshv_partition, create_partition_v2)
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

TEST_F(mshv_partition, multiple_partitions)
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

TEST_F(mshv_partition, partition_survives_device_close)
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

TEST_F(mshv_partition, partition_ioctl_validation)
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

TEST_F(mshv_partition, eventfd_cleanup_on_partition_close)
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

TEST_F(mshv_partition, partition_vp_lifecycle)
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

FIXTURE(mshv_reclamation)
{
	int fd;
};

FIXTURE_SETUP(mshv_reclamation)
{
	const char *enabled = getenv("MSHV_RUN_RECLAMATION");

	self->fd = -1;
	if (!enabled || strcmp(enabled, "1"))
		SKIP(return, "Slow test disabled; set MSHV_RUN_RECLAMATION=1 to enable");

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv_reclamation)
{
	if (self->fd >= 0)
		close(self->fd);
}

#define MSHV_RECLAIM_PARTITIONS	8
#define MSHV_RECLAIM_VPS		8
#define MSHV_RECLAIM_BATCHES	100
#define MSHV_RECLAIM_WARMUP	3
#define MSHV_RECLAIM_WAIT_MS	60000

struct mshv_reclaim_partition {
	int fd;
	struct {
		int fd;
		void *pages[2];
	} vps[MSHV_RECLAIM_VPS];
};

struct mshv_reclaim_hv_stats {
	unsigned long long partitions;
	unsigned long long vps;
};

static int reclaim_read_hv_stats(struct mshv_reclaim_hv_stats *stats)
{
	bool partitions = false, vps = false;
	char line[256];
	FILE *stream;
	int error = 0;

	stream = fopen("/sys/kernel/debug/mshv/stats", "re");
	if (!stream)
		return -1;
	while (fgets(line, sizeof(line), stream)) {
		if (sscanf(line, "HvPartitions : %llu", &stats->partitions) == 1)
			partitions = true;
		if (sscanf(line, "HvVirtualProcessors : %llu", &stats->vps) == 1)
			vps = true;
	}
	if (ferror(stream))
		error = EIO;
	else if (!partitions || !vps)
		error = ENODATA;
	if (fclose(stream) && !error)
		error = errno;
	if (error)
		errno = error;
	return error ? -1 : 0;
}

static long long reclaim_function_calls(const struct mshv_test_alloc_snapshot *snapshot,
				       const char *function)
{
	long long calls = 0;
	bool found = false;
	const char *name;
	size_t i;

	for (i = 0; i < snapshot->count; i++) {
		name = strstr(snapshot->sites[i].tag, " func:");
		if (name && !strcmp(name + 6, function)) {
			calls += snapshot->sites[i].calls;
			found = true;
		}
	}
	return found ? calls : -1;
}

static void reclaim_log_allocations(struct __test_metadata *_metadata,
				   const struct mshv_test_alloc_snapshot *before,
				   const struct mshv_test_alloc_snapshot *after,
				   int batch, bool shared_only)
{
	const struct mshv_test_alloc_site *old, *site;
	long long bytes, calls;
	size_t i;

	for (i = 0; i < after->count; i++) {
		site = &after->sites[i];
		if (shared_only && !site->shared_deposit)
			continue;
		old = mshv_test_find_alloc_site(before, site->tag);
		bytes = site->bytes - (old ? old->bytes : 0);
		calls = site->calls - (old ? old->calls : 0);
		if (bytes || calls)
			TH_LOG("batch %d: %s: %+lld bytes, %+lld allocations%s",
			       batch, site->tag, bytes, calls,
			       site->shared_deposit ? " (shared deposit pool; diagnostic)" : "");
	}
	if (shared_only)
		return;
	for (i = 0; i < before->count; i++) {
		site = &before->sites[i];
		if ((site->bytes || site->calls) &&
		    !mshv_test_find_alloc_site(after, site->tag))
			TH_LOG("batch %d: allocation site disappeared: %s",
			       batch, site->tag);
	}
}

static int reclaim_wait(struct __test_metadata *_metadata,
			const struct mshv_test_alloc_snapshot *before,
			struct mshv_test_alloc_snapshot *current,
			const struct mshv_reclaim_hv_stats *baseline,
			int batch, bool live)
{
	const char *partition_func = "mshv_ioctl_create_partition";
	const char *vp_func = "mshv_partition_ioctl_create_vp";
	const char *phase = live ? "live accounting" :
				  before ? "reclamation" : "initial idle baseline";
	struct mshv_reclaim_hv_stats expected = *baseline, stats = {};
	long long partitions, vps;
	int64_t start, now, last_log;
	bool match;

	if (live) {
		expected.partitions += MSHV_RECLAIM_PARTITIONS;
		expected.vps += MSHV_RECLAIM_PARTITIONS * MSHV_RECLAIM_VPS;
	}
	start = mshv_test_now_ms();
	if (start < 0)
		return -1;
	last_log = start;
	for (;;) {
		if (mshv_test_read_allocinfo(current) ||
		    reclaim_read_hv_stats(&stats))
			return -1;
		partitions = reclaim_function_calls(current, partition_func);
		vps = reclaim_function_calls(current, vp_func);
		if (live)
			match = partitions >= reclaim_function_calls(before, partition_func) +
					      MSHV_RECLAIM_PARTITIONS &&
				vps >= reclaim_function_calls(before, vp_func) +
				       MSHV_RECLAIM_PARTITIONS * MSHV_RECLAIM_VPS;
		else if (before)
			match = mshv_test_allocations_match(before, current);
		else
			match = !partitions && !vps;
		if (match && stats.partitions == expected.partitions &&
		    stats.vps == expected.vps)
			return 0;
		now = mshv_test_now_ms();
		if (now < 0)
			return -1;
		if (now - start >= MSHV_RECLAIM_WAIT_MS)
			break;
		if (now - last_log >= 5000) {
			TH_LOG("batch %d: waiting for %s (%lld/%d ms)",
			       batch, phase, (long long)(now - start), MSHV_RECLAIM_WAIT_MS);
			TH_LOG("HvPartitions=%llu/%llu, HvVirtualProcessors=%llu/%llu",
			       stats.partitions, expected.partitions, stats.vps, expected.vps);
			last_log = now;
		}
		usleep(100000);
	}
	TH_LOG("batch %d: %s timeout: HvPartitions=%llu/%llu, HvVirtualProcessors=%llu/%llu",
	       batch, live ? "live accounting" : "reclamation",
	       stats.partitions, expected.partitions, stats.vps, expected.vps);
	TH_LOG("Outstanding allocations: partitions=%lld, VPs=%lld", partitions, vps);
	if (before)
		reclaim_log_allocations(_metadata, before, current, batch, false);
	errno = ETIMEDOUT;
	return -1;
}

static int reclaim_close_batch(struct __test_metadata *_metadata,
			       struct mshv_reclaim_partition *partitions,
			       bool partition_first)
{
	int i, j, k, error = 0;

	for (i = 0; i < MSHV_RECLAIM_PARTITIONS; i++) {
		if (partition_first && partitions[i].fd >= 0) {
			if (close(partitions[i].fd)) {
				error = errno;
				TH_LOG("closing partition %d: %s", i, strerror(error));
			}
			partitions[i].fd = -1;
		}
		for (j = 0; j < MSHV_RECLAIM_VPS; j++) {
			for (k = 0; k < 2; k++) {
				if (partitions[i].vps[j].pages[k] == MAP_FAILED)
					continue;
				if (munmap(partitions[i].vps[j].pages[k],
					   MSHV_HV_PAGE_SIZE)) {
					error = errno;
					TH_LOG("unmapping partition %d VP%d page %d: %s",
					       i, j, k, strerror(error));
				}
			}
			if (partitions[i].vps[j].fd >= 0 &&
			    close(partitions[i].vps[j].fd)) {
				error = errno;
				TH_LOG("closing partition %d VP%d: %s", i, j,
				       strerror(error));
			}
		}
		if (partitions[i].fd >= 0 && close(partitions[i].fd)) {
			error = errno;
			TH_LOG("closing partition %d: %s", i, strerror(error));
		}
	}
	if (error)
		errno = error;
	return error ? -1 : 0;
}

static int reclaim_run_batch(struct __test_metadata *_metadata, int fd,
			     const struct mshv_test_alloc_snapshot *before,
			     struct mshv_test_alloc_snapshot *current,
			     const struct mshv_reclaim_hv_stats *baseline,
			     int batch)
{
	const unsigned int offsets[] = {
		MSHV_VP_MMAP_OFFSET_REGISTERS,
		MSHV_VP_MMAP_OFFSET_INTERCEPT_MESSAGE,
	};
	struct mshv_reclaim_partition partitions[MSHV_RECLAIM_PARTITIONS];
	const char *step = "creating partition";
	struct mshv_create_vp create_vp = {};
	int i, j = -1, k, error = 0;
	void *page;

	for (i = 0; i < MSHV_RECLAIM_PARTITIONS; i++) {
		partitions[i].fd = -1;
		for (j = 0; j < MSHV_RECLAIM_VPS; j++) {
			partitions[i].vps[j].fd = -1;
			for (k = 0; k < 2; k++)
				partitions[i].vps[j].pages[k] = MAP_FAILED;
		}
	}
	for (i = 0; i < MSHV_RECLAIM_PARTITIONS; i++) {
		j = -1;
		step = "creating initialized partition";
		partitions[i].fd = create_initialized_partition(fd,
							1ULL << MSHV_PT_BIT_LAPIC);
		if (partitions[i].fd < 0)
			goto fail;
		for (j = 0; j < MSHV_RECLAIM_VPS; j++) {
			step = "creating VP";
			create_vp.vp_index = j;
			partitions[i].vps[j].fd = ioctl(partitions[i].fd,
						      MSHV_CREATE_VP, &create_vp);
			if (partitions[i].vps[j].fd < 0)
				goto fail;
			for (k = 0; k < 2; k++) {
				step = k ? "mapping intercept page" : "mapping register page";
				page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ,
					    MAP_SHARED, partitions[i].vps[j].fd,
					    offsets[k] * MSHV_HV_PAGE_SIZE);
				partitions[i].vps[j].pages[k] = page;
				if (page == MAP_FAILED)
					goto fail;
				/* Fault in the read-only mapping without changing VP state. */
				(void)__atomic_load_n((unsigned char *)page, __ATOMIC_RELAXED);
			}
		}
	}
	TH_LOG("batch %d: resources created; checking live accounting", batch);
	if (reclaim_wait(_metadata, before, current, baseline, batch, true))
		error = errno;
	goto cleanup;

fail:
	error = errno;
	TH_LOG("batch %d: %s, partition %d VP%d: %s",
	       batch, step, i, j, strerror(error));
cleanup:
	TH_LOG("batch %d: closing resources (%s)", batch,
	       batch & 1 ? "partition fd first" : "VPs first");
	if (reclaim_close_batch(_metadata, partitions, batch & 1) && !error)
		error = errno;
	if (!error) {
		TH_LOG("batch %d: resources closed; waiting for reclamation", batch);
		if (reclaim_wait(_metadata, before, current, baseline, batch, false))
			error = errno;
	}
	if (error) {
		errno = error;
		return -1;
	}
	reclaim_log_allocations(_metadata, before, current, batch, true);
	return 0;
}

/*
 * Opt in with MSHV_RUN_RECLAMATION=1; this slow test is skipped by default.
 * On an otherwise idle hypervisor with accurate allocation profiling enabled,
 * repeatedly create eight initialized partitions with eight mapped VPs each.
 * Both close orders must reclaim per-site driver allocations and restore HV
 * object counts, allowing bounded waits for RCU frees and stats refreshes.
 * Shared deposit-pool growth is reported, not classified as a driver leak.
 */
TEST_F_TIMEOUT(mshv_reclamation, partition_vp_memory_reclamation, 1800)
{
	struct mshv_test_alloc_snapshot before = {}, current = {};
	struct mshv_reclaim_hv_stats baseline = {};
	int ret, error, batch;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return, "Allocation reclamation test requires 4 KiB host pages");
	ret = mshv_test_read_allocinfo(&before);
	error = errno;
	if (ret && (error == ENOENT || error == EACCES || error == EPERM ||
		    error == EOPNOTSUPP || error == ENODATA))
		SKIP(return, "Enabled, accurate MSHV allocation profiling is unavailable: %s",
		     strerror(error));
	ASSERT_EQ(0, ret)
		TH_LOG("reading allocation baseline: %s", strerror(error));
	ret = reclaim_read_hv_stats(&baseline);
	error = errno;
	if (ret && (error == ENOENT || error == EACCES || error == ENODATA)) {
		mshv_test_free_allocinfo(&before);
		SKIP(return, "MSHV hypervisor statistics are unavailable: %s",
		     strerror(error));
	}
	EXPECT_EQ(0, ret)
		TH_LOG("reading hypervisor baseline: %s", strerror(error));
	if (ret)
		goto out;
	if (baseline.partitions != 1) {
		mshv_test_free_allocinfo(&before);
		SKIP(return, "Requires no child partitions or concurrent VM activity");
	}
	if (reclaim_function_calls(&before, "mshv_ioctl_create_partition") < 0 ||
	    reclaim_function_calls(&before, "mshv_partition_ioctl_create_vp") < 0) {
		mshv_test_free_allocinfo(&before);
		SKIP(return, "Partition/VP allocation sites are not exposed by this kernel");
	}
	TH_LOG("Starting %d warmup + %d measured batches of %d partitions x %d VPs",
	       MSHV_RECLAIM_WARMUP, MSHV_RECLAIM_BATCHES,
	       MSHV_RECLAIM_PARTITIONS, MSHV_RECLAIM_VPS);
	TH_LOG("Waiting for initial idle baseline (up to %d ms)", MSHV_RECLAIM_WAIT_MS);
	/* Do not baseline objects still awaiting RCU reclamation from earlier tests. */
	ret = reclaim_wait(_metadata, NULL, &before, &baseline, 0, false);
	EXPECT_EQ(0, ret)
		TH_LOG("waiting for initial idle baseline: %s", strerror(errno));
	if (ret)
		goto out;
	TH_LOG("Baseline ready: HvPartitions=%llu, HvVirtualProcessors=%llu",
	       baseline.partitions, baseline.vps);
	for (batch = 1; batch <= MSHV_RECLAIM_WARMUP + MSHV_RECLAIM_BATCHES; batch++) {
		TH_LOG("batch %d/%d (%s): creating %d partitions x %d VPs",
		       batch, MSHV_RECLAIM_WARMUP + MSHV_RECLAIM_BATCHES,
		       batch <= MSHV_RECLAIM_WARMUP ? "warmup" : "measured",
		       MSHV_RECLAIM_PARTITIONS, MSHV_RECLAIM_VPS);
		ret = reclaim_run_batch(_metadata, self->fd, &before, &current,
					&baseline, batch);
		EXPECT_EQ(0, ret)
			TH_LOG("batch %d failed: %s", batch, strerror(errno));
		if (ret)
			goto out;
		TH_LOG("batch %d complete: driver allocations and HV counts restored", batch);
		if (batch == MSHV_RECLAIM_WARMUP) {
			mshv_test_free_allocinfo(&before);
			before = current;
			memset(&current, 0, sizeof(current));
			TH_LOG("Warmup complete; starting measured batches");
		}
	}
	TH_LOG("Reclaimed %d batches of %d partitions x %d VPs, plus %d warmups",
	       MSHV_RECLAIM_BATCHES, MSHV_RECLAIM_PARTITIONS, MSHV_RECLAIM_VPS,
	       MSHV_RECLAIM_WARMUP);
	TH_LOG("Shared deposit-pool changes are diagnostic only, not a memory-leak verdict");
out:
	mshv_test_free_allocinfo(&current);
	mshv_test_free_allocinfo(&before);
}

static const struct mshv_device_attr mshv_device_file_add = {
	.group = MSHV_DEV_VFIO_FILE,
	.attr = MSHV_DEV_VFIO_FILE_ADD,
};
FIXTURE(mshv_device)
{
	int fd;
	int partition_fd;
	int duplicate_fd;
	int event_fd;
	struct mshv_create_device device;
	struct mshv_create_device second_device;
	__u8 *scratch;
	size_t page_size;
};

FIXTURE_SETUP(mshv_device)
{
	long page_size;
	int ret;

	self->fd = -1;
	self->partition_fd = -1;
	self->duplicate_fd = -1;
	self->event_fd = -1;
	self->device = (struct mshv_create_device) {
		.type = MSHV_DEV_TYPE_VFIO,
		.fd = UINT32_MAX,
	};
	self->second_device = self->device;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
	self->partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(self->partition_fd, 0)
		TH_LOG("initializing device-test partition: %s", strerror(errno));

	self->device.flags = MSHV_CREATE_DEVICE_TEST;
	ret = ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_CREATE_DEVICE is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("probing VFIO device support: %s", strerror(errno));
	ASSERT_EQ(UINT32_MAX, self->device.fd);
	self->device.flags = 0;

	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, (long)sizeof(struct mshv_device_attr));
	self->page_size = page_size;
	self->scratch = mmap(NULL, 2 * self->page_size, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + self->page_size,
			      self->page_size, PROT_NONE));
}

FIXTURE_TEARDOWN(mshv_device)
{
	/* ASSERT can enter teardown with its optional-handler trigger still set. */
	_metadata->trigger = 0;
	if (self->second_device.fd != UINT32_MAX)
		EXPECT_EQ(0, close(self->second_device.fd));
	if (self->duplicate_fd >= 0)
		EXPECT_EQ(0, close(self->duplicate_fd));
	if (self->device.fd != UINT32_MAX)
		EXPECT_EQ(0, close(self->device.fd));
	if (self->event_fd >= 0)
		EXPECT_EQ(0, close(self->event_fd));
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 2 * self->page_size));
}

/*
 * With an empty partition, repeated CREATE_DEVICE_TEST probes must leave the
 * request, including its sentinel fd, unchanged and not occupy the bridge
 * slot. A subsequent real creation must return a usable close-on-exec fd in
 * the request, rather than as the ioctl return value.
 */
TEST_F(mshv_device, device_create_probe)
{
	struct mshv_device_attr attr = mshv_device_file_add;
	struct mshv_create_device original;
	int flags, i;

	self->device.flags = MSHV_CREATE_DEVICE_TEST;
	original = self->device;
	for (i = 0; i < 2; i++) {
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE,
				   &self->device));
		ASSERT_EQ(0, memcmp(&original, &self->device, sizeof(original)));
	}

	self->device.flags = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	expect_cloexec(_metadata, self->device.fd);
	flags = fcntl(self->device.fd, F_GETFL);
	ASSERT_GE(flags, 0);
	EXPECT_EQ(O_RDWR, flags & O_ACCMODE);
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
}

/*
 * With no bridge installed, an unsupported type and unreadable creation
 * requests must fail with ENODEV and EFAULT respectively, without changing
 * readable input or consuming the device slot. Normal creation and an
 * attribute query must still succeed after all rejected requests.
 */
TEST_F(mshv_device, device_create_validation)
{
	struct mshv_device_attr attr = mshv_device_file_add;
	const size_t readable = sizeof(self->device) - 1;
	void *partial = self->scratch + self->page_size - readable;
	void *bad[] = { NULL, self->scratch + self->page_size, partial };
	struct mshv_create_device original;
	size_t i;

	self->device.type = MSHV_DEV_TYPE_MAX;
	original = self->device;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_DEVICE,
			   &self->device, ENODEV);
	ASSERT_EQ(0, memcmp(&original, &self->device, sizeof(original)));

	self->device.type = MSHV_DEV_TYPE_VFIO;
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		memcpy(partial, &self->device, readable);
		expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_DEVICE,
				   bad[i], EFAULT);
		EXPECT_EQ(0, memcmp(partial, &self->device, readable));
	}

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
}

/*
 * A partition permits only one VFIO bridge. Duplicating its fd and closing
 * the original must preserve both the bridge and the EBUSY creation result.
 * The last close must release the slot so that a new usable bridge can be
 * created in the same partition.
 */
TEST_F(mshv_device, device_last_close_releases_bridge)
{
	struct mshv_device_attr attr = mshv_device_file_add;
	const struct mshv_create_device original = self->second_device;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_DEVICE,
			   &self->second_device, EBUSY);
	ASSERT_EQ(0, memcmp(&original, &self->second_device, sizeof(original)));

	self->duplicate_fd = fcntl(self->device.fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(self->duplicate_fd, 0);
	ASSERT_EQ(0, close(self->device.fd));
	self->device.fd = UINT32_MAX;
	ASSERT_EQ(0, ioctl(self->duplicate_fd, MSHV_HAS_DEVICE_ATTR, &attr));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_CREATE_DEVICE,
			   &self->second_device, EBUSY);
	ASSERT_EQ(0, memcmp(&original, &self->second_device, sizeof(original)));

	ASSERT_EQ(0, close(self->duplicate_fd));
	self->duplicate_fd = -1;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
}

/*
 * An empty bridge must retain its partition even after userspace closes the
 * partition and root-device fds. Supported attribute queries through the
 * surviving bridge must still succeed, and its final close must succeed.
 */
TEST_F(mshv_device, device_survives_parent_close)
{
	struct mshv_device_attr attr = mshv_device_file_add;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	ASSERT_EQ(0, close(self->partition_fd));
	self->partition_fd = -1;
	ASSERT_EQ(0, close(self->fd));
	self->fd = -1;
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
	attr.attr = MSHV_DEV_VFIO_FILE_DEL;
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
	ASSERT_EQ(0, close(self->device.fd));
	self->device.fd = UINT32_MAX;
}

/*
 * With an empty bridge, HAS_DEVICE_ATTR must recognize FILE_ADD and FILE_DEL
 * without dereferencing a NULL payload address. Unknown groups or attributes
 * must return ENXIO without changing the request or preventing valid queries.
 */
TEST_F(mshv_device, device_has_attr)
{
	const struct {
		__u32 group;
		__u64 attr;
		int error;
	} cases[] = {
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_ADD, 0 },
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_DEL, 0 },
		{ 0, MSHV_DEV_VFIO_FILE_ADD, ENXIO },
		{ MSHV_DEV_VFIO_FILE, 0, ENXIO },
	};
	struct mshv_device_attr valid = mshv_device_file_add;
	size_t i;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct mshv_device_attr attr = {
			.group = cases[i].group,
			.attr = cases[i].attr,
		};
		const struct mshv_device_attr original = attr;

		if (cases[i].error)
			expect_ioctl_errno(_metadata, self->device.fd,
					   MSHV_HAS_DEVICE_ATTR, &attr, cases[i].error);
		else
			ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR,
					   &attr));
		EXPECT_EQ(0, memcmp(&original, &attr, sizeof(attr)));
		ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &valid));
	}
}

/*
 * On an empty bridge, HAS/SET must reject unreadable outer requests and SET
 * must reject unreadable nested fd values with EFAULT before changing state.
 * Check NULL, inaccessible and truncated inputs, then valid requests.
 * Read-only outer input must remain accepted because neither ioctl copies
 * results back: HAS succeeds and SET of fd=-1 returns EBADF, not EFAULT.
 */
TEST_F(mshv_device, device_attr_input_faults)
{
	const unsigned long requests[] = { MSHV_HAS_DEVICE_ATTR, MSHV_SET_DEVICE_ATTR };
	const __u64 attrs[] = { MSHV_DEV_VFIO_FILE_ADD, MSHV_DEV_VFIO_FILE_DEL };
	__s32 fd = -1;
	struct mshv_device_attr attr = mshv_device_file_add;
	const size_t readable = sizeof(attr) - 1;
	const size_t fd_readable = sizeof(fd) - 1;
	void *partial = self->scratch + self->page_size - readable;
	void *fd_partial = self->scratch + self->page_size - fd_readable;
	void *bad[] = { NULL, self->scratch + self->page_size, partial };
	void *fd_bad[] = { NULL, self->scratch + self->page_size, fd_partial };
	size_t i, j;

	attr.addr = (uintptr_t)&fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	for (i = 0; i < ARRAY_SIZE(requests); i++) {
		for (j = 0; j < ARRAY_SIZE(bad); j++) {
			memcpy(partial, &attr, readable);
			expect_ioctl_errno(_metadata, self->device.fd, requests[i],
					   bad[j], EFAULT);
			EXPECT_EQ(0, memcmp(partial, &attr, readable));
			ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
			expect_ioctl_errno(_metadata, self->device.fd,
					   MSHV_SET_DEVICE_ATTR, &attr, EBADF);
		}
	}

	for (i = 0; i < ARRAY_SIZE(attrs); i++) {
		attr.attr = attrs[i];
		for (j = 0; j < ARRAY_SIZE(fd_bad); j++) {
			struct mshv_device_attr original;

			memcpy(fd_partial, &fd, fd_readable);
			attr.addr = (uintptr_t)fd_bad[j];
			original = attr;
			expect_ioctl_errno(_metadata, self->device.fd,
					   MSHV_SET_DEVICE_ATTR, &attr, EFAULT);
			EXPECT_EQ(0, memcmp(&original, &attr, sizeof(attr)));
			EXPECT_EQ(0, memcmp(fd_partial, &fd, fd_readable));
			attr.addr = (uintptr_t)&fd;
			expect_ioctl_errno(_metadata, self->device.fd,
					   MSHV_SET_DEVICE_ATTR, &attr, EBADF);
			ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
		}
	}

	memcpy(self->scratch, &attr, sizeof(attr));
	ASSERT_EQ(0, mprotect(self->scratch, self->page_size, PROT_READ));
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, self->scratch));
	expect_ioctl_errno(_metadata, self->device.fd, MSHV_SET_DEVICE_ATTR,
			   self->scratch, EBADF);
	EXPECT_EQ(0, memcmp(self->scratch, &attr, sizeof(attr)));
}

/*
 * Without a real VFIO file, an empty bridge must reject ADD/DEL of fd=-1
 * with EBADF, ADD of an eventfd with EINVAL, and DEL of that unattached fd
 * with ENOENT. Unknown groups/attributes must return ENXIO. None may modify
 * the request or fd value, attach the eventfd, or make it unusable.
 */
TEST_F(mshv_device, device_file_validation)
{
	const struct {
		__u32 group;
		__u64 attr;
		bool use_eventfd;
		int error;
	} cases[] = {
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_ADD, false, EBADF },
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_DEL, false, EBADF },
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_ADD, true, EINVAL },
		{ MSHV_DEV_VFIO_FILE, MSHV_DEV_VFIO_FILE_DEL, true, ENOENT },
		{ 0, MSHV_DEV_VFIO_FILE_ADD, true, ENXIO },
		{ MSHV_DEV_VFIO_FILE, 0, true, ENXIO },
	};
	struct mshv_device_attr attr;
	__s32 fd;
	__u64 value = 1;
	size_t i;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	self->event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(self->event_fd, 0);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		const struct mshv_device_attr original = {
			.group = cases[i].group,
			.attr = cases[i].attr,
			.addr = (uintptr_t)&fd,
		};
		__s32 original_fd;

		fd = -1;
		if (cases[i].use_eventfd)
			fd = self->event_fd;
		original_fd = fd;
		attr = original;
		expect_ioctl_errno(_metadata, self->device.fd, MSHV_SET_DEVICE_ATTR,
				   &attr, cases[i].error);
		EXPECT_EQ(0, memcmp(&original, &attr, sizeof(attr)));
		EXPECT_EQ(original_fd, fd);
	}

	fd = self->event_fd;
	attr = mshv_device_file_add;
	attr.attr = MSHV_DEV_VFIO_FILE_DEL;
	attr.addr = (uintptr_t)&fd;
	expect_ioctl_errno(_metadata, self->device.fd, MSHV_SET_DEVICE_ATTR,
			   &attr, ENOENT);
	ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
	ASSERT_EQ((ssize_t)sizeof(value), write(self->event_fd, &value, sizeof(value)));
	value = 0;
	ASSERT_EQ((ssize_t)sizeof(value), read(self->event_fd, &value, sizeof(value)));
	EXPECT_EQ(1ULL, value);
}

/*
 * With an empty bridge and an accessible attribute request, unknown ioctl
 * numbers or incorrect direction, size or type encodings must return ENOTTY.
 * The input must remain unchanged, and a valid query must work after every
 * rejection; no real VFIO file is required.
 */
TEST_F(mshv_device, device_ioctl_validation)
{
	const unsigned long requests[] = {
		MSHV_INVALID_IOCTL,
		_IO(MSHV_IOCTL, _IOC_NR(MSHV_HAS_DEVICE_ATTR)),
		_IOR(MSHV_IOCTL, _IOC_NR(MSHV_HAS_DEVICE_ATTR), struct mshv_device_attr),
		_IOW(MSHV_IOCTL, _IOC_NR(MSHV_HAS_DEVICE_ATTR), __u32),
		_IOW(0xff, _IOC_NR(MSHV_HAS_DEVICE_ATTR), struct mshv_device_attr),
		_IO(MSHV_IOCTL, _IOC_NR(MSHV_SET_DEVICE_ATTR)),
		_IOR(MSHV_IOCTL, _IOC_NR(MSHV_SET_DEVICE_ATTR), struct mshv_device_attr),
		_IOW(MSHV_IOCTL, _IOC_NR(MSHV_SET_DEVICE_ATTR), __u32),
		_IOW(0xff, _IOC_NR(MSHV_SET_DEVICE_ATTR), struct mshv_device_attr),
	};
	__s32 fd = -1;
	struct mshv_device_attr attr = mshv_device_file_add;
	struct mshv_device_attr original;
	size_t i;

	attr.addr = (uintptr_t)&fd;
	original = attr;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_CREATE_DEVICE, &self->device));
	for (i = 0; i < ARRAY_SIZE(requests); i++) {
		expect_ioctl_errno(_metadata, self->device.fd, requests[i], &attr,
				   ENOTTY);
		EXPECT_EQ(0, memcmp(&original, &attr, sizeof(attr)));
		EXPECT_EQ(-1, fd);
		ASSERT_EQ(0, ioctl(self->device.fd, MSHV_HAS_DEVICE_ATTR, &attr));
	}
}

#if defined(__x86_64__)

/* Hypercall wire ABI from include/hyperv/hvgdk_mini.h and hvhdk.h. */
#define MSHV_TEST_HVCALL_GET_PROPERTY	0x0044
#define MSHV_TEST_HVCALL_SET_PROPERTY	0x0045
#define MSHV_TEST_HVCALL_GET_REGISTERS	0x0050
#define MSHV_TEST_PROPERTY_PRIVILEGES	0x00010000
#define MSHV_TEST_STATUS_INVALID_PARAMETER	0x0005
#define MSHV_TEST_STATUS_ACCESS_DENIED	0x0006
#define MSHV_TEST_STATUS_UNKNOWN_PROPERTY	0x0009
#define MSHV_TEST_STATUS_FEATURE_UNAVAILABLE	0x001e
#define MSHV_TEST_HVCALL_RAX		0x1122334455667788ULL
#define MSHV_TEST_HVCALL_RSP		0x2000ULL

struct mshv_test_hvcall_property {
	__u64 partition_id;
	__u32 property_code;
	__u32 reserved;
};

struct mshv_test_hvcall_output {
	__u64 before;
	__u64 value;
	__u64 after;
};

struct mshv_test_hvcall_reg_value {
	__u64 low;
	__u64 high;
};

#define MSHV_TEST_HVCALL_MAX_REGS \
	(MSHV_HV_PAGE_SIZE / sizeof(struct mshv_test_hvcall_reg_value))

struct mshv_test_hvcall_registers {
	__u64 partition_id;
	__u32 vp_index;
	__u8 input_vtl;
	__u8 reserved8;
	__u16 reserved16;
	__u32 names[MSHV_TEST_HVCALL_MAX_REGS];
};

_Static_assert(sizeof(struct mshv_test_hvcall_property) == 16,
	       "get partition property input ABI");
_Static_assert(sizeof(struct mshv_test_hvcall_reg_value) == 16,
	       "get VP registers output ABI");
_Static_assert(offsetof(struct mshv_test_hvcall_registers, names) == 16,
	       "get VP registers input header ABI");

FIXTURE(mshv_hvcall) {
	int root_fd;
	int partition_fd;
	int vp_fd;
	int other_partition_fd;
	int other_vp_fd;
	__u8 *scratch;
	__u64 root_privileges;
	__u64 child_privileges;
};

FIXTURE_SETUP(mshv_hvcall)
{
	struct mshv_create_vp create = { .vp_index = 0 };
	struct mshv_partition_property property = {
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct hv_register_assoc values[] = {
		{ .name = MSHV_TEST_REG_RAX, .value.reg64 = MSHV_TEST_HVCALL_RAX },
		{ .name = MSHV_TEST_REG_RSP, .value.reg64 = MSHV_TEST_HVCALL_RSP },
	};
	struct mshv_vp_registers regs = {
		.count = ARRAY_SIZE(values),
		.regs = values,
	};
	unsigned int eax, ebx, ecx, edx;

	self->root_fd = -1;
	self->partition_fd = -1;
	self->vp_fd = -1;
	self->other_partition_fd = -1;
	self->other_vp_fd = -1;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->root_fd, true))
		return;
	__cpuid(0x40000000, eax, ebx, ecx, edx);
	if (eax < 0x40000003)
		SKIP(return, "Hyper-V feature CPUID leaf is unavailable");
	__cpuid(0x40000001, eax, ebx, ecx, edx);
	if (eax != 0x31237648)
		SKIP(return, "Hyper-V Hv#1 CPUID interface is unavailable");
	__cpuid(0x40000003, eax, ebx, ecx, edx);
	self->root_privileges = ((__u64)ebx << 32) | eax;

	self->partition_fd = create_initialized_partition(self->root_fd, 0);
	ASSERT_GE(self->partition_fd, 0);
	self->vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(self->vp_fd, 0);
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_SET_VP_REGISTERS, &regs));
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_GET_PARTITION_PROPERTY, &property));
	self->child_privileges = property.property_value;

	self->scratch = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
}

FIXTURE_TEARDOWN(mshv_hvcall)
{
	_metadata->trigger = 0;
	if (self->other_vp_fd >= 0)
		EXPECT_EQ(0, close(self->other_vp_fd));
	if (self->vp_fd >= 0)
		EXPECT_EQ(0, close(self->vp_fd));
	if (self->other_partition_fd >= 0)
		EXPECT_EQ(0, close(self->other_partition_fd));
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->root_fd >= 0)
		EXPECT_EQ(0, close(self->root_fd));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 2 * MSHV_HV_PAGE_SIZE));
}

/*
 * With an idle child partition, a partition-fd property query must match
 * the legacy query. Status and reps must be zero, and the request, input
 * and output guards must remain unchanged.
 */
TEST_F(mshv_hvcall, partition_property_readback)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const struct mshv_root_hvcall original_request = query;
	int ret;

	query_output.value = ~self->child_privileges;
	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	EXPECT_EQ(0, query.status);
	EXPECT_EQ(0, query.reps);
	EXPECT_EQ(self->child_privileges, query_output.value);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);
	EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
	EXPECT_EQ(0, memcmp(&original_request, &query, sizeof(query)));
}

/*
 * Two idle partitions have VP0 with different RAX values. Bogus partition
 * IDs and SELF in GET_VP_REGISTERS must be replaced with the fd's partition,
 * for both partition and VP fds, without rewriting the userspace input.
 */
TEST_F(mshv_hvcall, partition_isolation)
{
	const __u64 ids[] = { 0, UINT64_MAX, 0xdeadbeefdeadbeefULL };
	const __u64 other_rax = 0x8877665544332211ULL;
	struct mshv_create_vp create = { .vp_index = 0 };
	struct hv_register_assoc reg = {
		.name = MSHV_TEST_REG_RAX,
		.value.reg64 = other_rax,
	};
	struct mshv_vp_registers regs = { .count = 1, .regs = &reg };
	struct mshv_test_hvcall_registers input = {
		.names = { MSHV_TEST_REG_RAX },
	};
	struct {
		__u64 before;
		struct mshv_test_hvcall_reg_value value;
		__u64 after;
	} output = { .before = UINT64_MAX, .after = UINT64_MAX };
	struct {
		const char *name;
		int fd;
		__u64 expected_rax;
	} targets[] = {
		{ "partition", self->partition_fd, MSHV_TEST_HVCALL_RAX },
		{ "VP", self->vp_fd, MSHV_TEST_HVCALL_RAX },
		{ "other partition", -1, other_rax },
		{ "other VP", -1, other_rax },
	};
	size_t i, j;
	int ret;

	self->other_partition_fd = create_initialized_partition(self->root_fd, 0);
	ASSERT_GE(self->other_partition_fd, 0);
	self->other_vp_fd = ioctl(self->other_partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(self->other_vp_fd, 0);
	ASSERT_EQ(0, ioctl(self->other_vp_fd, MSHV_SET_VP_REGISTERS, &regs));
	targets[2].fd = self->other_partition_fd;
	targets[3].fd = self->other_vp_fd;
	for (i = 0; i < ARRAY_SIZE(targets); i++) {
		for (j = 0; j < ARRAY_SIZE(ids); j++) {
			struct mshv_test_hvcall_registers original_input;
			struct mshv_root_hvcall request = {
				.code = MSHV_TEST_HVCALL_GET_REGISTERS,
				.reps = 1,
				.in_sz = offsetof(typeof(input), names) +
					 sizeof(input.names[0]),
				.out_sz = sizeof(output.value),
				.in_ptr = (uintptr_t)&input,
				.out_ptr = (uintptr_t)&output.value,
			};
			const struct mshv_root_hvcall original_request = request;

			input.partition_id = ids[j];
			original_input = input;
			memset(&output.value, MSHV_TEST_POISON_BYTE,
			       sizeof(output.value));
			ret = ioctl(targets[i].fd, MSHV_ROOT_HVCALL, &request);
			if (ret < 0 && errno == ENOTTY)
				SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
			ASSERT_EQ(0, ret)
				TH_LOG("target=%s id=%#llx status=%#x",
				       targets[i].name, ids[j], request.status);
			EXPECT_EQ(0, request.status);
			EXPECT_EQ(1, request.reps);
			EXPECT_EQ(targets[i].expected_rax, output.value.low);
			EXPECT_EQ(UINT64_MAX, output.before);
			EXPECT_EQ(UINT64_MAX, output.after);
			EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
			EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		}
	}
}

#define MSHV_TEST_HVCALL_INVALID_FIELDS 7

struct mshv_test_hvcall_validation_case {
	char name[32];
	struct mshv_root_hvcall request;
};

static void hvcall_build_validation_cases(const struct mshv_root_hvcall *query,
					 struct mshv_test_hvcall_validation_case *cases)
{
	size_t i, n = 0;

	for (i = 0; i < MSHV_TEST_HVCALL_INVALID_FIELDS + sizeof(query->rsvd); i++)
		cases[i].request = *query;
	strcpy(cases[n].name, "nonzero_status");
	cases[n++].request.status = 1;
	strcpy(cases[n].name, "missing_input");
	cases[n++].request.in_ptr = 0;
	strcpy(cases[n].name, "input_too_small");
	cases[n++].request.in_sz = sizeof(__u64) - 1;
	strcpy(cases[n].name, "input_too_large");
	cases[n++].request.in_sz = MSHV_HV_PAGE_SIZE + 1;
	strcpy(cases[n].name, "missing_output_size");
	cases[n++].request.out_sz = 0;
	strcpy(cases[n].name, "output_too_large");
	cases[n++].request.out_sz = MSHV_HV_PAGE_SIZE + 1;
	strcpy(cases[n].name, "disallowed_code");
	cases[n++].request.code = 0;
	for (i = 0; i < sizeof(query->rsvd); i++) {
		snprintf(cases[n].name, sizeof(cases[n].name), "reserved_byte_%zu", i);
		cases[n++].request.rsvd[i] = 1;
	}
}

/*
 * With an idle child and a valid partition-fd property query, reject one
 * bad request field at a time with EINVAL and unchanged buffers. A restored
 * query on the same partition fd must still return the child privileges.
 */
TEST_F(mshv_hvcall, partition_validation)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	struct mshv_test_hvcall_validation_case
		cases[MSHV_TEST_HVCALL_INVALID_FIELDS + sizeof(query.rsvd)];
	size_t i;
	int ret;

	hvcall_build_validation_cases(&query, cases);

	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct mshv_root_hvcall request = cases[i].request;

		TH_LOG("validation case=%s", cases[i].name);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
				   &request, EINVAL);
		EXPECT_EQ(0, memcmp(&cases[i].request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
}

struct mshv_test_hvcall_fault {
	const char *name;
	void *address;
};

/*
 * With a valid child property query, the partition fd must return EFAULT
 * for unreadable outer requests and non-NULL unreadable nested input.
 * Readable prefixes, input and output guards must survive; each restored
 * query on the same partition fd must succeed.
 */
TEST_F(mshv_hvcall, partition_input_faults)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const size_t request_prefix_size = sizeof(query) - 1;
	const size_t input_prefix_size = sizeof(original_input) - 1;
	void *unreadable_page = self->scratch + MSHV_HV_PAGE_SIZE;
	void *truncated_request = self->scratch + MSHV_HV_PAGE_SIZE - request_prefix_size;
	void *truncated_input = self->scratch + MSHV_HV_PAGE_SIZE - input_prefix_size;
	const struct mshv_test_hvcall_fault request_faults[] = {
		{ "null_request", NULL },
		{ "unreadable_request", unreadable_page },
		{ "truncated_request", truncated_request },
	};
	const struct mshv_test_hvcall_fault input_faults[] = {
		{ "unreadable_input", unreadable_page },
		{ "truncated_input", truncated_input },
	};
	size_t i;
	int ret;

	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	for (i = 0; i < ARRAY_SIZE(request_faults); i++) {
		TH_LOG("input fault=%s", request_faults[i].name);
		memcpy(truncated_request, &query, request_prefix_size);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
				   request_faults[i].address, EFAULT);
		EXPECT_EQ(0, memcmp(truncated_request, &query, request_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
	for (i = 0; i < ARRAY_SIZE(input_faults); i++) {
		struct mshv_root_hvcall request = query;
		struct mshv_root_hvcall original_request;

		TH_LOG("input fault=%s", input_faults[i].name);
		request.in_ptr = (uintptr_t)input_faults[i].address;
		original_request = request;
		memcpy(truncated_input, &original_input, input_prefix_size);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
				   &request, EFAULT);
		EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(truncated_input, &original_input, input_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
}

/*
 * For a valid partition-fd query, a read-only outer request must fail copyback
 * before the separate output is written. Inaccessible, read-only and truncated
 * outputs must return EFAULT after successful status/reps copyback to a writable
 * request. Partial output writes need not roll back; a valid query must recover.
 */
TEST_F(mshv_hvcall, partition_copyback_faults)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	struct mshv_root_hvcall *request_in_scratch = (void *)self->scratch;
	const struct {
		const char *name;
		void *address;
		bool read_only;
	} output_faults[] = {
		{ "unreadable_output", self->scratch + MSHV_HV_PAGE_SIZE, false },
		{ "read_only_output", self->scratch, true },
		{ "truncated_output",
		  self->scratch + MSHV_HV_PAGE_SIZE - sizeof(query_output.value) / 2,
		  false },
	};
	size_t i;
	int ret;

	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	*request_in_scratch = query;
	query_output.value = ~self->child_privileges;
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
			   request_in_scratch, EFAULT);
	EXPECT_EQ(0, memcmp(request_in_scratch, &query, sizeof(*request_in_scratch)));
	EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
	EXPECT_EQ(~self->child_privileges, query_output.value);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE));
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
	EXPECT_EQ(self->child_privileges, query_output.value);

	for (i = 0; i < ARRAY_SIZE(output_faults); i++) {
		struct mshv_root_hvcall request = query;
		struct mshv_root_hvcall original_request;

		TH_LOG("output fault=%s", output_faults[i].name);
		memset(self->scratch, MSHV_TEST_POISON_BYTE, MSHV_HV_PAGE_SIZE);
		request.out_ptr = (uintptr_t)output_faults[i].address;
		original_request = request;
		if (output_faults[i].read_only)
			ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
				   &request, EFAULT);
		EXPECT_EQ(0, request.status);
		EXPECT_EQ(0, request.reps);
		EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		if (output_faults[i].read_only) {
			for (size_t j = 0; j < sizeof(query_output.value); j++)
				EXPECT_EQ(MSHV_TEST_POISON_BYTE, self->scratch[j]);
			ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE,
					      PROT_READ | PROT_WRITE));
		} else {
			EXPECT_EQ(MSHV_TEST_POISON_BYTE,
				  self->scratch[MSHV_HV_PAGE_SIZE - sizeof(query_output.value)]);
		}
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
}

/*
 * An idle VP has known RAX/RSP values. Reads through its partition fd must
 * return all 1, 2 or 256 requested values and the exact completed count.
 * The largest output fills a page; every output ends at a guard page.
 */
TEST_F(mshv_hvcall, partition_repetitions)
{
	const __u16 counts[] = { 1, 2, MSHV_TEST_HVCALL_MAX_REGS };
	const __u64 values[] = { MSHV_TEST_HVCALL_RAX, MSHV_TEST_HVCALL_RSP };
	const __u32 names[] = { MSHV_TEST_REG_RAX, MSHV_TEST_REG_RSP };
	struct mshv_test_hvcall_registers input = { .partition_id = UINT64_MAX };
	struct mshv_test_hvcall_registers original_input;
	size_t i, j;
	int ret;

	for (i = 0; i < ARRAY_SIZE(input.names); i++)
		input.names[i] = names[i % ARRAY_SIZE(names)];
	original_input = input;
	for (i = 0; i < ARRAY_SIZE(counts); i++) {
		const size_t size = counts[i] * sizeof(struct mshv_test_hvcall_reg_value);
		struct mshv_test_hvcall_reg_value *output =
			(void *)(self->scratch + MSHV_HV_PAGE_SIZE - size);
		struct mshv_root_hvcall request = {
			.code = MSHV_TEST_HVCALL_GET_REGISTERS,
			.reps = counts[i],
			.in_sz = offsetof(typeof(input), names) +
				 counts[i] * sizeof(input.names[0]),
			.out_sz = size,
			.in_ptr = (uintptr_t)&input,
			.out_ptr = (uintptr_t)output,
		};
		const struct mshv_root_hvcall original_request = request;

		memset(self->scratch, MSHV_TEST_POISON_BYTE, MSHV_HV_PAGE_SIZE);
		ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &request);
		if (ret < 0 && errno == ENOTTY)
			SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
		ASSERT_EQ(0, ret)
			TH_LOG("count=%u status=%#x completed=%u errno=%d",
			       counts[i], request.status, request.reps, errno);
		EXPECT_EQ(0, request.status);
		ASSERT_EQ(counts[i], request.reps);
		for (j = 0; j < counts[i]; j++)
			EXPECT_EQ(values[j % ARRAY_SIZE(values)], output[j].low);
		EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
		EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		if (size < MSHV_HV_PAGE_SIZE)
			EXPECT_EQ(MSHV_TEST_POISON_BYTE,
				  self->scratch[MSHV_HV_PAGE_SIZE - size - 1]);
	}
}

/*
 * On an idle child's partition fd, submit UINT32_MAX as a malformed selector:
 * expect EINVAL and hypervisor INVALID_PARAMETER with no output copy. The
 * nonzero status distinguishes this from driver validation. A fresh valid
 * query on the same partition fd must then succeed.
 */
TEST_F(mshv_hvcall, partition_error_status)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	struct mshv_test_hvcall_property input = {
		.partition_id = UINT64_MAX,
		.property_code = UINT32_MAX,
	};
	const struct mshv_test_hvcall_property original_input = input;
	struct mshv_root_hvcall request = query;
	struct mshv_root_hvcall expected_request;
	int ret;

	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	request.in_ptr = (uintptr_t)&input;
	expected_request = request;
	expected_request.status = MSHV_TEST_STATUS_INVALID_PARAMETER;
	query_output.value = ~self->child_privileges;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_ROOT_HVCALL,
			   &request, EINVAL);
	EXPECT_EQ(MSHV_TEST_STATUS_INVALID_PARAMETER, request.status);
	EXPECT_EQ(0, request.reps);
	EXPECT_EQ(0, memcmp(&expected_request, &request, sizeof(request)));
	EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
	EXPECT_EQ(~self->child_privileges, query_output.value);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
	EXPECT_EQ(0, query.status);
	EXPECT_EQ(0, query.reps);
	EXPECT_EQ(self->child_privileges, query_output.value);
}

/*
 * On a child supporting the MSR-action property, SET through a VP fd must
 * return EINVAL and preserve the property. The same request through the
 * partition fd must succeed and change readback. Restore the initial value.
 * This checks async-capable call routing, not forced CALL_PENDING delivery.
 */
TEST_F(mshv_hvcall, async_context)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_MSR_ACTION,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	struct {
		struct mshv_test_hvcall_property property;
		__u64 value;
	} input = {
		.property = {
			.partition_id = UINT64_MAX,
			.property_code = MSHV_TEST_PROPERTY_MSR_ACTION,
		},
	};
	typeof(input) original_input;
	struct mshv_root_hvcall request = {
		.code = MSHV_TEST_HVCALL_SET_PROPERTY,
		.in_sz = sizeof(input),
		.in_ptr = (uintptr_t)&input,
	};
	const struct mshv_root_hvcall original_request = request;
	__u64 previous;
	int ret;

	_Static_assert(sizeof(input) == 24, "set partition property input ABI");
	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	if (ret < 0 &&
	    (query.status == MSHV_TEST_STATUS_UNKNOWN_PROPERTY ||
	     query.status == MSHV_TEST_STATUS_FEATURE_UNAVAILABLE))
		SKIP(return, "unimplemented-MSR action property is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("MSR-action query: status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	previous = query_output.value;
	input.value = MSHV_TEST_MSR_FAULT;
	if (previous == MSHV_TEST_MSR_FAULT)
		input.value = MSHV_TEST_MSR_READ_ZERO;
	original_input = input;
	expect_ioctl_errno(_metadata, self->vp_fd, MSHV_ROOT_HVCALL, &request, EINVAL);
	EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
	EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
	query_output.value = ~previous;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
	ASSERT_EQ(previous, query_output.value);

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &request))
		TH_LOG("MSR-action set: status=%#x errno=%d", request.status, errno);
	EXPECT_EQ(0, request.status);
	EXPECT_EQ(0, request.reps);
	EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
	EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
	query_output.value = ~input.value;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
	EXPECT_EQ(input.value, query_output.value);
	EXPECT_EQ(0, query.status);
	EXPECT_EQ(0, query.reps);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);

	input.value = previous;
	request = original_request;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &request));
	query_output.value = ~previous;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &query));
	EXPECT_EQ(previous, query_output.value);
}

static void hvcall_expect_root_property(struct __test_metadata *_metadata,
				       int ret, int error,
				       const struct mshv_root_hvcall *query,
				       const struct mshv_test_hvcall_output *output,
				       __u64 privileges)
{
	if (ret == -1 && error == EIO &&
	    query->status == MSHV_TEST_STATUS_ACCESS_DENIED) {
		EXPECT_EQ(~privileges, output->value);
	} else {
		ASSERT_EQ(0, ret)
			TH_LOG("root query: status=%#x errno=%d", query->status, error);
		EXPECT_EQ(0, query->status);
		EXPECT_EQ(privileges, output->value);
	}
	EXPECT_EQ(0, query->reps);
	EXPECT_EQ(UINT64_MAX, output->before);
	EXPECT_EQ(UINT64_MAX, output->after);
}

/*
 * With host privileges read from CPUID, a root-device property query must
 * return that value or EIO/ACCESS_DENIED if self-querying is restricted.
 * A denial must not write output; only status may change in the request.
 * Input and output guards must survive in either case.
 */
TEST_F(mshv_hvcall, root_property_readback)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
		.value = ~self->root_privileges,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const struct mshv_root_hvcall original_request = query;
	struct mshv_root_hvcall expected_request = original_request;
	int ret;

	ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
				    self->root_privileges);
	expected_request.status = query.status;
	EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
}

/*
 * With an allowlisted root property query, reject one bad request field at
 * a time with EINVAL and unchanged buffers. A restored query on the root fd
 * must return host privileges or explicit access denial, not a driver error.
 */
TEST_F(mshv_hvcall, root_validation)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
		.value = ~self->root_privileges,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const struct mshv_root_hvcall original_request = query;
	struct mshv_root_hvcall expected_request = original_request;
	struct mshv_test_hvcall_validation_case
		cases[MSHV_TEST_HVCALL_INVALID_FIELDS + sizeof(query.rsvd)];
	size_t i;
	int ret;

	hvcall_build_validation_cases(&query, cases);

	ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
				    self->root_privileges);
	expected_request.status = query.status;
	EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct mshv_root_hvcall request = cases[i].request;

		TH_LOG("validation case=%s", cases[i].name);
		query_output.value = ~self->root_privileges;
		expect_ioctl_errno(_metadata, self->root_fd, MSHV_ROOT_HVCALL,
				   &request, EINVAL);
		EXPECT_EQ(0, memcmp(&cases[i].request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->root_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		query.status = 0;
		ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
		hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
					    self->root_privileges);
		expected_request.status = query.status;
		EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	}
}

/*
 * With a root property query that succeeds or reports access denial,
 * unreadable outer requests and non-NULL unreadable nested input must
 * instead return EFAULT without changing readable prefixes or output.
 * Restored queries use the root fd again and must reach the hypervisor.
 */
TEST_F(mshv_hvcall, root_input_faults)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
		.value = ~self->root_privileges,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const struct mshv_root_hvcall original_request = query;
	struct mshv_root_hvcall expected_request = original_request;
	const size_t request_prefix_size = sizeof(query) - 1;
	const size_t input_prefix_size = sizeof(original_input) - 1;
	void *unreadable_page = self->scratch + MSHV_HV_PAGE_SIZE;
	void *truncated_request = self->scratch + MSHV_HV_PAGE_SIZE - request_prefix_size;
	void *truncated_input = self->scratch + MSHV_HV_PAGE_SIZE - input_prefix_size;
	const struct mshv_test_hvcall_fault request_faults[] = {
		{ "null_request", NULL },
		{ "unreadable_request", unreadable_page },
		{ "truncated_request", truncated_request },
	};
	const struct mshv_test_hvcall_fault input_faults[] = {
		{ "unreadable_input", unreadable_page },
		{ "truncated_input", truncated_input },
	};
	size_t i;
	int ret;

	ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
				    self->root_privileges);
	expected_request.status = query.status;
	EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	for (i = 0; i < ARRAY_SIZE(request_faults); i++) {
		TH_LOG("input fault=%s", request_faults[i].name);
		query.status = 0;
		memcpy(truncated_request, &query, request_prefix_size);
		query_output.value = ~self->root_privileges;
		expect_ioctl_errno(_metadata, self->root_fd, MSHV_ROOT_HVCALL,
				   request_faults[i].address, EFAULT);
		EXPECT_EQ(0, memcmp(truncated_request, &query, request_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->root_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
		hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
					    self->root_privileges);
		expected_request.status = query.status;
		EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	}
	for (i = 0; i < ARRAY_SIZE(input_faults); i++) {
		struct mshv_root_hvcall request = original_request;
		struct mshv_root_hvcall original_fault_request;

		TH_LOG("input fault=%s", input_faults[i].name);
		request.in_ptr = (uintptr_t)input_faults[i].address;
		original_fault_request = request;
		memcpy(truncated_input, &original_input, input_prefix_size);
		query_output.value = ~self->root_privileges;
		expect_ioctl_errno(_metadata, self->root_fd, MSHV_ROOT_HVCALL, &request, EFAULT);
		EXPECT_EQ(0, memcmp(&original_fault_request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(truncated_input, &original_input, input_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->root_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		query.status = 0;
		ret = ioctl(self->root_fd, MSHV_ROOT_HVCALL, &query);
		hvcall_expect_root_property(_metadata, ret, errno, &query, &query_output,
					    self->root_privileges);
		expected_request.status = query.status;
		EXPECT_EQ(0, memcmp(&expected_request, &query, sizeof(query)));
	}
}

/*
 * With an idle child VP containing a known RAX value, GET_VP_REGISTERS must
 * succeed on the partition fd but be rejected by the root-fd allowlist.
 * Root rejection must preserve request, input and output; the same request
 * must still succeed when sent back through the partition fd.
 */
TEST_F(mshv_hvcall, root_rejects_vp_registers)
{
	struct mshv_test_hvcall_registers input = {
		.partition_id = UINT64_MAX,
		.names = { MSHV_TEST_REG_RAX },
	};
	const struct mshv_test_hvcall_registers original_input = input;
	struct mshv_test_hvcall_reg_value output = { UINT64_MAX, UINT64_MAX };
	struct mshv_root_hvcall request = {
		.code = MSHV_TEST_HVCALL_GET_REGISTERS,
		.reps = 1,
		.in_sz = offsetof(typeof(input), names) + sizeof(input.names[0]),
		.out_sz = sizeof(output),
		.in_ptr = (uintptr_t)&input,
		.out_ptr = (uintptr_t)&output,
	};
	const struct mshv_root_hvcall original_request = request;
	int ret;

	ret = ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &request);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", request.status, errno);
	ASSERT_EQ(MSHV_TEST_HVCALL_RAX, output.low);
	ASSERT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
	output.low = UINT64_MAX;
	output.high = UINT64_MAX;
	expect_ioctl_errno(_metadata, self->root_fd, MSHV_ROOT_HVCALL, &request, EINVAL);
	EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
	EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
	EXPECT_EQ(UINT64_MAX, output.low);
	EXPECT_EQ(UINT64_MAX, output.high);
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_ROOT_HVCALL, &request));
	EXPECT_EQ(MSHV_TEST_HVCALL_RAX, output.low);
	EXPECT_EQ(0, request.status);
	EXPECT_EQ(1, request.reps);
}

/*
 * With an idle child VP, a VP-fd property query must return its owning
 * partition's privileges, matching the legacy query. Status and reps must
 * be zero, and the request, input and output guards must remain unchanged.
 */
TEST_F(mshv_hvcall, vp_property_readback)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const struct mshv_root_hvcall original_request = query;
	int ret;

	/* Invert the expected_request privileges to detect improper handling. */
	query_output.value = ~self->child_privileges;
	ret = ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	EXPECT_EQ(0, query.status);
	EXPECT_EQ(0, query.reps);
	EXPECT_EQ(self->child_privileges, query_output.value);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);
	EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
	EXPECT_EQ(0, memcmp(&original_request, &query, sizeof(query)));
}

/*
 * With an idle child VP and a valid VP-fd property query, reject one bad
 * request field at a time with EINVAL and unchanged buffers. A restored
 * query on the same VP fd must still return its partition's privileges.
 */
TEST_F(mshv_hvcall, vp_validation)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	struct mshv_test_hvcall_validation_case
		cases[MSHV_TEST_HVCALL_INVALID_FIELDS + sizeof(query.rsvd)];
	size_t i;
	int ret;

	hvcall_build_validation_cases(&query, cases);

	ret = ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct mshv_root_hvcall request = cases[i].request;

		TH_LOG("validation case=%s", cases[i].name);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_ROOT_HVCALL,
				   &request, EINVAL);
		EXPECT_EQ(0, memcmp(&cases[i].request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
}

/*
 * With a valid child property query, the VP fd must return EFAULT for
 * unreadable outer requests and non-NULL unreadable nested input. Readable
 * prefixes, input and output guards must survive; each restored query on
 * the same VP fd must succeed.
 */
TEST_F(mshv_hvcall, vp_input_faults)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	const struct mshv_test_hvcall_property original_input = query_input;
	const size_t request_prefix_size = sizeof(query) - 1;
	const size_t input_prefix_size = sizeof(original_input) - 1;
	void *unreadable_page = self->scratch + MSHV_HV_PAGE_SIZE;
	void *truncated_request = self->scratch + MSHV_HV_PAGE_SIZE - request_prefix_size;
	void *truncated_input = self->scratch + MSHV_HV_PAGE_SIZE - input_prefix_size;
	const struct mshv_test_hvcall_fault request_faults[] = {
		{ "null_request", NULL },
		{ "unreadable_request", unreadable_page },
		{ "truncated_request", truncated_request },
	};
	const struct mshv_test_hvcall_fault input_faults[] = {
		{ "unreadable_input", unreadable_page },
		{ "truncated_input", truncated_input },
	};
	size_t i;
	int ret;

	ret = ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	for (i = 0; i < ARRAY_SIZE(request_faults); i++) {
		TH_LOG("input fault=%s", request_faults[i].name);
		memcpy(truncated_request, &query, request_prefix_size);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_ROOT_HVCALL,
				   request_faults[i].address, EFAULT);
		EXPECT_EQ(0, memcmp(truncated_request, &query, request_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
	for (i = 0; i < ARRAY_SIZE(input_faults); i++) {
		struct mshv_root_hvcall request = query;
		struct mshv_root_hvcall original_request;

		TH_LOG("input fault=%s", input_faults[i].name);
		request.in_ptr = (uintptr_t)input_faults[i].address;
		original_request = request;
		memcpy(truncated_input, &original_input, input_prefix_size);
		query_output.value = ~self->child_privileges;
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_ROOT_HVCALL, &request, EFAULT);
		EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		EXPECT_EQ(0, memcmp(truncated_input, &original_input, input_prefix_size));
		EXPECT_EQ(0, memcmp(&original_input, &query_input, sizeof(original_input)));
		EXPECT_EQ(~self->child_privileges, query_output.value);
		EXPECT_EQ(UINT64_MAX, query_output.before);
		EXPECT_EQ(UINT64_MAX, query_output.after);
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query));
		EXPECT_EQ(0, query.status);
		EXPECT_EQ(0, query.reps);
		EXPECT_EQ(self->child_privileges, query_output.value);
	}
}

/*
 * With an idle VP containing known RAX/RSP values, repeated reads through
 * its VP fd must return all 1, 2 or 256 values and the exact completed count.
 * The largest output fills a page; every output ends at a guard page.
 * Input and request bytes must remain unchanged.
 */
TEST_F(mshv_hvcall, vp_repetitions)
{
	const __u16 counts[] = { 1, 2, MSHV_TEST_HVCALL_MAX_REGS };
	const __u64 values[] = { MSHV_TEST_HVCALL_RAX, MSHV_TEST_HVCALL_RSP };
	const __u32 names[] = { MSHV_TEST_REG_RAX, MSHV_TEST_REG_RSP };
	struct mshv_test_hvcall_registers input = { .partition_id = UINT64_MAX };
	struct mshv_test_hvcall_registers original_input;
	size_t i, j;
	int ret;

	for (i = 0; i < ARRAY_SIZE(input.names); i++)
		input.names[i] = names[i % ARRAY_SIZE(names)];
	original_input = input;
	for (i = 0; i < ARRAY_SIZE(counts); i++) {
		const size_t size = counts[i] * sizeof(struct mshv_test_hvcall_reg_value);
		struct mshv_test_hvcall_reg_value *output =
			(void *)(self->scratch + MSHV_HV_PAGE_SIZE - size);
		struct mshv_root_hvcall request = {
			.code = MSHV_TEST_HVCALL_GET_REGISTERS,
			.reps = counts[i],
			.in_sz = offsetof(typeof(input), names) +
				 counts[i] * sizeof(input.names[0]),
			.out_sz = size,
			.in_ptr = (uintptr_t)&input,
			.out_ptr = (uintptr_t)output,
		};
		const struct mshv_root_hvcall original_request = request;

		memset(self->scratch, MSHV_TEST_POISON_BYTE, MSHV_HV_PAGE_SIZE);
		ret = ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &request);
		if (ret < 0 && errno == ENOTTY)
			SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
		ASSERT_EQ(0, ret)
			TH_LOG("count=%u status=%#x completed=%u errno=%d",
			       counts[i], request.status, request.reps, errno);
		EXPECT_EQ(0, request.status);
		ASSERT_EQ(counts[i], request.reps);
		for (j = 0; j < counts[i]; j++)
			EXPECT_EQ(values[j % ARRAY_SIZE(values)], output[j].low);
		EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
		EXPECT_EQ(0, memcmp(&original_request, &request, sizeof(request)));
		if (size < MSHV_HV_PAGE_SIZE)
			EXPECT_EQ(MSHV_TEST_POISON_BYTE,
				  self->scratch[MSHV_HV_PAGE_SIZE - size - 1]);
	}
}

/*
 * With an idle child VP, submit UINT32_MAX as a malformed property selector
 * on its VP fd. Require EINVAL plus hypervisor INVALID_PARAMETER, status-only
 * request copyback and untouched input/output. A fresh query on the same
 * VP fd must still return its partition's privileges.
 */
TEST_F(mshv_hvcall, vp_error_status)
{
	struct mshv_test_hvcall_property query_input = {
		.partition_id = UINT64_MAX,
		.property_code = MSHV_TEST_PROPERTY_PRIVILEGES,
	};
	struct mshv_test_hvcall_output query_output = {
		.before = UINT64_MAX, .after = UINT64_MAX,
	};
	struct mshv_root_hvcall query = {
		.code = MSHV_TEST_HVCALL_GET_PROPERTY,
		.in_sz = sizeof(query_input),
		.out_sz = sizeof(query_output.value),
		.in_ptr = (uintptr_t)&query_input,
		.out_ptr = (uintptr_t)&query_output.value,
	};
	struct mshv_test_hvcall_property input = {
		.partition_id = UINT64_MAX,
		.property_code = UINT32_MAX,
	};
	const struct mshv_test_hvcall_property original_input = input;
	struct mshv_root_hvcall request = query;
	struct mshv_root_hvcall expected_request;
	int ret;

	ret = ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query);
	if (ret < 0 && errno == ENOTTY)
		SKIP(return, "MSHV_ROOT_HVCALL is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("status=%#x errno=%d", query.status, errno);
	ASSERT_EQ(0, query.status);
	ASSERT_EQ(0, query.reps);
	ASSERT_EQ(self->child_privileges, query_output.value);
	request.in_ptr = (uintptr_t)&input;
	expected_request = request;
	expected_request.status = MSHV_TEST_STATUS_INVALID_PARAMETER;
	query_output.value = ~self->child_privileges;
	expect_ioctl_errno(_metadata, self->vp_fd, MSHV_ROOT_HVCALL, &request, EINVAL);
	EXPECT_EQ(MSHV_TEST_STATUS_INVALID_PARAMETER, request.status);
	EXPECT_EQ(0, request.reps);
	EXPECT_EQ(0, memcmp(&expected_request, &request, sizeof(request)));
	EXPECT_EQ(0, memcmp(&original_input, &input, sizeof(input)));
	EXPECT_EQ(~self->child_privileges, query_output.value);
	EXPECT_EQ(UINT64_MAX, query_output.before);
	EXPECT_EQ(UINT64_MAX, query_output.after);
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_ROOT_HVCALL, &query));
	EXPECT_EQ(0, query.status);
	EXPECT_EQ(0, query.reps);
	EXPECT_EQ(self->child_privileges, query_output.value);
}

#define MSHV_TEST_CPUID_XSAVE	(1U << 26)
#define MSHV_TEST_CPUID_AVX	(1U << 28)

struct mshv_test_cpuid_request {
	__u64 before;
	struct mshv_get_vp_cpuid_values args;
	__u64 after;
};

static void cpuid_run_guest(struct __test_metadata *_metadata, int vp_fd,
				   struct mshv_test_cpuid_control *control,
				   __u32 function, __u32 index)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };
	struct mshv_run_vp run;
	__u32 message_type;
	const char *step;

	*control = (struct mshv_test_cpuid_control) {
		.function = function,
		.index = index,
		.eax = MSHV_TEST_POISON_U32,
		.ebx = MSHV_TEST_POISON_U32,
		.ecx = MSHV_TEST_POISON_U32,
		.edx = MSHV_TEST_POISON_U32,
	};
	ASSERT_EQ(0, mshv_test_vp_run_at(vp_fd, MSHV_TEST_START_CODE(mshv_guest_cpuid_start),
				       &run, &step))
		TH_LOG("CPUID leaf=%#x index=%#x at %s: %s",
		       function, index, step, strerror(errno));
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

static bool cpuid_find_subleaf_pair(struct __test_metadata *_metadata,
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

static void cpuid_expect_result(struct __test_metadata *_metadata,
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

static void cpuid_expect_guest_result(struct __test_metadata *_metadata,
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

FIXTURE(mshv_cpuid) {
	int fd;
	int vp_fd;
	struct mshv_test_vm vm;
	struct mshv_test_memory memory;
	struct mshv_test_cpuid_control *control;
	__u8 *scratch;
};

FIXTURE_SETUP(mshv_cpuid)
{
	struct mshv_create_vp create = { .vp_index = 0 };

	self->fd = -1;
	self->vp_fd = -1;
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	self->memory.addr = MAP_FAILED;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd));
	ASSERT_EQ(0, mshv_test_vm_load_code(&self->vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(&self->vm));
	self->memory.region = (struct mshv_user_mem_region) {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CONTROL_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(self->vm.partition_fd, &self->memory, true));
	self->control = self->memory.addr;
	self->vp_fd = ioctl(self->vm.partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(self->vp_fd, 0);
	ASSERT_EQ(0, mshv_test_vp_setup(self->vp_fd,
				       MSHV_TEST_START_CODE(mshv_guest_cpuid_start),
				      MSHV_TEST_CONTROL_GPA))
		TH_LOG("initializing CPUID VP: %s", strerror(errno));
	self->scratch = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
}

FIXTURE_TEARDOWN(mshv_cpuid)
{
	_metadata->trigger = 0;
	if (self->vp_fd >= 0)
		EXPECT_EQ(0, close(self->vp_fd));
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 2 * MSHV_HV_PAGE_SIZE));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an initialized x86 VP and no CPUID overrides, supported basic and
 * extended leaves must match guest CPUID in all four registers. Repeating
 * queries with different output sentinels must preserve inputs and guards.
 */
TEST_F_TIMEOUT(mshv_cpuid, cpuid_basic_leaves, 20)
{
	const __u32 leaves[] = { 0, 1, 0x80000000, 0x80000001 };
	const __u32 sentinels[] = { MSHV_TEST_POISON_U32, MSHV_TEST_POISON_U32_ALT };
	struct mshv_test_cpuid_control expected;
	__u32 max_basic, max_extended;
	size_t i, j;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	max_basic = self->control->eax;
	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0x80000000, 0);
	max_extended = self->control->eax;
	for (i = 0; i < ARRAY_SIZE(leaves); i++) {
		if ((leaves[i] == 1 && max_basic < 1) ||
		    (leaves[i] == 0x80000001 && max_extended < 0x80000001))
			continue;
		cpuid_run_guest(_metadata, self->vp_fd, self->control, leaves[i], 0);
		expected = *self->control;
		for (j = 0; j < ARRAY_SIZE(sentinels); j++) {
			struct mshv_test_cpuid_request request = {
				.before = UINT64_MAX,
				.args = {
					.function = leaves[i],
					.eax = sentinels[j],
					.ebx = sentinels[j],
					.ecx = sentinels[j],
					.edx = sentinels[j],
				},
				.after = UINT64_MAX,
			};
			const struct mshv_get_vp_cpuid_values original = request.args;

			ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &request.args))
				TH_LOG("CPUID leaf=%#x: %s", leaves[i], strerror(errno));
			cpuid_expect_result(_metadata, &original, &request.args, &expected);
			EXPECT_EQ(UINT64_MAX, request.before);
			EXPECT_EQ(UINT64_MAX, request.after);
			EXPECT_EQ(0, memcmp(&expected, self->control, sizeof(expected)));
		}
	}
}

/*
 * Given a supported indexed leaf with distinct guest results for subleaves
 * zero and one, queries in order 0, 1, 0 must match those results, preserve
 * inputs and guards, and not reuse a preceding subleaf's output.
 */
TEST_F_TIMEOUT(mshv_cpuid, cpuid_subleaf_selection, 20)
{
	const __u32 candidates[] = { 7, 0xd };
	const __u32 indices[] = { 0, 1, 0 };
	struct mshv_test_cpuid_control expected[2];
	__u32 max_basic, features = 0, function = 0;
	size_t i;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	max_basic = self->control->eax;
	if (max_basic >= 1) {
		cpuid_run_guest(_metadata, self->vp_fd, self->control, 1, 0);
		features = self->control->ecx;
	}
	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		if (max_basic < candidates[i] ||
		    (candidates[i] == 0xd && !(features & MSHV_TEST_CPUID_XSAVE)))
			continue;
		cpuid_run_guest(_metadata, self->vp_fd, self->control, candidates[i], 0);
		expected[0] = *self->control;
		if (candidates[i] == 7 && expected[0].eax < 1)
			continue;
		cpuid_run_guest(_metadata, self->vp_fd, self->control, candidates[i], 1);
		expected[1] = *self->control;
		if (expected[0].eax != expected[1].eax ||
		    expected[0].ebx != expected[1].ebx ||
		    expected[0].ecx != expected[1].ecx ||
		    expected[0].edx != expected[1].edx) {
			function = candidates[i];
			break;
		}
	}
	if (!function)
		SKIP(return, "no distinct supported CPUID subleaves in leaves 7 or 0xd");
	for (i = 0; i < ARRAY_SIZE(indices); i++) {
		struct mshv_test_cpuid_request request = {
			.before = UINT64_MAX,
			.args = {
				.function = function,
				.index = indices[i],
				.eax = MSHV_TEST_POISON_U32,
				.ebx = MSHV_TEST_POISON_U32,
				.ecx = MSHV_TEST_POISON_U32,
				.edx = MSHV_TEST_POISON_U32,
			},
			.after = UINT64_MAX,
		};
		const struct mshv_get_vp_cpuid_values original = request.args;

		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &request.args))
			TH_LOG("CPUID leaf=%#x index=%#x: %s",
			       function, indices[i], strerror(errno));
		cpuid_expect_result(_metadata, &original, &request.args, &expected[indices[i]]);
		EXPECT_EQ(UINT64_MAX, request.before);
		EXPECT_EQ(UINT64_MAX, request.after);
	}
}

/*
 * With a valid idle VP, NULL, inaccessible and partially readable input
 * requests must return EFAULT without changing readable request bytes or
 * the guest control page. A valid query must still work after each failure.
 */
TEST_F_TIMEOUT(mshv_cpuid, cpuid_input_faults, 20)
{
	const struct mshv_get_vp_cpuid_values original = {
		.eax = MSHV_TEST_POISON_U32,
		.ebx = MSHV_TEST_POISON_U32,
		.ecx = MSHV_TEST_POISON_U32,
		.edx = MSHV_TEST_POISON_U32,
	};
	const size_t readable = sizeof(original) - 1;
	void *partial = self->scratch + MSHV_HV_PAGE_SIZE - readable;
	void *bad[] = { NULL, self->scratch + MSHV_HV_PAGE_SIZE, partial };
	struct mshv_test_cpuid_control expected;
	size_t i;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	expected = *self->control;
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		struct mshv_get_vp_cpuid_values args = original;

		memcpy(partial, &original, readable);
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_GET_VP_CPUID_VALUES,
				   bad[i], EFAULT);
		EXPECT_EQ(0, memcmp(partial, &original, readable));
		EXPECT_EQ(0, memcmp(&expected, self->control, sizeof(expected)));
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
		cpuid_expect_result(_metadata, &original, &args, &expected);
	}
}

/*
 * A known-good query on a fully readable but host-read-only page must fail
 * copyback with EFAULT without changing the request or guest control page.
 * Restoring write access must let the identical request return guest values.
 */
TEST_F_TIMEOUT(mshv_cpuid, cpuid_readonly_output, 20)
{
	const struct mshv_get_vp_cpuid_values original = {
		.eax = MSHV_TEST_POISON_U32,
		.ebx = MSHV_TEST_POISON_U32,
		.ecx = MSHV_TEST_POISON_U32,
		.edx = MSHV_TEST_POISON_U32,
	};
	struct mshv_get_vp_cpuid_values args = original;
	struct mshv_test_cpuid_control expected;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	expected = *self->control;
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
	cpuid_expect_result(_metadata, &original, &args, &expected);
	memcpy(self->scratch, &original, sizeof(original));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	expect_ioctl_errno(_metadata, self->vp_fd, MSHV_GET_VP_CPUID_VALUES,
			   self->scratch, EFAULT);
	EXPECT_EQ(0, memcmp(self->scratch, &original, sizeof(original)));
	EXPECT_EQ(0, memcmp(&expected, self->control, sizeof(expected)));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, self->scratch));
	cpuid_expect_result(_metadata, &original, (void *)self->scratch, &expected);
	EXPECT_EQ(0, memcmp(&expected, self->control, sizeof(expected)));
}

/*
 * Given guest XSAVE/AVX and a nonempty AVX save area, leaf 0xd subleaf zero
 * must use the unchanged VP XFEM rather than request masks 0x3 and 0x7.
 * Both queries must match guest CPUID and leave the actual VP XFEM intact.
 */
TEST_F_TIMEOUT(mshv_cpuid, cpuid_uses_vp_xfem, 20)
{
	const __u64 masks[] = { 0x3, 0x7 };
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_XFEM };
	struct mshv_vp_registers regs = { .count = 1, .regs = &reg };
	struct mshv_test_cpuid_control expected;
	__u64 xfem;
	size_t i;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	if (self->control->eax < 0xd)
		SKIP(return, "guest CPUID leaf 0xd is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, 1, 0);
	if (!(self->control->ecx & MSHV_TEST_CPUID_XSAVE) ||
	    !(self->control->ecx & MSHV_TEST_CPUID_AVX))
		SKIP(return, "guest XSAVE/AVX is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0xd, 0);
	if ((self->control->eax & 0x7) != 0x7)
		SKIP(return, "guest does not expose x87, SSE and AVX xstate");
	expected = *self->control;
	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0xd, 2);
	ASSERT_GT(self->control->eax, 0U)
		TH_LOG("advertised AVX state has an empty save area");
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_REGISTERS, &regs))
		TH_LOG("reading VP XFEM: %s", strerror(errno));
	xfem = reg.value.reg64;
	for (i = 0; i < ARRAY_SIZE(masks); i++) {
		struct mshv_test_cpuid_request request = {
			.before = UINT64_MAX,
			.args = {
				.function = 0xd,
				.xfem = masks[i],
				.eax = MSHV_TEST_POISON_U32,
				.ebx = MSHV_TEST_POISON_U32,
				.ecx = MSHV_TEST_POISON_U32,
				.edx = MSHV_TEST_POISON_U32,
			},
			.after = UINT64_MAX,
		};
		const struct mshv_get_vp_cpuid_values original = request.args;

		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &request.args))
			TH_LOG("CPUID leaf=0xd index=0 request XFEM=%#llx VP XFEM=%#llx: %s",
			       (unsigned long long)masks[i], (unsigned long long)xfem,
			       strerror(errno));
		cpuid_expect_result(_metadata, &original, &request.args, &expected);
		EXPECT_EQ(UINT64_MAX, request.before);
		EXPECT_EQ(UINT64_MAX, request.after);
		reg.value.reg64 = UINT64_MAX;
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_REGISTERS, &regs));
		EXPECT_EQ(xfem, reg.value.reg64);
	}
}

#define MSHV_TEST_CPUID_BRAND	0x80000002U

/*
 * With an isolated x86 VP exposing the brand-string leaf, a full-mask
 * registration must replace all four CPUID registers through both the
 * query ioctl and guest execution, preserving leaf zero and the request.
 */
TEST_F_TIMEOUT(mshv_cpuid, register_cpuid_values, 20)
{
	struct mshv_test_cpuid_override override = {
		.function = MSHV_TEST_CPUID_BRAND,
		.always_override = 1,
		.eax_mask = UINT32_MAX,
		.ebx_mask = UINT32_MAX,
		.ecx_mask = UINT32_MAX,
		.edx_mask = UINT32_MAX,
	};
	struct mshv_register_intercept_result request = {
		.intercept_type = MSHV_TEST_INTERCEPT_TYPE_CPUID,
	}, original;
	struct mshv_test_cpuid_control expected[2];
	size_t i;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0x80000000, 0);
	if (self->control->eax < MSHV_TEST_CPUID_BRAND)
		SKIP(return, "guest brand-string leaf is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0, 0);
	expected[1] = *self->control;
	cpuid_run_guest(_metadata, self->vp_fd, self->control, MSHV_TEST_CPUID_BRAND, 0);
	expected[0] = *self->control;
	override.eax = expected[0].eax = ~expected[0].eax;
	override.ebx = expected[0].ebx = ~expected[0].ebx;
	override.ecx = expected[0].ecx = ~expected[0].ecx;
	override.edx = expected[0].edx = ~expected[0].edx;
	memcpy(request.parameters, &override, sizeof(override));
	original = request;
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT, &request))
		TH_LOG("registering full CPUID override: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &request, sizeof(request)));
	for (i = 0; i < ARRAY_SIZE(expected); i++) {
		struct mshv_get_vp_cpuid_values args = { .function = expected[i].function };
		const struct mshv_get_vp_cpuid_values input = args;

		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
		cpuid_expect_result(_metadata, &input, &args, &expected[i]);
		cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, &expected[i]);
	}
}

/*
 * With a supported brand-string leaf, distinct full, zero and partial
 * masks must flip only selected baseline bits. Both query paths must
 * return the calculated values, and registration must not alter its input.
 */
TEST_F_TIMEOUT(mshv_cpuid, register_cpuid_masks, 20)
{
	struct mshv_test_cpuid_override override = {
		.function = MSHV_TEST_CPUID_BRAND,
		.always_override = 1,
		.eax_mask = UINT32_MAX,
		.ebx_mask = 0,
		.ecx_mask = 0x55555555,
		.edx_mask = 0xaaaaaaaa,
	};
	struct mshv_register_intercept_result request = {
		.intercept_type = MSHV_TEST_INTERCEPT_TYPE_CPUID,
	}, original;
	struct mshv_get_vp_cpuid_values args = { .function = MSHV_TEST_CPUID_BRAND };
	const struct mshv_get_vp_cpuid_values input = args;
	struct mshv_test_cpuid_control baseline, expected;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0x80000000, 0);
	if (self->control->eax < MSHV_TEST_CPUID_BRAND)
		SKIP(return, "guest brand-string leaf is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, MSHV_TEST_CPUID_BRAND, 0);
	baseline = *self->control;
	override.eax = ~baseline.eax;
	override.ebx = ~baseline.ebx;
	override.ecx = ~baseline.ecx;
	override.edx = ~baseline.edx;
	/* Include a set and a clear baseline bit in each partial mask, if present. */
	override.ecx_mask |= (baseline.ecx & -baseline.ecx) |
			     (~baseline.ecx & -~baseline.ecx);
	override.edx_mask |= (baseline.edx & -baseline.edx) |
			     (~baseline.edx & -~baseline.edx);
	expected = baseline;
	expected.eax = (baseline.eax & ~override.eax_mask) | (override.eax & override.eax_mask);
	expected.ebx = (baseline.ebx & ~override.ebx_mask) | (override.ebx & override.ebx_mask);
	expected.ecx = (baseline.ecx & ~override.ecx_mask) | (override.ecx & override.ecx_mask);
	expected.edx = (baseline.edx & ~override.edx_mask) | (override.edx & override.edx_mask);
	memcpy(request.parameters, &override, sizeof(override));
	original = request;
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT, &request))
		TH_LOG("registering masked CPUID override: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &request, sizeof(request)));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
	cpuid_expect_result(_metadata, &input, &args, &expected);
	cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, &expected);
}

/*
 * Discover a supported subleaf pair in leaf seven or the cache leaf four.
 * A baseline-derived, subleaf-specific override must affect only the target,
 * preserving the reference and unmasked bits through both query paths.
 */
TEST_F_TIMEOUT(mshv_cpuid, register_cpuid_subleaf, 20)
{
	const unsigned int order[] = { 0, 1, 0, 1 };
	struct mshv_test_cpuid_override override = {
		.subleaf_specific = 1,
		.always_override = 1,
	};
	struct mshv_register_intercept_result request = {
		.intercept_type = MSHV_TEST_INTERCEPT_TYPE_CPUID,
	}, original;
	struct mshv_test_cpuid_target pair;
	struct mshv_test_cpuid_control expected[2];
	size_t i;

	if (!cpuid_find_subleaf_pair(_metadata, self->vp_fd, self->control, &pair))
		SKIP(return, "no supported CPUID subleaf pair in leaves seven or four");
	expected[0] = pair.reference;
	expected[1] = pair.target;
	override.function = pair.target.function;
	override.index = pair.target.index;
	if (override.function == 7) {
		override.eax_mask = 1;
		override.eax = expected[1].eax = pair.target.eax ^ override.eax_mask;
	} else {
		/* Change cache information without touching the EAX cache-type field. */
		override.ebx_mask = 1;
		override.ebx = expected[1].ebx = pair.target.ebx ^ override.ebx_mask;
	}
	TH_LOG("CPUID override leaf=%#x reference=%#x target=%#x register=%s mask=%#x",
	       override.function, pair.reference.index, override.index,
	       override.function == 7 ? "EAX" : "EBX",
	       override.function == 7 ? override.eax_mask : override.ebx_mask);
	memcpy(request.parameters, &override, sizeof(override));
	original = request;
	/* Register the subleaf-specific CPUID override with the hypervisor */
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT, &request))
		TH_LOG("registering subleaf-specific CPUID override: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &request, sizeof(request)));
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		const struct mshv_test_cpuid_control *wanted = &expected[order[i]];
		struct mshv_get_vp_cpuid_values args = {
			.function = wanted->function,
			.index = wanted->index,
		};
		const struct mshv_get_vp_cpuid_values input = args;

		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
		cpuid_expect_result(_metadata, &input, &args, wanted);
		cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, wanted);
	}
}

/*
 * With a supported brand-string leaf, inaccessible and partially readable
 * registration requests must return EFAULT without changing readable input
 * bytes or CPUID results. A subsequent complete request must take effect.
 */
TEST_F_TIMEOUT(mshv_cpuid, register_intercept_input_faults, 20)
{
	struct mshv_test_cpuid_override override = {
		.function = MSHV_TEST_CPUID_BRAND,
		.always_override = 1,
		.eax_mask = UINT32_MAX,
		.ebx_mask = UINT32_MAX,
		.ecx_mask = UINT32_MAX,
		.edx_mask = UINT32_MAX,
	};
	struct mshv_register_intercept_result request = {
		.intercept_type = MSHV_TEST_INTERCEPT_TYPE_CPUID,
	}, original;
	struct mshv_get_vp_cpuid_values args = { .function = MSHV_TEST_CPUID_BRAND };
	const struct mshv_get_vp_cpuid_values input = args;
	const size_t readable = sizeof(request) - 1;
	void *partial = self->scratch + MSHV_HV_PAGE_SIZE - readable;
	void *bad[] = { NULL, self->scratch + MSHV_HV_PAGE_SIZE, partial };
	struct mshv_test_cpuid_control baseline, expected;
	size_t i;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0x80000000, 0);
	if (self->control->eax < MSHV_TEST_CPUID_BRAND)
		SKIP(return, "guest brand-string leaf is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, MSHV_TEST_CPUID_BRAND, 0);
	baseline = *self->control;
	expected = baseline;
	override.eax = expected.eax = ~baseline.eax;
	override.ebx = expected.ebx = ~baseline.ebx;
	override.ecx = expected.ecx = ~baseline.ecx;
	override.edx = expected.edx = ~baseline.edx;
	memcpy(request.parameters, &override, sizeof(override));
	original = request;
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		memcpy(partial, &original, readable);
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT,
				   bad[i], EFAULT);
		EXPECT_EQ(0, memcmp(partial, &original, readable));
		args = input;
		ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
		cpuid_expect_result(_metadata, &input, &args, &baseline);
		cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, &baseline);
	}
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT, &request))
		TH_LOG("registering CPUID override after input faults: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &request, sizeof(request)));
	args = input;
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
	cpuid_expect_result(_metadata, &input, &args, &expected);
	cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, &expected);
}

/*
 * With a valid brand-string override on a readable but host-read-only page,
 * registration must succeed without modifying the request. Both query paths
 * must observe the override: this ioctl has no userspace copyback.
 */
TEST_F_TIMEOUT(mshv_cpuid, register_intercept_readonly_input, 20)
{
	struct mshv_test_cpuid_override override = {
		.function = MSHV_TEST_CPUID_BRAND,
		.always_override = 1,
		.eax_mask = UINT32_MAX,
		.ebx_mask = UINT32_MAX,
		.ecx_mask = UINT32_MAX,
		.edx_mask = UINT32_MAX,
	};
	struct mshv_register_intercept_result request = {
		.intercept_type = MSHV_TEST_INTERCEPT_TYPE_CPUID,
	};
	struct mshv_get_vp_cpuid_values args = { .function = MSHV_TEST_CPUID_BRAND };
	const struct mshv_get_vp_cpuid_values input = args;
	struct mshv_test_cpuid_control expected;

	cpuid_run_guest(_metadata, self->vp_fd, self->control, 0x80000000, 0);
	if (self->control->eax < MSHV_TEST_CPUID_BRAND)
		SKIP(return, "guest brand-string leaf is unavailable");
	cpuid_run_guest(_metadata, self->vp_fd, self->control, MSHV_TEST_CPUID_BRAND, 0);
	expected = *self->control;
	override.eax = expected.eax = ~expected.eax;
	override.ebx = expected.ebx = ~expected.ebx;
	override.ecx = expected.ecx = ~expected.ecx;
	override.edx = expected.edx = ~expected.edx;
	memcpy(request.parameters, &override, sizeof(override));
	memcpy(self->scratch, &request, sizeof(request));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_VP_REGISTER_INTERCEPT_RESULT, self->scratch))
		TH_LOG("registering CPUID override from read-only input: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&request, self->scratch, sizeof(request)));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_GET_VP_CPUID_VALUES, &args));
	cpuid_expect_result(_metadata, &input, &args, &expected);
	cpuid_expect_guest_result(_metadata, self->vp_fd, self->control, &expected);
}

#define MSHV_TEST_IOEVENTFD_WRITE_VALUE	0x12345678U

#define MSHV_TEST_IOEVENTFD_TIMEOUT_MS	2000

static void ioeventfd_run_guest(struct __test_metadata *_metadata,
				       struct mshv_test_runner *runner,
				       const unsigned char *entry)
{
	struct mshv_test_vp *vp = runner->vp;
	struct mshv_test_ioeventfd_control *control = (void *)vp->control;
	const __u32 value = control->value;
	const size_t rip = MSHV_TEST_CODE_OFFSET(entry);

	ASSERT_EQ(0, mshv_test_vp_set_entry(vp->fd, MSHV_TEST_START_CODE(entry)));
	ASSERT_EQ(0, mshv_test_vp_run_start(runner, vp));
	ASSERT_EQ(0, mshv_test_vp_run_wait_done(runner, MSHV_TEST_IOEVENTFD_TIMEOUT_MS))
		TH_LOG("waiting for IOEVENTFD guest at RIP %#zx: %s", rip, strerror(errno));
	ASSERT_EQ(0, mshv_test_loop_stop_and_join(runner, MSHV_TEST_IOEVENTFD_TIMEOUT_MS));
	ASSERT_EQ(0, runner->result)
		TH_LOG("IOEVENTFD RUN failed: %s", strerror(runner->error));
	EXPECT_EQ(1U, control->loop.started);
	EXPECT_EQ(value, control->value);
}

static void ioeventfd_expect_completion(struct __test_metadata *_metadata,
					       struct mshv_test_runner *runner)
{
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_RIP },
		{ .name = MSHV_TEST_REG_CS },
	};
	struct mshv_vp_registers args = { .count = ARRAY_SIZE(regs), .regs = regs };

	mshv_test_expect_io(_metadata, runner->vp, &runner->exit);
	ASSERT_EQ(0, ioctl(runner->vp->fd, MSHV_GET_VP_REGISTERS, &args));
	EXPECT_EQ(MSHV_TEST_CODE_OFFSET(mshv_guest_ioeventfd_exit),
		  regs[0].value.reg64);
	EXPECT_EQ((__u64)MSHV_TEST_CODE_GPA, regs[1].value.segment.base);
}

static void ioeventfd_expect_fault(struct __test_metadata *_metadata,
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
	EXPECT_EQ(MSHV_TEST_CODE_OFFSET(store), memory.payload.rip);
	EXPECT_EQ(runner->vp->expected_exits, runner->vp->control->exits);
}

static void ioeventfd_expect_notification(struct __test_metadata *_metadata,
						 int fd, bool signaled)
{
	short revents;
	__u64 value;
	int ret;

	ret = mshv_test_wait_readable(fd, MSHV_TEST_IOEVENTFD_TIMEOUT_MS, &revents);
	ASSERT_GE(ret, 0)
		TH_LOG("polling IOEVENTFD: %s", strerror(errno));
	ASSERT_EQ(signaled ? 1 : 0, ret)
		TH_LOG("IOEVENTFD notification %s", signaled ? "missing" : "unexpected");
	ASSERT_EQ(signaled ? POLLIN : 0, revents);
	if (signaled) {
		ASSERT_EQ((ssize_t)sizeof(value), read(fd, &value, sizeof(value)));
		EXPECT_EQ(1ULL, value);
	}
	errno = 0;
	EXPECT_EQ(-1, read(fd, &value, sizeof(value)));
	EXPECT_EQ(EAGAIN, errno);
}

FIXTURE(mshv_ioeventfd) {
	int fd;
	bool assigned;
	struct mshv_user_ioeventfd request;
	struct mshv_test_vm vm;
	struct mshv_test_vp vp;
	struct mshv_test_runner runner;
	struct mshv_test_ioeventfd_control *control;
};

FIXTURE_SETUP(mshv_ioeventfd)
{
	self->fd = -1;
	self->assigned = false;
	self->request = (struct mshv_user_ioeventfd) {
		.addr = MSHV_TEST_IOEVENTFD_GPA,
		.len = 4,
		.fd = -1,
	};
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	self->vp.fd = -1;
	self->vp.control = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd));
	ASSERT_EQ(0, mshv_test_vm_load_code(&self->vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(&self->vm));
	ASSERT_EQ(0, mshv_test_vp_init(&self->vp, &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_ioeventfd_start),
				      MSHV_TEST_CONTROL_GPA));
	self->runner.vp = &self->vp;
	self->control = (void *)self->vp.control;
	self->control->value = MSHV_TEST_IOEVENTFD_WRITE_VALUE;
	self->request.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(self->request.fd, 0);
}

FIXTURE_TEARDOWN(mshv_ioeventfd)
{
	struct mshv_user_ioeventfd request = self->request;

	_metadata->trigger = 0;
	if (mshv_test_loop_stop_and_join(&self->runner, MSHV_TEST_IOEVENTFD_TIMEOUT_MS)) {
		TH_LOG("cannot join IOEVENTFD RUN worker: %s", strerror(errno));
		_exit(KSFT_FAIL);
	}
	if (self->assigned) {
		request.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
		EXPECT_EQ(0, ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &request))
			TH_LOG("deassigning IOEVENTFD: %s", strerror(errno));
	}
	if (self->request.fd >= 0)
		EXPECT_EQ(0, close(self->request.fd));
	EXPECT_EQ(0, mshv_test_vp_destroy(&self->vp));
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an unmapped MMIO target and a dword DATAMATCH registration, the
 * matching guest store must complete and signal exactly once, without
 * changing the registration request or the guest input value.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_datamatch_delivery, 20)
{
	struct mshv_user_ioeventfd original;
	int ret;

	self->request.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	self->request.datamatch = self->control->value;
	original = self->request;
	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning matching IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);
}

/*
 * With an unmapped MMIO target and a dword DATAMATCH registration, a store
 * differing by one data bit must exit at the unmapped write rather than
 * complete. No eventfd notification may arrive during the bounded check.
 * A subsequent matching store must complete and signal, proving that the
 * negative result was value filtering rather than an unsupported store.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_datamatch_mismatch, 20)
{
	struct mshv_user_ioeventfd original;
	int ret;

	self->request.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	self->request.datamatch = self->control->value ^ 1U;
	original = self->request;
	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning nonmatching IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_fault(_metadata, &self->runner, mshv_guest_ioeventfd_store32);
	ioeventfd_expect_notification(_metadata, self->request.fd, false);

	self->control->value = self->request.datamatch;
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);
}

/*
 * With an unmapped MMIO target and a len=0 wildcard registration, a byte
 * store must complete and produce one eventfd notification, leaving the
 * registration request and guest input value unchanged.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_any_length_byte, 20)
{
	struct mshv_user_ioeventfd original;
	int ret;

	self->request.len = 0;
	original = self->request;
	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning any-length IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write8);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);
}

/*
 * With an unmapped MMIO target and a len=0 wildcard registration, a word
 * store must complete and produce one eventfd notification, leaving the
 * registration request and guest input value unchanged.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_any_length_word, 20)
{
	struct mshv_user_ioeventfd original;
	int ret;

	self->request.len = 0;
	original = self->request;
	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning any-length IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write16);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);
}

/*
 * With an unmapped MMIO target and a len=0 wildcard registration, a dword
 * store must complete and produce one eventfd notification, leaving the
 * registration request and guest input value unchanged.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_any_length_dword, 20)
{
	struct mshv_user_ioeventfd original;
	int ret;

	self->request.len = 0;
	original = self->request;
	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning any-length IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);
}

/*
 * After a guest store has completed and its notification has been drained,
 * deassigning the IOEVENTFD with the VP stopped must restore an unmapped
 * write exit. Repeating the store must not advance the completion counter
 * or produce a notification during the bounded check.
 */
TEST_F_TIMEOUT(mshv_ioeventfd, ioeventfd_deassign_stops_delivery, 20)
{
	struct mshv_user_ioeventfd original = self->request;
	int ret;

	ret = ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "IOEVENTFD doorbells are unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("assigning IOEVENTFD: %s", strerror(errno));
	self->assigned = true;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_completion(_metadata, &self->runner);
	ioeventfd_expect_notification(_metadata, self->request.fd, true);

	self->request.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	original = self->request;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_IOEVENTFD, &self->request))
		TH_LOG("deassigning IOEVENTFD: %s", strerror(errno));
	self->assigned = false;
	EXPECT_EQ(0, memcmp(&original, &self->request, sizeof(original)));
	ioeventfd_run_guest(_metadata, &self->runner, mshv_guest_ioeventfd_write32);
	ioeventfd_expect_fault(_metadata, &self->runner, mshv_guest_ioeventfd_store32);
	ioeventfd_expect_notification(_metadata, self->request.fd, false);
}

#define MSHV_TEST_MSI_ADDRESS_BASE	0xfee00000U
#define MSHV_TEST_MSI_DEST_SHIFT		12
#define MSHV_TEST_IRQFD_GSI		1
#define MSHV_TEST_IRQFD_STALE_VECTOR	(MSHV_TEST_INTERRUPT_VECTOR + 1)

/* Expect that the VP has received an interrupt and handled it. */
static void mshv_test_expect_interrupt(struct __test_metadata *_metadata,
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
	EXPECT_EQ(MSHV_TEST_CODE_OFFSET(mshv_guest_interrupt_exit),
		  regs[0].value.reg64);
	EXPECT_EQ((__u64)MSHV_TEST_CODE_GPA, regs[1].value.segment.base);
	EXPECT_EQ(1U, control->loop.started);
	EXPECT_EQ(1U, control->count);
	EXPECT_EQ((__u32)MSHV_TEST_INTERRUPT_VECTOR, control->vector)
		TH_LOG("unexpected handler marker %#x", control->vector);
}

struct mshv_interrupt_guest {
	int event_fd;
	bool irqfd_assigned;
	__u32 apic_id;
	struct mshv_test_vm vm;
	struct mshv_test_vp vp;
	struct mshv_test_runner runner;
	struct mshv_test_memory ivt;
	struct mshv_test_interrupt_control *control;
	void *scratch;
};

static void interrupt_guest_reset(struct mshv_interrupt_guest *guest)
{
	*guest = (struct mshv_interrupt_guest) {
		.event_fd = -1,
		.vm = { .partition_fd = -1, .code = MAP_FAILED },
		.vp = { .fd = -1, .control = MAP_FAILED },
		.ivt = { .addr = MAP_FAILED },
		.scratch = MAP_FAILED,
	};
}

static bool interrupt_guest_setup(struct __test_metadata *_metadata,
				  struct mshv_interrupt_guest *guest, int fd)
{
	struct mshv_test_ivt_entry *ivt;
	const char *step;
	size_t i;
	int ret;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return false, "Interrupt guest requires 4 KiB host pages");
	ASSERT_EQ(0, mshv_test_vm_init(&guest->vm, fd));
	ASSERT_EQ(0, mshv_test_vm_load_code(&guest->vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(&guest->vm));
	guest->ivt.region = (struct mshv_user_mem_region) {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_IVT_GPA / MSHV_HV_PAGE_SIZE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(guest->vm.partition_fd, &guest->ivt, true));
	ivt = guest->ivt.addr;
	for (i = 0; i < MSHV_TEST_IVT_ENTRIES; i++) {
		ivt[i].segment = MSHV_TEST_CODE_GPA >> 4;
		ivt[i].offset = MSHV_TEST_CODE_OFFSET(mshv_guest_interrupt_unexpected);
	}
	ivt[MSHV_TEST_INTERRUPT_VECTOR].offset =
		MSHV_TEST_CODE_OFFSET(mshv_guest_interrupt_handler);
	ASSERT_EQ(0, mshv_test_vp_init(&guest->vp, &guest->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_interrupt_start),
				      MSHV_TEST_CONTROL_GPA));
	guest->control = (void *)guest->vp.control;
	guest->control->vector = MSHV_TEST_POISON_U32;
	ret = mshv_test_vp_setup_interrupts(guest->vp.fd, MSHV_TEST_IVT_GPA,
					   &guest->apic_id, &step);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return false, "%s is unavailable", step);
	ASSERT_EQ(0, ret)
		TH_LOG("initializing interrupt VP at %s: %s", step, strerror(errno));
	guest->scratch = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest->scratch);
	ASSERT_EQ(0, mprotect(guest->scratch + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
	return true;
}

static void interrupt_guest_destroy(struct __test_metadata *_metadata,
				    struct mshv_interrupt_guest *guest)
{
	struct mshv_user_irqfd irqfd = {
		.fd = guest->event_fd,
		.gsi = MSHV_TEST_IRQFD_GSI,
		.flags = 1U << MSHV_IRQFD_BIT_DEASSIGN,
	};

	_metadata->trigger = 0;
	if (mshv_test_loop_stop_and_join(&guest->runner, 2000)) {
		TH_LOG("cannot join interrupt RUN worker: %s", strerror(errno));
		_exit(KSFT_FAIL);
	}
	if (guest->irqfd_assigned)
		EXPECT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_IRQFD, &irqfd))
			TH_LOG("deassigning interrupt IRQFD: %s", strerror(errno));
	if (guest->event_fd >= 0)
		EXPECT_EQ(0, close(guest->event_fd));
	EXPECT_EQ(0, mshv_test_vp_destroy(&guest->vp));
	if (guest->ivt.registered) {
		guest->ivt.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_SET_GUEST_MEMORY,
				   &guest->ivt.region));
	}
	EXPECT_EQ(0, mshv_test_vm_destroy(&guest->vm));
	if (guest->ivt.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(guest->ivt.addr, guest->ivt.region.size));
	if (guest->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(guest->scratch, 2 * MSHV_HV_PAGE_SIZE));
}

FIXTURE(mshv_interrupt) {
	int fd;
	struct mshv_interrupt_guest guest;
	struct mshv_assert_interrupt request;
};

FIXTURE_SETUP(mshv_interrupt)
{
	self->fd = -1;
	interrupt_guest_reset(&self->guest);
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	if (!interrupt_guest_setup(_metadata, &self->guest, self->fd))
		return;
	self->request = (struct mshv_assert_interrupt) {
		.control = MSHV_TEST_INTERRUPT_FIXED_EDGE_PHYSICAL,
		.dest_addr = self->guest.apic_id,
		.vector = MSHV_TEST_INTERRUPT_VECTOR,
	};
}

FIXTURE_TEARDOWN(mshv_interrupt)
{
	interrupt_guest_destroy(_metadata, &self->guest);
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an interrupt-ready x86 VP and an enabled LAPIC, a fixed edge interrupt
 * addressed to that LAPIC must reach the requested handler exactly once and
 * produce the expected I/O exit, without modifying the ioctl request.
 */
TEST_F_TIMEOUT(mshv_interrupt, assert_interrupt_delivery, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	struct mshv_assert_interrupt request = self->request;
	const struct mshv_assert_interrupt original = request;

	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_ASSERT_INTERRUPT, &request))
		TH_LOG("injecting vector %#x to APIC %#x: %s",
		       request.vector, guest->apic_id, strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &request, sizeof(request)));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
}

/*
 * With a stopped x86 VP and an enabled LAPIC, inaccessible or partially
 * readable requests must fail with EFAULT without changing input bytes,
 * guest control, pending interruption, IRR, or ISR. A valid injection
 * afterwards must still reach the guest.
 */
TEST_F_TIMEOUT(mshv_interrupt, assert_interrupt_bad_address, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	struct mshv_assert_interrupt request = self->request;
	const struct mshv_test_interrupt_control control = *guest->control;
	struct mshv_test_interrupt_state before, after;
	const size_t prefix = sizeof(request) - 1;
	void *partial = guest->scratch + MSHV_HV_PAGE_SIZE - prefix;
	void *bad_args[] = { NULL, guest->scratch + MSHV_HV_PAGE_SIZE, partial };
	__u8 readable[MSHV_HV_PAGE_SIZE];
	const char *step;
	size_t i;
	int ret;

	memset(guest->scratch, MSHV_TEST_POISON_BYTE, MSHV_HV_PAGE_SIZE);
	memcpy(partial, &request, prefix);
	memcpy(readable, guest->scratch, sizeof(readable));
	ret = mshv_test_vp_get_interrupt_state(guest->vp.fd, &before, &step);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "%s is unavailable", step);
	ASSERT_EQ(0, ret)
		TH_LOG("reading initial interrupt state at %s: %s", step, strerror(errno));
	for (i = 0; i < ARRAY_SIZE(bad_args); i++) {
		expect_ioctl_errno(_metadata, guest->vm.partition_fd,
				   MSHV_ASSERT_INTERRUPT, bad_args[i], EFAULT);
		EXPECT_EQ(0, memcmp(readable, guest->scratch, sizeof(readable)))
			TH_LOG("bad-address case %zu changed readable input", i);
		EXPECT_EQ(0, memcmp(&control, guest->control, sizeof(control)));
		ret = mshv_test_vp_get_interrupt_state(guest->vp.fd, &after, &step);
		ASSERT_EQ(0, ret)
			TH_LOG("reading interrupt state at %s: %s", step, strerror(errno));
		EXPECT_EQ(0, memcmp(&before, &after, sizeof(before)))
			TH_LOG("bad-address case %zu changed pending interrupt state", i);
	}
	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_ASSERT_INTERRUPT, &request))
		TH_LOG("valid injection after rejected requests: %s", strerror(errno));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
}

/*
 * With an interrupt-ready x86 VP and a valid request in a read-only mapping,
 * this input-only ioctl must deliver the requested interrupt and leave the
 * request unchanged, rather than attempting a copyback.
 */
TEST_F_TIMEOUT(mshv_interrupt, assert_interrupt_readonly_input, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	const struct mshv_assert_interrupt request = self->request;

	memcpy(guest->scratch, &request, sizeof(request));
	ASSERT_EQ(0, mprotect(guest->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_ASSERT_INTERRUPT, guest->scratch))
		TH_LOG("injecting from read-only input: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&request, guest->scratch, sizeof(request)));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
}

#define MSHV_TEST_MSR_WRITE_VALUE		0x0123456789abcdefULL
#define MSHV_TEST_MSR_WRITE_VALUE_ALT	0xfedcba9876543210ULL

static bool msr_set_default_action(struct __test_metadata *_metadata,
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

static void msr_new_vp(struct __test_metadata *_metadata,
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
	ASSERT_EQ(0, mshv_test_vp_setup(*vp_fd, MSHV_TEST_START_CODE(mshv_guest_msr_read),
				      MSHV_TEST_CONTROL_GPA))
		TH_LOG("initializing MSR VP%u: %s", *vp_index, strerror(errno));
}

/* Return true only for an intercepted #GP at the requested MSR instruction. */
static bool msr_run_guest(struct __test_metadata *_metadata,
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
	const char *step;

	*control = (struct mshv_test_msr_control) {
		.index = index,
		.value_low = value,
		.value_high = value >> 32,
		.result_low = MSHV_TEST_POISON_U32,
		.result_high = MSHV_TEST_POISON_U32_ALT,
	};
	ASSERT_EQ(0, mshv_test_vp_run_at(vp_fd, MSHV_TEST_START_CODE(entry), &run, &step))
		TH_LOG("VP%u %s MSR=%#x at %s: %s", vp_index,
		       write ? "WRMSR" : "RDMSR", index, step, strerror(errno));
	memcpy(&message, run.msg_buf, sizeof(message));
	fault = message.message_type == MSHV_TEST_EXCEPTION_INTERCEPT;
	if (fault) {
		ASSERT_GE(message.payload_size, sizeof(message.payload));
		ASSERT_EQ(MSHV_TEST_EXCEPTION_GP, message.payload.vector);
		ASSERT_EQ((__u64)MSHV_TEST_CODE_GPA, message.payload.cs.base);
		ASSERT_EQ(MSHV_TEST_CODE_OFFSET(instruction), message.payload.rip);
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

static void msr_expect_read_zero(struct __test_metadata *_metadata,
					 int vp_fd, __u32 vp_index,
					 struct mshv_test_msr_control *control,
					 __u32 index)
{
	ASSERT_FALSE(msr_run_guest(_metadata, vp_fd, vp_index, control, index, false, 0));
	EXPECT_EQ(0U, control->result_low);
	EXPECT_EQ(0U, control->result_high);
}

FIXTURE(mshv_msr) {
	int fd;
	int vp_fd;
	__u32 vp_index;
	__u32 msr_index;
	struct mshv_test_vm vm;
	struct mshv_test_memory memory;
	struct mshv_test_msr_control *control;
	struct mshv_test_register_intercept_input input;
	struct mshv_root_hvcall request;
};

FIXTURE_SETUP(mshv_msr)
{
	/* Candidates only: require both default policies to behave as documented. */
	const __u32 candidates[] = { 0xdeadbeefU, 0x7fffffffU, 0xffffffffU };
	const struct {
		__u32 action;
		bool write;
		bool fault;
	} probes[] = {
		{ MSHV_TEST_MSR_FAULT, false, true },
		{ MSHV_TEST_MSR_READ_ZERO, false, false },
		{ MSHV_TEST_MSR_FAULT, true, true },
		{ MSHV_TEST_MSR_READ_ZERO, true, false },
	};
	size_t i, j;
	int ret;
	bool fault;

	self->fd = -1;
	self->vp_fd = -1;
	self->vp_index = 0;
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	self->memory.addr = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd));
	ASSERT_EQ(0, mshv_test_vm_load_code(&self->vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(&self->vm));
	ret = mshv_test_vm_install_exception_intercept(&self->vm, MSHV_TEST_EXCEPTION_GP);
	if (ret < 0 && errno == EOPNOTSUPP)
		SKIP(return, "general-protection exception interception is unavailable");
	ASSERT_EQ(0, ret)
		TH_LOG("installing #GP intercept: %s", strerror(errno));
	if (!msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_FAULT) ||
	    !msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_READ_ZERO))
		SKIP(return, "unimplemented-MSR default policies are unavailable");
	self->memory.region = (struct mshv_user_mem_region) {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CONTROL_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(self->vm.partition_fd, &self->memory, true));
	self->control = self->memory.addr;
	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		for (j = 0; j < ARRAY_SIZE(probes); j++) {
			ASSERT_TRUE(msr_set_default_action(_metadata, &self->vm, probes[j].action));
			/* Never resume a faulted probe VP or register policies during discovery. */
			msr_new_vp(_metadata, &self->vm, &self->vp_fd, &self->vp_index);
			fault = msr_run_guest(_metadata, self->vp_fd, self->vp_index,
					     self->control, candidates[i], probes[j].write,
					     MSHV_TEST_MSR_WRITE_VALUE);
			if (fault != probes[j].fault)
				break;
			if (!fault && probes[j].write) {
				fault = msr_run_guest(_metadata, self->vp_fd, self->vp_index,
						     self->control, candidates[i], false, 0);
				if (fault)
					break;
			}
			if (!fault && (self->control->result_low || self->control->result_high))
				break;
		}
		if (j == ARRAY_SIZE(probes)) {
			self->msr_index = candidates[i];
			self->input = (struct mshv_test_register_intercept_input) {
				.vp_index = MSHV_TEST_ANY_VP,
				.intercept_type = MSHV_TEST_INTERCEPT_TYPE_MSR_INDEX,
				.parameters.msr.msr_index = self->msr_index,
			};
			self->request = (struct mshv_root_hvcall) {
				.code = MSHV_TEST_HVCALL_REGISTER_INTERCEPT_RESULT,
				.in_sz = sizeof(self->input),
			};
			TH_LOG("selected unimplemented MSR=%#x", self->msr_index);
			return;
		}
		TH_LOG("MSR=%#x does not satisfy baseline probe %zu", candidates[i], j);
	}
	SKIP(return, "no candidate MSR follows both unimplemented-MSR default policies");
}

FIXTURE_TEARDOWN(mshv_msr)
{
	_metadata->trigger = 0;
	if (self->vp_fd >= 0)
		EXPECT_EQ(0, close(self->vp_fd));
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With a qualified unimplemented MSR and a faulting partition default,
 * partition-wide read-zero registration through MSHV_ROOT_HVCALL must make
 * RDMSR complete with both halves zero, without modifying the input payload.
 */
TEST_F_TIMEOUT(mshv_msr, register_msr_read_zero, 20)
{
	struct mshv_test_register_intercept_input input = self->input, original;
	struct mshv_root_hvcall request = self->request;

	input.parameters.msr.access_type = 1U << MSHV_TEST_ACCESS_READ;
	input.parameters.msr.action = MSHV_TEST_MSR_READ_ZERO;
	request.in_ptr = (uintptr_t)&input;
	ASSERT_TRUE(msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_FAULT));
	msr_new_vp(_metadata, &self->vm, &self->vp_fd, &self->vp_index);
	original = input;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_ROOT_HVCALL, &request))
		TH_LOG("registering read-zero for MSR=%#x: %s (Hyper-V status=%#x)",
		       self->msr_index, strerror(errno), request.status);
	ASSERT_EQ(0, request.status);
	EXPECT_EQ(0, memcmp(&original, &input, sizeof(input)));
	msr_expect_read_zero(_metadata, self->vp_fd, self->vp_index,
			     self->control, self->msr_index);
}

/*
 * With a qualified unimplemented MSR and a faulting partition default,
 * partition-wide ignore-write/read-zero registration through MSHV_ROOT_HVCALL
 * must let two distinct nonzero writes complete while subsequent reads remain
 * zero. The input payload stays unchanged.
 */
TEST_F_TIMEOUT(mshv_msr, register_msr_ignore_write, 20)
{
	const __u64 values[] = { MSHV_TEST_MSR_WRITE_VALUE, MSHV_TEST_MSR_WRITE_VALUE_ALT };
	struct mshv_test_register_intercept_input input = self->input, original;
	struct mshv_root_hvcall request = self->request;
	size_t i;

	input.parameters.msr.access_type = (1U << MSHV_TEST_ACCESS_READ) |
					   (1U << MSHV_TEST_ACCESS_WRITE);
	input.parameters.msr.action = MSHV_TEST_MSR_READ_ZERO;
	request.in_ptr = (uintptr_t)&input;
	ASSERT_TRUE(msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_FAULT));
	msr_new_vp(_metadata, &self->vm, &self->vp_fd, &self->vp_index);
	original = input;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_ROOT_HVCALL, &request))
		TH_LOG("registering ignored writes for MSR=%#x: %s (Hyper-V status=%#x)",
		       self->msr_index, strerror(errno), request.status);
	ASSERT_EQ(0, request.status);
	EXPECT_EQ(0, memcmp(&original, &input, sizeof(input)));
	for (i = 0; i < ARRAY_SIZE(values); i++) {
		ASSERT_FALSE(msr_run_guest(_metadata, self->vp_fd, self->vp_index,
					  self->control, self->msr_index, true, values[i]));
		msr_expect_read_zero(_metadata, self->vp_fd, self->vp_index,
				     self->control, self->msr_index);
	}
}

/*
 * With a qualified unimplemented MSR and a read-zero partition default,
 * establish a successful RDMSR baseline on a fresh VP. Partition-wide fault
 * registration through MSHV_ROOT_HVCALL must then cause #GP at RDMSR, with no
 * completion or input-payload modification.
 */
TEST_F_TIMEOUT(mshv_msr, register_msr_fault_read, 20)
{
	struct mshv_test_register_intercept_input input = self->input, original;
	struct mshv_root_hvcall request = self->request;

	input.parameters.msr.access_type = 1U << MSHV_TEST_ACCESS_READ;
	input.parameters.msr.action = MSHV_TEST_MSR_FAULT;
	request.in_ptr = (uintptr_t)&input;
	ASSERT_TRUE(msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_READ_ZERO));
	msr_new_vp(_metadata, &self->vm, &self->vp_fd, &self->vp_index);
	msr_expect_read_zero(_metadata, self->vp_fd, self->vp_index,
			     self->control, self->msr_index);
	original = input;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_ROOT_HVCALL, &request))
		TH_LOG("registering read fault for MSR=%#x: %s (Hyper-V status=%#x)",
		       self->msr_index, strerror(errno), request.status);
	ASSERT_EQ(0, request.status);
	EXPECT_EQ(0, memcmp(&original, &input, sizeof(input)));
	ASSERT_TRUE(msr_run_guest(_metadata, self->vp_fd, self->vp_index,
				 self->control, self->msr_index, false, 0));
}

/*
 * With a qualified unimplemented MSR and an ignore-write partition default,
 * establish a successful WRMSR baseline on a fresh VP. Partition-wide fault
 * registration through MSHV_ROOT_HVCALL must then cause #GP at WRMSR, with no
 * completion or input-payload modification.
 */
TEST_F_TIMEOUT(mshv_msr, register_msr_fault_write, 20)
{
	const __u64 value = MSHV_TEST_MSR_WRITE_VALUE;
	struct mshv_test_register_intercept_input input = self->input, original;
	struct mshv_root_hvcall request = self->request;

	input.parameters.msr.access_type = 1U << MSHV_TEST_ACCESS_WRITE;
	input.parameters.msr.action = MSHV_TEST_MSR_FAULT;
	request.in_ptr = (uintptr_t)&input;
	ASSERT_TRUE(msr_set_default_action(_metadata, &self->vm, MSHV_TEST_MSR_READ_ZERO));
	msr_new_vp(_metadata, &self->vm, &self->vp_fd, &self->vp_index);
	/* Attempt a WRMSR with the ignore-write default action. */
	ASSERT_FALSE(msr_run_guest(_metadata, self->vp_fd, self->vp_index,
				  self->control, self->msr_index, true, value));
	/* Expect the MSR to still read as zero after the ignored WRMSR. */
	msr_expect_read_zero(_metadata, self->vp_fd, self->vp_index,
			     self->control, self->msr_index);

	/* Register a write fault for the MSR. */
	original = input;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_ROOT_HVCALL, &request))
		TH_LOG("registering write fault for MSR=%#x: %s (Hyper-V status=%#x)",
		       self->msr_index, strerror(errno), request.status);
	ASSERT_EQ(0, request.status);
	EXPECT_EQ(0, memcmp(&original, &input, sizeof(input)));
	ASSERT_TRUE(msr_run_guest(_metadata, self->vp_fd, self->vp_index,
				 self->control, self->msr_index, true, value));
}

static const unsigned int mshv_gpa_lengths[] = { 1, 2, 4, 8, 16 };

static void cow_setup_vp(struct __test_metadata *_metadata, int vp_fd)
{
	ASSERT_EQ(0, mshv_test_vp_setup(vp_fd, MSHV_TEST_START_CODE(mshv_guest_cow_start), 0))
		TH_LOG("setting real-mode registers failed: %s", strerror(errno));
}

static void cow_run_guest(struct __test_metadata *_metadata, int vp_fd,
				 const unsigned char *entry, __u32 expected_type,
				 struct mshv_run_vp *run)
{
	__u32 message_type;
	const char *step;

	ASSERT_EQ(0, mshv_test_vp_run_at(vp_fd, MSHV_TEST_START_CODE(entry), run, &step))
		TH_LOG("COW guest failed at %s: %s", step, strerror(errno));
	memcpy(&message_type, run->msg_buf, sizeof(message_type));
	ASSERT_EQ(expected_type, message_type)
		TH_LOG("unexpected guest exit %#x at entry RIP %#llx",
		       message_type, (unsigned long long)MSHV_TEST_CODE_OFFSET(entry));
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

	cow_run_guest(_metadata, vp_fd, mshv_guest_cow_start, MSHV_TEST_IO_INTERCEPT, &run);
	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
	ASSERT_EQ(expected, (__u32)reg.value.reg64);
}

static void gpa_prepare_write(struct __test_metadata *_metadata,
				     struct mshv_test_vm *vm, int vp_fd,
				     void *memory)
{
	const __u32 value = MSHV_TEST_COW_VALUE;
	__u8 expected[MSHV_HV_PAGE_SIZE];
	struct mshv_run_vp run;

	memcpy(expected, memory, sizeof(expected));
	memcpy(expected, &value, sizeof(value));
	ASSERT_EQ(0, mshv_test_vm_load_code(vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(vm));
	cow_run_guest(_metadata, vp_fd,
		      mshv_guest_cow_write,
		      MSHV_TEST_IO_INTERCEPT, &run);
	ASSERT_EQ(0, memcmp(expected, memory, sizeof(expected)))
		TH_LOG("guest write did not establish the expected GPA contents");
}

static void gpa_expect_read(struct __test_metadata *_metadata,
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

FIXTURE(mshv_gpa) {
	int fd;
	int vp_fd;
	struct mshv_test_vm vm;
	struct mshv_test_memory memory;
	__u8 *scratch;
};

FIXTURE_SETUP(mshv_gpa)
{
	struct mshv_create_vp create = { .vp_index = 0 };
	size_t i;

	self->fd = -1;
	self->vp_fd = -1;
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	self->memory.addr = MAP_FAILED;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd));
	self->memory.region = (struct mshv_user_mem_region) {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(self->vm.partition_fd, &self->memory, true));
	for (i = 0; i < MSHV_HV_PAGE_SIZE; i++)
		((__u8 *)self->memory.addr)[i] = (i * 37 + i / 256 + 11) & 0xff;
	self->vp_fd = ioctl(self->vm.partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(self->vp_fd, 0);
	ASSERT_EQ(0, mshv_test_vp_setup(self->vp_fd,
				       MSHV_TEST_START_CODE(mshv_guest_cow_start), 0))
		TH_LOG("initializing GPA access VP: %s", strerror(errno));
	self->scratch = mmap(NULL, 2 * MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
}

FIXTURE_TEARDOWN(mshv_gpa)
{
	_metadata->trigger = 0;
	if (self->vp_fd >= 0)
		EXPECT_EQ(0, close(self->vp_fd));
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 2 * MSHV_HV_PAGE_SIZE));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an idle x86 VP and prefaulted patterned RAM, reads of 1..16 bytes
 * at aligned, unaligned, and page-end offsets must return the backing bytes.
 * The unused data tail, request fields, and entire guest page stay unchanged.
 */
TEST_F_TIMEOUT(mshv_gpa, read_gpa_contents, 20)
{
	__u8 expected[MSHV_HV_PAGE_SIZE]; /* Expected contents of the guest page */
	size_t i, j;

	memcpy(expected, self->memory.addr, sizeof(expected));
	for (i = 0; i < ARRAY_SIZE(mshv_gpa_lengths); i++) {
		/* Offsets in the guest page to test */
		const unsigned int offsets[] = {
			0, 64, 65, MSHV_HV_PAGE_SIZE - mshv_gpa_lengths[i],
		};

		for (j = 0; j < ARRAY_SIZE(offsets); j++) {
			struct mshv_read_write_gpa args = {
				.base_gpa = MSHV_TEST_COW_GPA + offsets[j],
				.byte_count = mshv_gpa_lengths[i],
			};
			struct mshv_read_write_gpa original;

			/* Initialize the data buffer with a known pattern */
			memset(args.data, MSHV_TEST_POISON_BYTE, sizeof(args.data));
			original = args;
			ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_READ_GPA, &args))
				TH_LOG("read offset=%u count=%u: %s", offsets[j],
				       args.byte_count, strerror(errno));
			gpa_expect_read(_metadata, &original, &args, expected + offsets[j]);
			EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
		}
	}
}

/*
 * After a bounded guest write establishes writable GPA backing, writes of
 * 1..16 bytes at aligned, unaligned, and page-end offsets must modify exactly
 * those bytes. Check host backing independently, then read the data back.
 */
TEST_F_TIMEOUT(mshv_gpa, write_gpa_contents, 20)
{
	__u8 expected[MSHV_HV_PAGE_SIZE];
	size_t i, j, k;

	gpa_prepare_write(_metadata, &self->vm, self->vp_fd, self->memory.addr);
	memcpy(expected, self->memory.addr, sizeof(expected));
	for (i = 0; i < ARRAY_SIZE(mshv_gpa_lengths); i++) {
		const unsigned int offsets[] = {
			0, 64, 65, MSHV_HV_PAGE_SIZE - mshv_gpa_lengths[i],
		};

		for (j = 0; j < ARRAY_SIZE(offsets); j++) {
			struct mshv_read_write_gpa args = {
				.base_gpa = MSHV_TEST_COW_GPA + offsets[j],
				.byte_count = mshv_gpa_lengths[i],
			};
			struct mshv_read_write_gpa original;

			memset(args.data, MSHV_TEST_POISON_BYTE, sizeof(args.data));
			for (k = 0; k < args.byte_count; k++)
				args.data[k] = expected[offsets[j] + k] ^ 0xff;
			original = args;
			ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_WRITE_GPA, &args))
				TH_LOG("write offset=%u count=%u: %s", offsets[j],
				       args.byte_count, strerror(errno));
			EXPECT_EQ(0, memcmp(&original, &args, sizeof(args)));
			memcpy(expected + offsets[j], original.data, original.byte_count);
			EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
			memset(args.data, MSHV_TEST_POISON_BYTE, sizeof(args.data));
			original = args;
			ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_READ_GPA, &args));
			gpa_expect_read(_metadata, &original, &args, expected + offsets[j]);
			EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
		}
	}
}

/*
 * With a valid idle VP and writable GPA backing, both ioctls must reject
 * NULL, inaccessible, and partially readable input requests with EFAULT
 * before accessing guest memory. Valid operations must still work afterward.
 */
TEST_F_TIMEOUT(mshv_gpa, gpa_input_faults, 20)
{
	const unsigned long requests[] = { MSHV_READ_GPA, MSHV_WRITE_GPA };
	struct mshv_read_write_gpa args;
	const size_t readable = sizeof(args) - 1;
	void *partial = self->scratch + MSHV_HV_PAGE_SIZE - readable;
	void *bad[] = { NULL, self->scratch + MSHV_HV_PAGE_SIZE, partial };
	__u8 expected[MSHV_HV_PAGE_SIZE];
	size_t i, j, k;

	gpa_prepare_write(_metadata, &self->vm, self->vp_fd, self->memory.addr);
	memcpy(expected, self->memory.addr, sizeof(expected));
	for (i = 0; i < ARRAY_SIZE(requests); i++) {
		for (j = 0; j < ARRAY_SIZE(bad); j++) {
			struct mshv_read_write_gpa original;

			args = (struct mshv_read_write_gpa) {
				.base_gpa = MSHV_TEST_COW_GPA + 64,
				.byte_count = sizeof(args.data),
			};
			for (k = 0; k < sizeof(args.data); k++)
				args.data[k] = expected[64 + k] ^ 0xff;
			memcpy(partial, &args, readable);
			expect_ioctl_errno(_metadata, self->vp_fd, requests[i],
					   bad[j], EFAULT);
			EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
			original = args;
			ASSERT_EQ(0, ioctl(self->vp_fd, requests[i], &args))
				TH_LOG("valid GPA ioctl %#lx after fault: %s",
				       requests[i], strerror(errno));
			if (requests[i] == MSHV_READ_GPA) {
				gpa_expect_read(_metadata, &original, &args, expected + 64);
			} else {
				EXPECT_EQ(0, memcmp(&original, &args, sizeof(args)));
				memcpy(expected + 64, original.data, original.byte_count);
			}
			EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
		}
	}
}

/*
 * Given accessible GPA backing, a fully readable but host-read-only request
 * must fail READ_GPA copyback with EFAULT without modifying the request or
 * guest page. Restoring host write access must allow the same read to succeed.
 */
TEST_F_TIMEOUT(mshv_gpa, read_gpa_readonly_output, 20)
{
	struct mshv_read_write_gpa args = {
		.base_gpa = MSHV_TEST_COW_GPA + 64,
		.byte_count = sizeof(args.data),
	};
	__u8 expected[MSHV_HV_PAGE_SIZE];

	memcpy(expected, self->memory.addr, sizeof(expected));
	memset(args.data, MSHV_TEST_POISON_BYTE, sizeof(args.data));
	memcpy(self->scratch, &args, sizeof(args));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	expect_ioctl_errno(_metadata, self->vp_fd, MSHV_READ_GPA, self->scratch, EFAULT);
	EXPECT_EQ(0, memcmp(self->scratch, &args, sizeof(args)));
	EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_READ_GPA, self->scratch));
	gpa_expect_read(_metadata, &args, (void *)self->scratch, expected + 64);
	EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
}

/*
 * With writable GPA backing and a host-read-only request, WRITE_GPA must
 * return EFAULT at copyback after performing the write. Verify the changed
 * bytes and unchanged surroundings independently of the ioctl return value.
 */
TEST_F_TIMEOUT(mshv_gpa, write_gpa_readonly_output, 20)
{
	struct mshv_read_write_gpa args = {
		.base_gpa = MSHV_TEST_COW_GPA + 64,
		.byte_count = sizeof(args.data),
	};
	__u8 expected[MSHV_HV_PAGE_SIZE];
	size_t i;

	gpa_prepare_write(_metadata, &self->vm, self->vp_fd, self->memory.addr);
	memcpy(expected, self->memory.addr, sizeof(expected));
	for (i = 0; i < sizeof(args.data); i++)
		args.data[i] = expected[64 + i] ^ 0xff;
	memcpy(self->scratch, &args, sizeof(args));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	expect_ioctl_errno(_metadata, self->vp_fd, MSHV_WRITE_GPA, self->scratch, EFAULT);
	EXPECT_EQ(0, memcmp(self->scratch, &args, sizeof(args)));
	memcpy(expected + 64, args.data, args.byte_count);
	EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE));
	memset(args.data, MSHV_TEST_POISON_BYTE, sizeof(args.data));
	memcpy(self->scratch, &args, sizeof(args));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_READ_GPA, self->scratch));
	gpa_expect_read(_metadata, &args, (void *)self->scratch, expected + 64);
	EXPECT_EQ(0, memcmp(expected, self->memory.addr, sizeof(expected)));
}

#define MSHV_TEST_TRANSLATE_GPA	0x10000ULL
#define MSHV_TEST_TRANSLATE_GVA	0x400000ULL
#define MSHV_TEST_PTE_PRESENT	0x01
#define MSHV_TEST_PTE_WRITE	0x02
#define MSHV_TEST_PTE_USER	0x04

static void translate_expect(struct __test_metadata *_metadata, int vp_fd,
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

FIXTURE(mshv_translate) {
	int fd;
	int partition_fd;
	int vp_fd;
	struct mshv_test_memory memory;
	__u8 *scratch;
};

FIXTURE_SETUP(mshv_translate)
{
	struct mshv_create_vp create = { .vp_index = 0 };
	__u32 *pd, *pt;
	const __u32 rw_user = MSHV_TEST_PTE_PRESENT | MSHV_TEST_PTE_WRITE |
			     MSHV_TEST_PTE_USER;

	self->fd = -1;
	self->partition_fd = -1;
	self->vp_fd = -1;
	self->memory.addr = MAP_FAILED;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	/* Match the LAPIC-enabled partitions used by the shared VP setup. */
	self->partition_fd = create_initialized_partition(self->fd,
						1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(self->partition_fd, 0);
	self->memory.region = (struct mshv_user_mem_region) {
		.size = 8 * MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_TRANSLATE_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(self->partition_fd, &self->memory, true));
	pd = self->memory.addr;
	pt = (__u32 *)((__u8 *)self->memory.addr + MSHV_HV_PAGE_SIZE);
	pd[MSHV_TEST_TRANSLATE_GVA >> 22] =
		(MSHV_TEST_TRANSLATE_GPA + MSHV_HV_PAGE_SIZE) | rw_user;
	/* Adjacent GVAs deliberately map to nonadjacent physical pages. */
	pt[0] = (MSHV_TEST_TRANSLATE_GPA + 2 * MSHV_HV_PAGE_SIZE) | rw_user;
	pt[1] = (MSHV_TEST_TRANSLATE_GPA + 4 * MSHV_HV_PAGE_SIZE) | rw_user;
	pt[2] = (MSHV_TEST_TRANSLATE_GPA + 5 * MSHV_HV_PAGE_SIZE) |
		MSHV_TEST_PTE_PRESENT | MSHV_TEST_PTE_USER;
	pt[3] = (MSHV_TEST_TRANSLATE_GPA + 6 * MSHV_HV_PAGE_SIZE) |
		MSHV_TEST_PTE_PRESENT | MSHV_TEST_PTE_WRITE;
	self->vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create);
	ASSERT_GE(self->vp_fd, 0);
	ASSERT_EQ(0, mshv_test_vp_setup(self->vp_fd, 0, 0))
		TH_LOG("initializing translation VP: %s", strerror(errno));
	self->scratch = mmap(NULL, 3 * MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));
	ASSERT_EQ(0, mprotect(self->scratch + 2 * MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_READ));
}

FIXTURE_TEARDOWN(mshv_translate)
{
	_metadata->trigger = 0;
	if (self->vp_fd >= 0)
		EXPECT_EQ(0, close(self->vp_fd));
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 3 * MSHV_HV_PAGE_SIZE));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an idle x86 VP, paging disabled, and registered RAM, read, write,
 * and execute translations must be identity mappings, preserving offsets
 * across page boundaries without overwriting the request or output guards.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_no_paging, 20)
{
	const __u64 offsets[] = {
		0, 1, MSHV_HV_PAGE_SIZE - 1, MSHV_HV_PAGE_SIZE,
		2 * MSHV_HV_PAGE_SIZE + 123, 8 * MSHV_HV_PAGE_SIZE - 1,
	};
	const __u64 accesses[] = {
		MSHV_TEST_TRANSLATE_READ, MSHV_TEST_TRANSLATE_WRITE,
		MSHV_TEST_TRANSLATE_EXECUTE,
	};
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(accesses); i++)
		for (j = 0; j < ARRAY_SIZE(offsets); j++)
			translate_expect(_metadata, self->vp_fd,
					  MSHV_TEST_TRANSLATE_GPA + offsets[j],
					  accesses[i] | MSHV_TEST_TRANSLATE_SUPERVISOR,
					  HV_TRANSLATE_GVA_SUCCESS,
					  MSHV_TEST_TRANSLATE_GPA + offsets[j]);
}

/*
 * With a valid idle VP, NULL, inaccessible, and partially readable requests
 * must fail with EFAULT before copying outputs. A subsequent valid
 * translation must still succeed.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_input_faults, 20)
{
	enum hv_translate_gva_result_code result = HV_TRANSLATE_GVA_INTERCEPT;
	__u64 gpa = UINT64_MAX;
	struct mshv_translate_gva args = {
		.gva = MSHV_TEST_TRANSLATE_GPA,
		.flags = MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_SUPERVISOR,
		.result = &result,
		.gpa = &gpa,
	};
	const size_t readable = sizeof(args) - sizeof(args.gpa) / 2;
	void *partial = self->scratch + MSHV_HV_PAGE_SIZE - readable;
	void *requests[] = { NULL, self->scratch + MSHV_HV_PAGE_SIZE, partial };
	size_t i;

	memcpy(partial, &args, readable);
	for (i = 0; i < ARRAY_SIZE(requests); i++) {
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_TRANSLATE_GVA,
				   requests[i], EFAULT);
		EXPECT_EQ(HV_TRANSLATE_GVA_INTERCEPT, (int)result);
		EXPECT_EQ(UINT64_MAX, gpa);
		translate_expect(_metadata, self->vp_fd, args.gva, args.flags,
				  HV_TRANSLATE_GVA_SUCCESS, args.gva);
	}
}

/*
 * Given a successful identity translation, invalid result and GPA buffers
 * must independently return EFAULT. Result-copy failure leaves GPA untouched;
 * GPA-copy failure leaves a completed result. Partial copies are not atomic.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_output_faults, 20)
{
	enum hv_translate_gva_result_code result;
	__u64 gpa;
	struct mshv_translate_gva args = {
		.gva = MSHV_TEST_TRANSLATE_GPA + 123,
		.flags = MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_SUPERVISOR,
	};
	void *bad[] = {
		NULL, self->scratch + MSHV_HV_PAGE_SIZE,
		self->scratch + 2 * MSHV_HV_PAGE_SIZE,
	};
	size_t i;

	for (i = 0; i <= ARRAY_SIZE(bad); i++) {
		gpa = UINT64_MAX;
		args.result = i < ARRAY_SIZE(bad) ? bad[i] :
			(void *)(self->scratch + MSHV_HV_PAGE_SIZE - sizeof(result) / 2);
		args.gpa = &gpa;
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_TRANSLATE_GVA,
				   &args, EFAULT);
		EXPECT_EQ(UINT64_MAX, gpa);

		result = HV_TRANSLATE_GVA_INTERCEPT;
		args.result = &result;
		args.gpa = i < ARRAY_SIZE(bad) ? bad[i] :
			(void *)(self->scratch + MSHV_HV_PAGE_SIZE - sizeof(gpa) / 2);
		expect_ioctl_errno(_metadata, self->vp_fd, MSHV_TRANSLATE_GVA,
				   &args, EFAULT);
		EXPECT_EQ(HV_TRANSLATE_GVA_SUCCESS, (int)result);
		translate_expect(_metadata, self->vp_fd, args.gva, args.flags,
				  HV_TRANSLATE_GVA_SUCCESS, args.gva);
	}
}

/*
 * With paging disabled and writable separate outputs, a read-only request
 * must succeed: the ioctl reads the structure but only writes its pointees.
 * The request bytes must remain unchanged.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_readonly_request, 20)
{
	enum hv_translate_gva_result_code result = HV_TRANSLATE_GVA_INTERCEPT;
	__u64 gpa = UINT64_MAX;
	const struct mshv_translate_gva args = {
		.gva = MSHV_TEST_TRANSLATE_GPA + 123,
		.flags = MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_SUPERVISOR,
		.result = &result,
		.gpa = &gpa,
	};

	memcpy(self->scratch, &args, sizeof(args));
	ASSERT_EQ(0, mprotect(self->scratch, MSHV_HV_PAGE_SIZE, PROT_READ));
	ASSERT_EQ(0, ioctl(self->vp_fd, MSHV_TRANSLATE_GVA, self->scratch));
	EXPECT_EQ(HV_TRANSLATE_GVA_SUCCESS, (int)result);
	EXPECT_EQ(args.gva, gpa);
	EXPECT_EQ(0, memcmp(self->scratch, &args, sizeof(args)));
}

/*
 * With an idle VP using two-level 32-bit paging, adjacent virtual pages map
 * to nonadjacent registered GPA pages. Translation must follow the tables,
 * preserve offsets, and leave the tables unchanged without SET_PAGE_TABLE_BITS.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_paged_4k, 20)
{
	const __u64 offsets[] = { 0, 1, 123, MSHV_HV_PAGE_SIZE - 1 };
	const __u64 pages[] = { 2, 4 };
	__u8 tables[2 * MSHV_HV_PAGE_SIZE];
	size_t i, j;

	memcpy(tables, self->memory.addr, sizeof(tables));
	ASSERT_EQ(0, mshv_test_vp_setup_paging32(self->vp_fd, MSHV_TEST_TRANSLATE_GPA))
		TH_LOG("initializing paged translation VP: %s", strerror(errno));
	for (i = 0; i < ARRAY_SIZE(pages); i++)
		for (j = 0; j < ARRAY_SIZE(offsets); j++)
			translate_expect(_metadata, self->vp_fd,
					  MSHV_TEST_TRANSLATE_GVA +
					  i * MSHV_HV_PAGE_SIZE + offsets[j],
					  MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_USER,
					  HV_TRANSLATE_GVA_SUCCESS,
					  MSHV_TEST_TRANSLATE_GPA +
					  pages[i] * MSHV_HV_PAGE_SIZE + offsets[j]);
	EXPECT_EQ(0, memcmp(tables, self->memory.addr, sizeof(tables)));
}

/*
 * With 32-bit paging and absent leaf and directory entries, the ioctl must
 * succeed but report PAGE_NOT_PRESENT, not an ioctl error. GPA is undefined
 * on failure; a neighboring present mapping must remain translatable.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_not_present, 20)
{
	const __u64 missing[] = {
		MSHV_TEST_TRANSLATE_GVA + 4 * MSHV_HV_PAGE_SIZE + 123,
		MSHV_TEST_TRANSLATE_GVA + (1ULL << 22) + 123,
	};
	const __u64 flags = MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_USER;
	size_t i;

	ASSERT_EQ(0, mshv_test_vp_setup_paging32(self->vp_fd, MSHV_TEST_TRANSLATE_GPA))
		TH_LOG("initializing paged translation VP: %s", strerror(errno));
	for (i = 0; i < ARRAY_SIZE(missing); i++) {
		translate_expect(_metadata, self->vp_fd, missing[i], flags,
				  HV_TRANSLATE_GVA_PAGE_NOT_PRESENT, 0);
		translate_expect(_metadata, self->vp_fd, MSHV_TEST_TRANSLATE_GVA,
				  flags, HV_TRANSLATE_GVA_SUCCESS,
				  MSHV_TEST_TRANSLATE_GPA + 2 * MSHV_HV_PAGE_SIZE);
	}
}

/*
 * With 32-bit paging and CR0.WP set, explicit user/supervisor accesses must
 * respect read-only and supervisor-only PTEs. Denials are translation results,
 * not ioctl failures, and permitted accesses to those same pages still work.
 */
TEST_F_TIMEOUT(mshv_translate, translate_gva_permissions, 20)
{
	const struct {
		unsigned int page;
		unsigned int physical_page;
		__u64 flags;
		enum hv_translate_gva_result_code result;
	} cases[] = {
		{ 0, 2, MSHV_TEST_TRANSLATE_WRITE | MSHV_TEST_TRANSLATE_USER,
		  HV_TRANSLATE_GVA_SUCCESS },
		{ 2, 5, MSHV_TEST_TRANSLATE_WRITE | MSHV_TEST_TRANSLATE_USER,
		  HV_TRANSLATE_GVA_PRIVILEGE_VIOLATION },
		{ 2, 5, MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_USER,
		  HV_TRANSLATE_GVA_SUCCESS },
		{ 2, 5, MSHV_TEST_TRANSLATE_WRITE | MSHV_TEST_TRANSLATE_SUPERVISOR,
		  HV_TRANSLATE_GVA_PRIVILEGE_VIOLATION },
		{ 2, 5, MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_SUPERVISOR,
		  HV_TRANSLATE_GVA_SUCCESS },
		{ 3, 6, MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_USER,
		  HV_TRANSLATE_GVA_PRIVILEGE_VIOLATION },
		{ 3, 6, MSHV_TEST_TRANSLATE_READ | MSHV_TEST_TRANSLATE_SUPERVISOR,
		  HV_TRANSLATE_GVA_SUCCESS },
		{ 3, 6, MSHV_TEST_TRANSLATE_WRITE | MSHV_TEST_TRANSLATE_USER,
		  HV_TRANSLATE_GVA_PRIVILEGE_VIOLATION },
		{ 3, 6, MSHV_TEST_TRANSLATE_WRITE | MSHV_TEST_TRANSLATE_SUPERVISOR,
		  HV_TRANSLATE_GVA_SUCCESS },
	};
	size_t i;

	ASSERT_EQ(0, mshv_test_vp_setup_paging32(self->vp_fd, MSHV_TEST_TRANSLATE_GPA))
		TH_LOG("initializing paged translation VP: %s", strerror(errno));
	for (i = 0; i < ARRAY_SIZE(cases); i++)
		translate_expect(_metadata, self->vp_fd,
				  MSHV_TEST_TRANSLATE_GVA +
				  cases[i].page * MSHV_HV_PAGE_SIZE + 123,
				  cases[i].flags, cases[i].result,
				  MSHV_TEST_TRANSLATE_GPA +
				  cases[i].physical_page * MSHV_HV_PAGE_SIZE + 123);
}

/* Load the guest program into the VM and install I/O intercepts. */
static void scrub_load_code(struct __test_metadata *_metadata,
			    struct mshv_test_vm *vm)
{
	ASSERT_EQ(0, mshv_test_vm_load_code(vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(vm));
}

static void scrub_expect_vp_state(struct __test_metadata *_metadata, int vp_fd)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RIP };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };

	ASSERT_EQ(0, ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args));
}

static void scrub_expect_busy(struct __test_metadata *_metadata,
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

static void scrub_stop_and_resume(struct __test_metadata *_metadata,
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
	ASSERT_EQ(0, mshv_test_vp_setup(vp->fd,
			MSHV_TEST_START_CODE(mshv_guest_loop_start), vp->control_gpa));
	ASSERT_EQ(0, mshv_test_vp_run(vp->fd, &exit));
	mshv_test_expect_io(_metadata, vp, &exit);
	ASSERT_EQ(1U, __atomic_load_n(&vp->control->started, __ATOMIC_ACQUIRE));
}

FIXTURE(mshv_scrub) {
	int fd;
	struct mshv_test_vm vm;
	struct mshv_test_vp vp[2];
	struct mshv_test_runner runner;
};

FIXTURE_SETUP(mshv_scrub)
{
	size_t i;

	self->fd = -1;
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	for (i = 0; i < ARRAY_SIZE(self->vp); i++) {
		self->vp[i].fd = -1;
		self->vp[i].control = MAP_FAILED;
	}
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, true))
		return;
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd))
		TH_LOG("initializing scrub partition: %s", strerror(errno));
}

FIXTURE_TEARDOWN(mshv_scrub)
{
	size_t i;

	/* ASSERT invokes teardown before clearing its optional-handler trigger. */
	_metadata->trigger = 0;
	if (mshv_test_loop_stop_and_join(&self->runner, 2000)) {
		TH_LOG("cannot join RUN worker: %s", strerror(errno));
		/* Terminate all threads without releasing live guest mappings. */
		_exit(KSFT_FAIL);
	}
	for (i = 0; i < ARRAY_SIZE(self->vp); i++)
		EXPECT_EQ(0, mshv_test_vp_destroy(&self->vp[i]))
			TH_LOG("VP cleanup: %s", strerror(errno));
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm))
		TH_LOG("partition cleanup: %s", strerror(errno));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_empty, 20)
{
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SCRUB_PARTITION, 0));
	ASSERT_EQ(0, mshv_test_vp_init(&self->vp[0], &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_io_start),
				      MSHV_TEST_CONTROL_GPA));
	scrub_expect_vp_state(_metadata, self->vp[0].fd);
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_sparse_vps, 20)
{
	struct mshv_run_vp exit;
	size_t i;

	scrub_load_code(_metadata, &self->vm);
	for (i = 0; i < ARRAY_SIZE(self->vp); i++)
		ASSERT_EQ(0, mshv_test_vp_init(&self->vp[i], &self->vm, 1 + 2 * i,
				MSHV_TEST_START_CODE(mshv_guest_io_start),
				MSHV_TEST_CONTROL_GPA + i * MSHV_HV_PAGE_SIZE));
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SCRUB_PARTITION, 0));
	for (i = 0; i < ARRAY_SIZE(self->vp); i++) {
		scrub_expect_vp_state(_metadata, self->vp[i].fd);
		ASSERT_EQ(0, mshv_test_vp_setup(self->vp[i].fd,
			MSHV_TEST_START_CODE(mshv_guest_io_start), self->vp[i].control_gpa));
		ASSERT_EQ(0, mshv_test_vp_run(self->vp[i].fd, &exit));
		mshv_test_expect_io(_metadata, &self->vp[i], &exit);
	}
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_repeated, 20)
{
	unsigned int i;

	ASSERT_EQ(0, mshv_test_vp_init(&self->vp[0], &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_io_start),
				      MSHV_TEST_CONTROL_GPA));
	for (i = 0; i < 8; i++) {
		ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SCRUB_PARTITION, 0));
		scrub_expect_vp_state(_metadata, self->vp[0].fd);
	}
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_after_intercept, 20)
{
	struct mshv_run_vp exit;
	unsigned int i;

	scrub_load_code(_metadata, &self->vm);
	ASSERT_EQ(0, mshv_test_vp_init(&self->vp[0], &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_io_start),
				      MSHV_TEST_CONTROL_GPA));
	for (i = 0; i < 8; i++) {
		/* Restore the execution context, not only CS:RIP, after scrub. */
		ASSERT_EQ(0, mshv_test_vp_setup(self->vp[0].fd,
				MSHV_TEST_START_CODE(mshv_guest_io_start),
				self->vp[0].control_gpa));
		ASSERT_EQ(0, mshv_test_vp_run(self->vp[0].fd, &exit));
		mshv_test_expect_io(_metadata, &self->vp[0], &exit);
		ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SCRUB_PARTITION, 0));
	}
	ASSERT_EQ(0, mshv_test_vp_setup(self->vp[0].fd,
			MSHV_TEST_START_CODE(mshv_guest_io_start), self->vp[0].control_gpa));
	ASSERT_EQ(0, mshv_test_vp_run(self->vp[0].fd, &exit));
	mshv_test_expect_io(_metadata, &self->vp[0], &exit);
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_busy_vp, 20)
{
	scrub_load_code(_metadata, &self->vm);
	ASSERT_EQ(0, mshv_test_vp_init(&self->vp[0], &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_loop_start),
				      MSHV_TEST_CONTROL_GPA));
	ASSERT_EQ(0, mshv_test_vp_run_start(&self->runner, &self->vp[0]));
	mshv_test_expect_loop_started(_metadata, &self->runner);
	scrub_expect_busy(_metadata, &self->vm, &self->runner);
	scrub_stop_and_resume(_metadata, &self->vm, &self->runner);
}

TEST_F_TIMEOUT(mshv_scrub, partition_scrub_busy_unwind, 20)
{
	struct mshv_run_vp exit;
	size_t i;

	scrub_load_code(_metadata, &self->vm);
	for (i = 0; i < ARRAY_SIZE(self->vp); i++)
		ASSERT_EQ(0, mshv_test_vp_init(&self->vp[i], &self->vm, 1 + 2 * i,
				MSHV_TEST_START_CODE(mshv_guest_loop_start),
				MSHV_TEST_CONTROL_GPA + i * MSHV_HV_PAGE_SIZE));
	ASSERT_EQ(0, mshv_test_vp_run_start(&self->runner, &self->vp[1]));
	mshv_test_expect_loop_started(_metadata, &self->runner);
	scrub_expect_busy(_metadata, &self->vm, &self->runner);
	scrub_expect_vp_state(_metadata, self->vp[0].fd);
	scrub_stop_and_resume(_metadata, &self->vm, &self->runner);
	__atomic_store_n(&self->vp[0].control->stop, 1, __ATOMIC_RELEASE);
	ASSERT_EQ(0, mshv_test_vp_setup(self->vp[0].fd,
			MSHV_TEST_START_CODE(mshv_guest_loop_start), self->vp[0].control_gpa));
	ASSERT_EQ(0, mshv_test_vp_run(self->vp[0].fd, &exit));
	mshv_test_expect_io(_metadata, &self->vp[0], &exit);
}

#endif /* __x86_64__ */

FIXTURE(mshv_memory)
{
	int fd;
};

FIXTURE_SETUP(mshv_memory)
{
	self->fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv_memory)
{
	if (self->fd >= 0)
		close(self->fd);
}

TEST_F(mshv_memory, guest_memory_lifecycle)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = MSHV_HV_PAGE_SIZE,
			.flags = (1U << MSHV_SET_MEM_BIT_WRITABLE) |
				 (1U << MSHV_SET_MEM_BIT_EXECUTABLE),
		},
	};
	struct mshv_user_mem_region unmap;
	int partition_fd;

	partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INITIALIZE_PARTITION, NULL))
		TH_LOG("MSHV_INITIALIZE_PARTITION failed: %s", strerror(errno));

	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping guest memory failed: %s", strerror(errno));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &memory.region, EEXIST);

	unmap = memory.region;
	unmap.size += MSHV_HV_PAGE_SIZE;
	unmap.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &unmap, EINVAL);

	unmap = memory.region;
	unmap.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &unmap));
	expect_ioctl_errno(_metadata, partition_fd, MSHV_SET_GUEST_MEMORY,
			   &unmap, ENOENT);

	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_memory, guest_memory_cleanup)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	__u32 *guest_mem;
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));

	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping guest memory failed: %s", strerror(errno));
	guest_mem = memory.addr;

	ASSERT_EQ(0, close(partition_fd));
	*guest_mem = 0x12345678;
	EXPECT_EQ((__u32)0x12345678, *guest_mem);
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
}

TEST_F(mshv_memory, guest_memory_munmap_invalidation)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = 2 * MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping guest memory failed: %s", strerror(errno));

	ASSERT_EQ(0, munmap(memory.addr, memory.region.size));
	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));

	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_memory, guest_memory_partial_invalidation)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = 3 * MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	int partition_fd;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping guest memory failed: %s", strerror(errno));

	ASSERT_EQ(0, mprotect((char *)memory.addr + MSHV_HV_PAGE_SIZE,
			      MSHV_HV_PAGE_SIZE, PROT_NONE));

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

FIXTURE(mshv_memory_trace)
{
	int fd;
	struct mshv_test_gpa_trace trace;
};

FIXTURE_SETUP(mshv_memory_trace)
{
	self->fd = -1;
	self->trace.dir[0] = '\0';

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
	if (mshv_test_gpa_trace_create(&self->trace))
		SKIP(return, "mshv_handle_gpa_intercept tracing unavailable: %s",
		     strerror(errno));
}

FIXTURE_TEARDOWN(mshv_memory_trace)
{
	mshv_test_gpa_trace_destroy(&self->trace);
	if (self->fd >= 0)
		close(self->fd);
}

#if defined(__x86_64__)

TEST_F(mshv_memory, guest_memory_file_backed_cow)
{
	const size_t code_size = mshv_guest_code_end - mshv_guest_code_start;
	const __u8 zeros[2 * MSHV_HV_PAGE_SIZE] = {};
	struct mshv_user_mem_region mem = {
		.size = sizeof(zeros),
		.guest_pfn = 2,
	};
	struct mshv_user_mem_region code_mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CODE_GPA / MSHV_HV_PAGE_SIZE,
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

	file_fd = create_cow_file(sizeof(zeros));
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
	ASSERT_LE(code_size, code_mem.size);
	memcpy(guest_code, mshv_guest_code_start, code_size);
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
	/* A denied write returns a GPA intercept, not an ioctl errno. */
	cow_run_guest(_metadata, vp_fd, mshv_guest_cow_write, MSHV_TEST_GPA_INTERCEPT, &run);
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
	cow_run_guest(_metadata, vp_fd, mshv_guest_cow_write, MSHV_TEST_IO_INTERCEPT, &run);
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

/*
 * Goal: a guest write through one private mapping of a file must stay
 * private to that mapping.
 * Preconditions: x86-64, 4 KiB host pages, movable regions. A 1024-page
 * zero-filled file is mapped twice with MAP_PRIVATE and PROT_READ|WRITE;
 * each mapping backs a writable guest region (A at gfn 0x10, B after A).
 * Postconditions: the guest reads back its write to page 2 of A; that page
 * holds the value in mapping A only; all other pages of A, all of mapping
 * B, and the file contents (read through a fresh mapping after both are
 * unmapped) remain zero.
 */
TEST_F(mshv_memory, guest_memory_file_backed_cow_two_mappings)
{
	const size_t code_size = mshv_guest_code_end - mshv_guest_code_start;
	const size_t file_size = 1024 * MSHV_HV_PAGE_SIZE;
	const size_t page2 = 2 * MSHV_HV_PAGE_SIZE;
	const __u64 base_a = 0x10;
	struct mshv_user_mem_region mem_a = {
		.size = file_size,
		.guest_pfn = base_a,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region mem_b = {
		.size = file_size,
		.guest_pfn = base_a + file_size / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region code_mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CODE_GPA / MSHV_HV_PAGE_SIZE,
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
	struct mshv_run_vp run;
	__u8 *map_a, *map_b, *file_mem, *zeros, *guest_code;
	struct stat st;
	__u32 value;
	int partition_fd, vp_fd, file_fd;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return, "COW guest requires 4 KiB host pages");

	zeros = calloc(1, file_size);
	ASSERT_NE(NULL, zeros);
	file_fd = create_cow_file(file_size);
	ASSERT_GE(file_fd, 0)
		TH_LOG("creating COW backing file failed: %s", strerror(errno));
	ASSERT_EQ(0, fstat(file_fd, &st));
	ASSERT_EQ((off_t)file_size, st.st_size);

	map_a = mmap(NULL, file_size, PROT_READ | PROT_WRITE, MAP_PRIVATE,
		     file_fd, 0);
	ASSERT_NE(MAP_FAILED, map_a);
	map_b = mmap(NULL, file_size, PROT_READ | PROT_WRITE, MAP_PRIVATE,
		     file_fd, 0);
	ASSERT_NE(MAP_FAILED, map_b);

	partition_fd = create_initialized_partition(self->fd,
						    1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	guest_code = mmap(NULL, code_mem.size, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_code);
	ASSERT_LE(code_size, code_mem.size);
	memcpy(guest_code, mshv_guest_code_start, code_size);
	code_mem.userspace_addr = (uintptr_t)guest_code;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &code_mem));
	mem_a.userspace_addr = (uintptr_t)map_a;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem_a));
	mem_b.userspace_addr = (uintptr_t)map_b;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem_b));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INSTALL_INTERCEPT, &intercept))
		TH_LOG("installing COW I/O intercept failed: %s",
		       strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0);

	/* With DS at region A, DS:MSHV_TEST_COW_GPA is its page 2. */
	_Static_assert(MSHV_TEST_COW_GPA == 2 * MSHV_HV_PAGE_SIZE, "COW page");
	ASSERT_EQ(0, mshv_test_vp_setup(vp_fd,
			MSHV_TEST_START_CODE(mshv_guest_cow_start),
			base_a * MSHV_HV_PAGE_SIZE));
	cow_expect_guest_value(_metadata, vp_fd, 0);
	cow_run_guest(_metadata, vp_fd, mshv_guest_cow_write,
		      MSHV_TEST_IO_INTERCEPT, &run);
	cow_expect_guest_value(_metadata, vp_fd, MSHV_TEST_COW_VALUE);

	memcpy(&value, map_a + page2, sizeof(value));
	EXPECT_EQ(MSHV_TEST_COW_VALUE, value)
		TH_LOG("guest write is not visible in its own mapping");
	EXPECT_EQ(0, memcmp(map_a, zeros, page2));
	EXPECT_EQ(0, memcmp(map_a + page2 + sizeof(value), zeros,
			    file_size - page2 - sizeof(value)));
	EXPECT_EQ(0, memcmp(map_b, zeros, file_size))
		TH_LOG("guest write leaked into the second private mapping");

	mem_a.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	EXPECT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem_a));
	mem_b.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	EXPECT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem_b));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
	EXPECT_EQ(0, munmap(guest_code, code_mem.size));
	EXPECT_EQ(0, munmap(map_a, file_size));
	EXPECT_EQ(0, munmap(map_b, file_size));

	file_mem = mmap(NULL, file_size, PROT_READ, MAP_PRIVATE, file_fd, 0);
	ASSERT_NE(MAP_FAILED, file_mem);
	EXPECT_EQ(0, memcmp(file_mem, zeros, file_size))
		TH_LOG("guest write modified the backing file");
	EXPECT_EQ(0, munmap(file_mem, file_size));
	EXPECT_EQ(0, close(file_fd));
	free(zeros);
}

/* Run a COW guest entry with DS based at @data_gpa. */
static void cow_run_guest_at(struct __test_metadata *_metadata, int vp_fd,
			     const unsigned char *entry, __u64 data_gpa)
{
	struct mshv_run_vp run;

	ASSERT_EQ(0, mshv_test_vp_setup(vp_fd, MSHV_TEST_START_CODE(entry),
					data_gpa));
	cow_run_guest(_metadata, vp_fd, entry, MSHV_TEST_IO_INTERCEPT, &run);
}

/*
 * Goal: a guest read fault on one page of a writable region must not
 * downgrade other, already-writable pages in the same fault-in block.
 * Preconditions: x86-64, 4 KiB host pages, movable regions, tracefs with
 * the mshv_handle_gpa_intercept event. A 16-page anonymous region at
 * gfn 2 lies in one fault-in block. A guest write to gfn 2 makes the
 * region writable; gfn 3 is then dropped and read back by the guest.
 * Postconditions: the read of gfn 3 returns zero; a second guest write
 * to gfn 2 raises no write GPA intercept; a write to the read-faulted
 * zero page at gfn 3 does raise one; both writes are visible to the host.
 */
TEST_F(mshv_memory_trace, guest_memory_read_fault_keeps_writable)
{
	const size_t code_size = mshv_guest_code_end - mshv_guest_code_start;
	const __u64 base_gfn = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE;
	struct mshv_user_mem_region mem = {
		.size = 16 * MSHV_HV_PAGE_SIZE,
		.guest_pfn = base_gfn,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	struct mshv_user_mem_region code_mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_CODE_GPA / MSHV_HV_PAGE_SIZE,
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
	__u8 *guest_mem, *guest_code;
	int partition_fd, vp_fd;
	__u32 value;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return, "COW guest requires 4 KiB host pages");

	guest_mem = mmap(NULL, mem.size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_mem);
	/* Keep 4 KiB host pages so one page can be dropped alone. */
	ASSERT_EQ(0, madvise(guest_mem, mem.size, MADV_NOHUGEPAGE));

	partition_fd = create_initialized_partition(self->fd,
						    1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	guest_code = mmap(NULL, code_mem.size, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, guest_code);
	ASSERT_LE(code_size, code_mem.size);
	memcpy(guest_code, mshv_guest_code_start, code_size);
	code_mem.userspace_addr = (uintptr_t)guest_code;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &code_mem));
	mem.userspace_addr = (uintptr_t)guest_mem;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_INSTALL_INTERCEPT, &intercept))
		TH_LOG("installing COW I/O intercept failed: %s",
		       strerror(errno));
	vp_fd = ioctl(partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0);

	/* With DS based at 0 the COW guest accesses gfn 2, else gfn 3. */
	cow_run_guest_at(_metadata, vp_fd, mshv_guest_cow_write, 0);
	memcpy(&value, guest_mem, sizeof(value));
	ASSERT_EQ(MSHV_TEST_COW_VALUE, value);

	ASSERT_EQ(0, madvise(guest_mem + MSHV_HV_PAGE_SIZE,
			     MSHV_HV_PAGE_SIZE, MADV_DONTNEED));
	ASSERT_EQ(0, mshv_test_gpa_trace_clear(&self->trace));
	ASSERT_EQ(0, mshv_test_vp_setup(vp_fd,
			MSHV_TEST_START_CODE(mshv_guest_cow_start),
			MSHV_HV_PAGE_SIZE));
	cow_expect_guest_value(_metadata, vp_fd, 0);
	ASSERT_LE(1, mshv_test_gpa_trace_count(&self->trace, base_gfn + 1, 'R'))
		TH_LOG("reading dropped gfn %#llx raised no read intercept",
		       (unsigned long long)base_gfn + 1);

	ASSERT_EQ(0, mshv_test_gpa_trace_clear(&self->trace));
	cow_run_guest_at(_metadata, vp_fd, mshv_guest_cow_write, 0);
	EXPECT_EQ(0, mshv_test_gpa_trace_count(&self->trace, base_gfn, 'W'))
		TH_LOG("read fault on gfn %#llx made gfn %#llx read-only",
		       (unsigned long long)base_gfn + 1,
		       (unsigned long long)base_gfn);

	/* The read-faulted zero page must still take a write fault. */
	ASSERT_EQ(0, mshv_test_gpa_trace_clear(&self->trace));
	cow_run_guest_at(_metadata, vp_fd, mshv_guest_cow_write,
			 MSHV_HV_PAGE_SIZE);
	EXPECT_LE(1, mshv_test_gpa_trace_count(&self->trace, base_gfn + 1, 'W'))
		TH_LOG("writing zero-page gfn %#llx raised no write intercept",
		       (unsigned long long)base_gfn + 1);
	memcpy(&value, guest_mem + MSHV_HV_PAGE_SIZE, sizeof(value));
	EXPECT_EQ(MSHV_TEST_COW_VALUE, value);

	mem.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	EXPECT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &mem));
	EXPECT_EQ(0, close(vp_fd));
	EXPECT_EQ(0, close(partition_fd));
	EXPECT_EQ(0, munmap(guest_code, code_mem.size));
	EXPECT_EQ(0, munmap(guest_mem, mem.size));
}
#else
TEST_F(mshv_memory, guest_memory_file_backed_cow)
{
	SKIP(return, "COW guest currently requires x86-64");
}

TEST_F(mshv_memory, guest_memory_file_backed_cow_two_mappings)
{
	SKIP(return, "COW guest currently requires x86-64");
}

TEST_F(mshv_memory_trace, guest_memory_read_fault_keeps_writable)
{
	SKIP(return, "COW guest currently requires x86-64");
}
#endif

TEST_F(mshv_memory, guest_memory_file_backed_cow_host)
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

	file_fd = create_cow_file(sizeof(zeros));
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

TEST_F(mshv_memory, guest_memory_file_backed_readonly)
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

TEST_F(mshv_memory, guest_memory_aliases)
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

TEST_F(mshv_memory, guest_memory_boundaries)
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

FIXTURE(mshv_msi)
{
	int fd;
	int partition_fd;
};

FIXTURE_SETUP(mshv_msi)
{
	self->fd = -1;
	self->partition_fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;

	self->partition_fd = create_partition(self->fd, 0);
	ASSERT_GE(self->partition_fd, 0)
		TH_LOG("MSHV_CREATE_PARTITION failed: %s", strerror(errno));
}

FIXTURE_TEARDOWN(mshv_msi)
{
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->fd >= 0)
		close(self->fd);
}

TEST_F(mshv_msi, msi_routing)
{
	struct mshv_test_irq_table routing = {};

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.nr = UINT32_MAX;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing = (struct mshv_test_irq_table) {
		.nr = 1,
		.entries[0] = {
			.gsi = 1,
			.address_lo = 0xfee00000,
			.data = 0x40,
		},
	};
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, &routing));

	routing.entries[0].address_hi = 1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);
	routing.entries[0].address_hi = 0;

	routing.entries[0].gsi = UINT32_MAX;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);
	routing.entries[0].gsi = 1;

	routing.nr = 2;
	routing.entries[1] = routing.entries[0];
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing.entries[0].gsi = 0;
	routing.entries[1] = routing.entries[0];
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   &routing, EINVAL);

	routing.nr = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, &routing));
}

TEST_F(mshv_msi, msi_routing_boundaries)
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

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, &routing));
	routing.nr = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, &routing));
}

TEST_F(mshv_msi, msi_routing_maximum)
{
	const __u32 route_count = MSHV_TEST_MAX_GSI + 1;
	struct mshv_user_irq_table *routing;
	size_t routing_size;
	__u32 i;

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

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, routing));
	routing->nr = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_SET_MSI_ROUTING, routing));

	free(routing);
}

TEST_F(mshv_msi, msi_routing_entries_fault)
{
	struct mshv_user_irq_table *routing;
	void *mapping;
	long page_size;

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
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_SET_MSI_ROUTING,
			   routing, EFAULT);

	EXPECT_EQ(0, munmap(mapping, 2 * page_size));
}

FIXTURE(mshv_irqfd) {
	int fd;
#if defined(__x86_64__)
	struct mshv_interrupt_guest guest;
#endif
};

FIXTURE_SETUP(mshv_irqfd)
{
	self->fd = -1;
#if defined(__x86_64__)
	interrupt_guest_reset(&self->guest);
#endif
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv_irqfd)
{
#if defined(__x86_64__)
	interrupt_guest_destroy(_metadata, &self->guest);
#endif
	if (self->fd >= 0)
		close(self->fd);
}

#if defined(__x86_64__)

/*
 * With an interrupt-ready x86 VP and an assigned fixed-edge physical MSI
 * route, an eventfd write must reach the expected handler exactly once and
 * produce the expected I/O exit. Routing and IRQFD requests stay unchanged.
 */
TEST_F_TIMEOUT(mshv_irqfd, irqfd_delivery, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = MSHV_TEST_IRQFD_GSI,
			.address_lo = MSHV_TEST_MSI_ADDRESS_BASE,
			.data = MSHV_TEST_INTERRUPT_VECTOR,
		},
	};
	struct mshv_test_irq_table original_routing;
	struct mshv_user_irqfd irqfd = { .gsi = MSHV_TEST_IRQFD_GSI };
	struct mshv_user_irqfd original_irqfd;
	__u64 value = 1;

	if (!interrupt_guest_setup(_metadata, guest, self->fd))
		return;
	routing.entries[0].address_lo |= guest->apic_id << MSHV_TEST_MSI_DEST_SHIFT;
	original_routing = routing;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_SET_MSI_ROUTING, &routing))
		TH_LOG("installing IRQFD route to APIC %#x: %s",
		       guest->apic_id, strerror(errno));
	EXPECT_EQ(0, memcmp(&original_routing, &routing, sizeof(routing)));
	guest->event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(guest->event_fd, 0);
	/* Assign the eventfd to the IRQFD structure */
	irqfd.fd = guest->event_fd;
	original_irqfd = irqfd;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_IRQFD, &irqfd))
		TH_LOG("assigning interrupt IRQFD: %s", strerror(errno));
	guest->irqfd_assigned = true;
	EXPECT_EQ(0, memcmp(&original_irqfd, &irqfd, sizeof(irqfd)));

	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	/* Signal the eventfd to trigger the interrupt */
	ASSERT_EQ((ssize_t)sizeof(value), write(guest->event_fd, &value, sizeof(value)))
		TH_LOG("signaling interrupt IRQFD: %s", strerror(errno));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
	errno = 0;
	EXPECT_EQ((ssize_t)-1, read(guest->event_fd, &value, sizeof(value)));
	EXPECT_EQ(EAGAIN, errno);
}

/*
 * With a valid MSI route and a running interrupt-ready x86 VP, assigning an
 * eventfd whose initial count is one must deliver the expected interrupt
 * without another write. The guest must report one handler and the I/O exit.
 */
TEST_F_TIMEOUT(mshv_irqfd, irqfd_pending_delivery, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = MSHV_TEST_IRQFD_GSI,
			.address_lo = MSHV_TEST_MSI_ADDRESS_BASE,
			.data = MSHV_TEST_INTERRUPT_VECTOR,
		},
	};
	struct mshv_test_irq_table original_routing;
	struct mshv_user_irqfd irqfd = { .gsi = MSHV_TEST_IRQFD_GSI };
	struct mshv_user_irqfd original_irqfd;

	if (!interrupt_guest_setup(_metadata, guest, self->fd))
		return;
	routing.entries[0].address_lo |= guest->apic_id << MSHV_TEST_MSI_DEST_SHIFT;
	original_routing = routing;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_SET_MSI_ROUTING, &routing))
		TH_LOG("installing pending IRQFD route to APIC %#x: %s",
		       guest->apic_id, strerror(errno));
	EXPECT_EQ(0, memcmp(&original_routing, &routing, sizeof(routing)));
	guest->event_fd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(guest->event_fd, 0);
	irqfd.fd = guest->event_fd;
	original_irqfd = irqfd;
	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_IRQFD, &irqfd))
		TH_LOG("assigning pre-signaled IRQFD: %s", strerror(errno));
	guest->irqfd_assigned = true;
	EXPECT_EQ(0, memcmp(&original_irqfd, &irqfd, sizeof(irqfd)));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
}

/*
 * With an IRQFD already assigned to an alternate vector, replacing its MSI
 * route before signaling must deliver the new vector to the running x86 VP.
 * The old vector reaches the unexpected handler, so stale routing must fail.
 */
TEST_F_TIMEOUT(mshv_irqfd, irqfd_routing_update_delivery, 20)
{
	struct mshv_interrupt_guest *guest = &self->guest;
	struct mshv_test_irq_table routing = {
		.nr = 1,
		.entries[0] = {
			.gsi = MSHV_TEST_IRQFD_GSI,
			.address_lo = MSHV_TEST_MSI_ADDRESS_BASE,
			.data = MSHV_TEST_IRQFD_STALE_VECTOR,
		},
	};
	struct mshv_test_irq_table original_routing;
	struct mshv_user_irqfd irqfd = { .gsi = MSHV_TEST_IRQFD_GSI };
	struct mshv_user_irqfd original_irqfd;
	const __u64 value = 1;

	if (!interrupt_guest_setup(_metadata, guest, self->fd))
		return;
	routing.entries[0].address_lo |= guest->apic_id << MSHV_TEST_MSI_DEST_SHIFT;
	original_routing = routing;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_SET_MSI_ROUTING, &routing))
		TH_LOG("installing initial IRQFD route to APIC %#x: %s",
		       guest->apic_id, strerror(errno));
	EXPECT_EQ(0, memcmp(&original_routing, &routing, sizeof(routing)));
	guest->event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(guest->event_fd, 0);
	irqfd.fd = guest->event_fd;
	original_irqfd = irqfd;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_IRQFD, &irqfd))
		TH_LOG("assigning IRQFD before route replacement: %s", strerror(errno));
	guest->irqfd_assigned = true;
	EXPECT_EQ(0, memcmp(&original_irqfd, &irqfd, sizeof(irqfd)));

	ASSERT_EQ(0, mshv_test_vp_run_start(&guest->runner, &guest->vp));
	mshv_test_expect_loop_started(_metadata, &guest->runner);
	routing.entries[0].data = MSHV_TEST_INTERRUPT_VECTOR;
	original_routing = routing;
	ASSERT_EQ(0, ioctl(guest->vm.partition_fd, MSHV_SET_MSI_ROUTING, &routing))
		TH_LOG("replacing IRQFD route: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original_routing, &routing, sizeof(routing)));
	ASSERT_EQ((ssize_t)sizeof(value), write(guest->event_fd, &value, sizeof(value)))
		TH_LOG("signaling IRQFD after route replacement: %s", strerror(errno));
	mshv_test_expect_interrupt(_metadata, &guest->runner);
}

#endif

TEST_F(mshv_irqfd, irqfd_routing_updates)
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

TEST_F(mshv_irqfd, irqfd_gsi_boundaries)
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

TEST_F(mshv_irqfd, irqfd_signal_before_vp)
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

TEST_F(mshv_irqfd, irqfd_vp_creation_race)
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

TEST_F(mshv_irqfd, irqfd_routing_race)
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

TEST_F(mshv_irqfd, irqfd_resample)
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

TEST_F(mshv_irqfd, irqfd_shared_resampler)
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

TEST_F(mshv_irqfd, irqfd_signal)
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

TEST_F(mshv_irqfd, irqfd_pending_event)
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

TEST_F(mshv_irqfd, shared_irqfd_rejected)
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

TEST_F(mshv_irqfd, duplicated_irqfd_descriptor)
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

TEST_F(mshv_irqfd, irqfd_lifecycle)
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

FIXTURE(mshv_ioeventfd_config)
{
	int fd;
	int partition_fd;
	int event_fd;
};

FIXTURE_SETUP(mshv_ioeventfd_config)
{
	self->fd = -1;
	self->partition_fd = -1;
	self->event_fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;

	self->partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(self->partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	self->event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(self->event_fd, 0);
}

FIXTURE_TEARDOWN(mshv_ioeventfd_config)
{
	if (self->event_fd >= 0)
		EXPECT_EQ(0, close(self->event_fd));
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->fd >= 0)
		close(self->fd);
}

TEST_F(mshv_ioeventfd_config, ioeventfd_lifecycle)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x1000,
		.len = 4,
		.fd = -1,
	};
	int null_fd;

	ioeventfd.len = 3;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	ioeventfd.addr = UINT64_MAX;
	ioeventfd.len = 2;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	ioeventfd.addr = 0x1000;
	ioeventfd.len = 4;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EBADF);

	null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_GE(null_fd, 0);
	ioeventfd.fd = null_fd;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	EXPECT_EQ(0, close(null_fd));

	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_PIO;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EOPNOTSUPP);
	ioeventfd.flags = 0;

	ioeventfd.rsvd[0] = 1;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	ioeventfd.rsvd[0] = 0;

	ioeventfd.fd = self->event_fd;
	ioeventfd.datamatch = 0x1234;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd))
		TH_LOG("MSHV_IOEVENTFD assignment failed: %s",
		       strerror(errno));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.datamatch++;
	ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, ENOENT);

	ioeventfd.datamatch--;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, ENOENT);
}

TEST_F(mshv_ioeventfd_config, ioeventfd_any_length)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x3000,
		.len = 0,
	};

	ioeventfd.fd = self->event_fd;

	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);
	ioeventfd.flags = 0;

	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
}

TEST_F(mshv_ioeventfd_config, ioeventfd_natural_lengths)
{
	const __u32 lengths[] = { 1, 2, 4, 8 };
	struct mshv_user_ioeventfd ioeventfd = {
		.datamatch = 0x12,
		.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH,
	};
	size_t i;

	ioeventfd.fd = self->event_fd;

	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		ioeventfd.addr = 0x5000 + i * MSHV_HV_PAGE_SIZE;
		ioeventfd.len = lengths[i];
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd))
			TH_LOG("assigning IOEVENTFD length %u failed: %s",
			       lengths[i], strerror(errno));

		ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
		ioeventfd.flags &= ~(1U << MSHV_IOEVENTFD_BIT_DEASSIGN);
	}
}

TEST_F(mshv_ioeventfd_config, duplicated_ioeventfd_descriptor)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0x9000,
		.len = 4,
	};
	int event_dup;

	event_dup = fcntl(self->event_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(event_dup, 0);

	ioeventfd.fd = self->event_fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.fd = event_dup;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.flags = 0;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
	ioeventfd.fd = self->event_fd;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(event_dup));
}

TEST_F(mshv_ioeventfd_config, ioeventfd_zero_length_collision)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.addr = 0xa000,
		.len = 0,
	};
	int other_event_fd;

	other_event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(other_event_fd, 0);

	ioeventfd.fd = self->event_fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = other_event_fd;
	ioeventfd.len = 4;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.fd = self->event_fd;
	ioeventfd.len = 0;
	ioeventfd.flags = 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(other_event_fd));
}

/*
 * A zero-length IOEVENTFD matches every access size, so data matching cannot
 * apply to it, as in KVM. On an initialized partition, assigning one with
 * DATAMATCH fails with EINVAL and registers nothing: deassigning it fails
 * with ENOENT, and a sized data-match IOEVENTFD at the same address can still
 * be assigned and deassigned.
 */
TEST_F(mshv_ioeventfd_config, ioeventfd_zero_length_datamatch_rejected)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.datamatch = 1,
		.addr = 0xb000,
		.len = 0,
		.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH,
	};

	ioeventfd.fd = self->event_fd;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EINVAL);

	ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, ENOENT);

	ioeventfd.len = 4;
	ioeventfd.flags &= ~(1U << MSHV_IOEVENTFD_BIT_DEASSIGN);
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd))
		TH_LOG("assigning sized IOEVENTFD failed: %s", strerror(errno));
	ioeventfd.flags |= 1U << MSHV_IOEVENTFD_BIT_DEASSIGN;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));
}

TEST_F(mshv_ioeventfd_config, ioeventfd_collisions)
{
	struct mshv_user_ioeventfd ioeventfd = {
		.datamatch = 1,
		.addr = 0x2000,
		.len = 4,
		.flags = 1U << MSHV_IOEVENTFD_BIT_DATAMATCH,
	};
	int other_event_fd;

	other_event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	ASSERT_GE(other_event_fd, 0);

	ioeventfd.fd = self->event_fd;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = other_event_fd;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.datamatch = 2;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = self->event_fd;
	ioeventfd.flags = 0;
	expect_ioctl_errno(_metadata, self->partition_fd, MSHV_IOEVENTFD,
			   &ioeventfd, EEXIST);

	ioeventfd.fd = other_event_fd;
	ioeventfd.datamatch = 2;
	ioeventfd.flags = (1U << MSHV_IOEVENTFD_BIT_DATAMATCH) |
			  (1U << MSHV_IOEVENTFD_BIT_DEASSIGN);
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	ioeventfd.fd = self->event_fd;
	ioeventfd.datamatch = 1;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_IOEVENTFD, &ioeventfd));

	EXPECT_EQ(0, close(other_event_fd));
}

#if defined(__x86_64__)
#define MSHV_TEST_TRACKING_PAGES		3
#define MSHV_TEST_TRACKING_TIMEOUT_MS	2000

struct mshv_tracking_bitmap {
	__u8 before;
	__u8 bits;
	__u8 after;
};
#endif

FIXTURE(mshv_page_tracking)
{
	int fd;
#if defined(__x86_64__)
	struct mshv_test_vm vm;
	struct mshv_test_vp vp;
	struct mshv_test_runner runner;
	struct mshv_test_memory memory;
	struct mshv_tracking_bitmap bitmap;
#endif
};

FIXTURE_SETUP(mshv_page_tracking)
{
	self->fd = -1;
#if defined(__x86_64__)
	self->vm.partition_fd = -1;
	self->vm.code = MAP_FAILED;
	self->vp.fd = -1;
	self->vp.control = MAP_FAILED;
	self->memory.addr = MAP_FAILED;
	self->runner.vp = &self->vp;
#endif
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
}

FIXTURE_TEARDOWN(mshv_page_tracking)
{
#if defined(__x86_64__)
	_metadata->trigger = 0;
	if (mshv_test_loop_stop_and_join(&self->runner, MSHV_TEST_TRACKING_TIMEOUT_MS)) {
		TH_LOG("cannot join tracking RUN worker: %s", strerror(errno));
		_exit(KSFT_FAIL);
	}
	EXPECT_EQ(0, mshv_test_vp_destroy(&self->vp));
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->vm.partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	EXPECT_EQ(0, mshv_test_vm_destroy(&self->vm));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
#endif
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

TEST_F(mshv_page_tracking, gpap_access_bitmap)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = 1,
	};
	__u8 bitmap;
	void *fault_page;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd, NULL);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping tracking memory failed: %s", strerror(errno));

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

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_page_tracking, gpap_access_bitmap_multiple_pages)
{
	enum { PAGE_COUNT = 10 };
	struct mshv_test_memory memory = {
		.region = {
			.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	__u16 bitmap;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd, NULL);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping tracking memory failed: %s", strerror(errno));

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

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_page_tracking, gpap_access_bitmap_buffer_bounds)
{
	enum { PAGE_COUNT = 9 };
	struct {
		__u8 before;
		__u8 bitmap[2];
		__u8 after;
	} output = {
		.before = MSHV_TEST_POISON_BYTE,
		.bitmap = { 0, 0 },
		.after = MSHV_TEST_POISON_BYTE_ALT,
	};
	struct mshv_test_memory memory = {
		.region = {
			.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd, NULL);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));
	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping tracking memory failed: %s", strerror(errno));

	args.bitmap_ptr = (uintptr_t)output.bitmap;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	EXPECT_EQ((__u8)MSHV_TEST_POISON_BYTE, output.before);
	EXPECT_EQ((__u8)MSHV_TEST_POISON_BYTE_ALT, output.after);
	EXPECT_EQ((__u8)0xff, output.bitmap[0]);
	EXPECT_EQ((__u8)0x01, output.bitmap[1]);

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_page_tracking, gpap_access_bitmap_batches)
{
	enum { PAGE_COUNT = 4096 };
	struct mshv_test_memory memory = {
		.region = {
			.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
	};
	__u8 bitmap[PAGE_COUNT / 8] = {};
	int partition_fd;
	int gpap_ret;
	size_t i;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd, NULL);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));
	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping tracking memory failed: %s", strerror(errno));

	args.bitmap_ptr = (uintptr_t)bitmap;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));

	memset(bitmap, 0, sizeof(bitmap));
	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args));
	for (i = 0; i < ARRAY_SIZE(bitmap); i++)
		ASSERT_EQ((__u8)0xff, bitmap[i]);

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

TEST_F(mshv_page_tracking, gpap_access_bitmap_subrange)
{
	enum { PAGE_COUNT = 10 };
	struct mshv_test_memory memory = {
		.region = {
			.size = PAGE_COUNT * MSHV_HV_PAGE_SIZE,
			.guest_pfn = 100,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_SET,
		.page_count = PAGE_COUNT,
		.gpap_base = 100,
	};
	__u16 bitmap;
	int partition_fd;
	int gpap_ret;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	gpap_ret = enable_gpap_tracking(partition_fd, NULL);
	if (gpap_ret && gpap_tracking_unsupported(errno)) {
		gpap_ret = errno;
		close(partition_fd);
		SKIP(return, "GPA page access tracking unsupported: %s",
		     strerror(gpap_ret));
	}
	ASSERT_EQ(0, gpap_ret)
		TH_LOG("enabling GPA page access tracking failed: %s",
		       strerror(errno));

	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, false))
		TH_LOG("mapping tracking memory failed: %s", strerror(errno));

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

	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

#define MSHV_TEST_BITMAP_PAGES	4096

static void gpap_bitmap_update(struct __test_metadata *_metadata, int fd,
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

static void gpap_bitmap_expect(struct __test_metadata *_metadata, int fd,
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

/*
 * With ordinary page tracking and a mixed clean/accessed/dirty baseline,
 * repeated bitmap NOOP reads of both access types must preserve every page's
 * state. This does not require the range-tracking hypercall or configuration.
 */
TEST_F(mshv_page_tracking, gpap_access_bitmap_noop)
{
	const __u8 expected[] = { 0, 1, 3, 0 };
	struct mshv_test_memory memory = {
		.region = {
			.size = ARRAY_SIZE(expected) * MSHV_HV_PAGE_SIZE,
			.guest_pfn = 0x100,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	unsigned int pass;
	__u16 status;
	int partition_fd, ret, error;

	partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
	ret = enable_gpap_tracking(partition_fd, &status);
	error = errno;
	if (ret < 0 && gpap_tracking_status_unsupported(status)) {
		EXPECT_EQ(0, close(partition_fd));
		SKIP(return, "GPA page access tracking unsupported: status=%#x errno=%d",
		     status, error);
	}
	ASSERT_EQ(0, ret)
		TH_LOG("enabling GPA page access tracking: status=%#x errno=%d (%s)",
		       status, error, strerror(error));
	ASSERT_EQ(0, status);
	ASSERT_EQ(0, mshv_test_memory_map(partition_fd, &memory, true));
	gpap_bitmap_update(_metadata, partition_fd, memory.region.guest_pfn,
			   ARRAY_SIZE(expected), MSHV_GPAP_ACCESS_TYPE_ACCESSED,
			   MSHV_GPAP_ACCESS_OP_CLEAR);
	gpap_bitmap_update(_metadata, partition_fd, memory.region.guest_pfn + 1,
			   1, MSHV_GPAP_ACCESS_TYPE_ACCESSED, MSHV_GPAP_ACCESS_OP_SET);
	gpap_bitmap_update(_metadata, partition_fd, memory.region.guest_pfn + 2,
			   1, MSHV_GPAP_ACCESS_TYPE_DIRTY, MSHV_GPAP_ACCESS_OP_SET);
	for (pass = 0; pass < 3; pass++) {
		gpap_bitmap_expect(_metadata, partition_fd, memory.region.guest_pfn,
				   expected, ARRAY_SIZE(expected));
	}
	memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
	ASSERT_EQ(0, ioctl(partition_fd, MSHV_SET_GUEST_MEMORY, &memory.region));
	EXPECT_EQ(0, munmap(memory.addr, memory.region.size));
	EXPECT_EQ(0, close(partition_fd));
}

#if defined(__x86_64__)

/* Run the guest code that performs memory accesses for tracking tests. */
static void tracking_run_guest(struct __test_metadata *_metadata,
				      struct mshv_test_runner *runner,
				      const unsigned char *entry)
{
	const size_t rip = MSHV_TEST_CODE_OFFSET(entry);
	__u32 message_type;

	ASSERT_EQ(0, mshv_test_vp_set_entry(runner->vp->fd, MSHV_TEST_START_CODE(entry)));
	ASSERT_EQ(0, mshv_test_vp_run_start(runner, runner->vp));
	ASSERT_EQ(0, mshv_test_vp_run_wait_done(runner, MSHV_TEST_TRACKING_TIMEOUT_MS))
		TH_LOG("waiting for tracking guest at RIP %#zx: %s", rip, strerror(errno));
	ASSERT_EQ(0, mshv_test_loop_stop_and_join(runner, MSHV_TEST_TRACKING_TIMEOUT_MS));
	ASSERT_EQ(0, runner->result)
		TH_LOG("tracking RUN failed: %s", strerror(runner->error));
	memcpy(&message_type, runner->exit.msg_buf, sizeof(message_type));
	ASSERT_EQ(MSHV_TEST_IO_INTERCEPT, message_type) {
		TH_LOG("unexpected tracking guest exit at entry RIP %#zx", rip);
		mshv_test_log_exit(_metadata, &runner->exit);
	}
}

static void tracking_expect_guest_read(struct __test_metadata *_metadata,
					      struct mshv_test_runner *runner,
					      __u32 expected)
{
	struct hv_register_assoc reg = { .name = MSHV_TEST_REG_RAX };
	struct mshv_vp_registers args = { .count = 1, .regs = &reg };

	tracking_run_guest(_metadata, runner, mshv_guest_cow_start);
	ASSERT_EQ(0, ioctl(runner->vp->fd, MSHV_GET_VP_REGISTERS, &args));
	ASSERT_EQ(expected, (__u32)reg.value.reg64);
}

static void tracking_expect_memory(struct __test_metadata *_metadata,
					  const struct mshv_test_memory *memory,
					  __u32 first_word)
{
	__u8 expected[MSHV_TEST_TRACKING_PAGES * MSHV_HV_PAGE_SIZE];

	memset(expected, MSHV_TEST_POISON_BYTE, sizeof(expected));
	memcpy(expected, &first_word, sizeof(first_word));
	EXPECT_EQ(0, memcmp(expected, memory->addr, sizeof(expected)))
		TH_LOG("tracked RAM differs from first word %#x and remaining poison bytes",
		       first_word);
}

static void tracking_expect_bitmap(struct __test_metadata *_metadata,
					   const struct mshv_gpap_access_bitmap *original,
					   const struct mshv_gpap_access_bitmap *result,
					   const struct mshv_tracking_bitmap *bitmap,
					   __u8 expected)
{
	EXPECT_EQ(0, memcmp(original, result, sizeof(*original)));
	EXPECT_EQ(MSHV_TEST_POISON_BYTE, bitmap->before);
	EXPECT_EQ(MSHV_TEST_POISON_BYTE, bitmap->after);
	EXPECT_EQ(expected, bitmap->bits)
		TH_LOG("access type %u op %u: target, neighbors or unused bits differ",
		       original->access_type, original->access_op);
}

static bool tracking_setup_guest(struct __test_metadata *_metadata,
				 FIXTURE_DATA(mshv_page_tracking) *self)
{
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_ACCESSED,
		.access_op = MSHV_GPAP_ACCESS_OP_CLEAR,
		.page_count = MSHV_TEST_TRACKING_PAGES,
		.gpap_base = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.bitmap_ptr = (uintptr_t)&self->bitmap.bits,
	};
	struct mshv_gpap_access_bitmap original = args;
	__u16 status;
	__u8 type;
	int ret, error;

	if (sysconf(_SC_PAGESIZE) != MSHV_HV_PAGE_SIZE)
		SKIP(return false, "Tracking guest requires 4 KiB host pages");
	memset(&self->bitmap, MSHV_TEST_POISON_BYTE, sizeof(self->bitmap));
	ASSERT_EQ(0, mshv_test_vm_init(&self->vm, self->fd));
	ret = enable_gpap_tracking(self->vm.partition_fd, &status);
	error = errno;
	if (ret < 0 && gpap_tracking_status_unsupported(status))
		SKIP(return false, "GPA page access tracking unsupported: status=%#x errno=%d",
		     status, error);
	ASSERT_EQ(0, ret)
		TH_LOG("enabling GPA page access tracking: status=%#x errno=%d (%s)",
		       status, error, strerror(error));
	ASSERT_EQ(0, status);
	ASSERT_EQ(0, mshv_test_vm_load_code(&self->vm));
	ASSERT_EQ(0, mshv_test_vm_install_io_intercept(&self->vm));
	self->memory.region = (struct mshv_user_mem_region) {
		.size = MSHV_TEST_TRACKING_PAGES * MSHV_HV_PAGE_SIZE,
		.guest_pfn = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
	};
	ASSERT_EQ(0, mshv_test_memory_map(self->vm.partition_fd, &self->memory, true));
	/* DS must be zero; keep runner control below code and the tracked data. */
	ASSERT_EQ(0, mshv_test_vp_init(&self->vp, &self->vm, 0,
				      MSHV_TEST_START_CODE(mshv_guest_cow_start), 0));

	/* Warm read/write mappings before establishing the migration baseline. */
	tracking_run_guest(_metadata, &self->runner, mshv_guest_cow_start);
	tracking_run_guest(_metadata, &self->runner, mshv_guest_cow_write);
	memset(self->memory.addr, MSHV_TEST_POISON_BYTE, self->memory.region.size);
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
		TH_LOG("clearing tracking baseline: %s", strerror(errno));
	EXPECT_EQ(0, memcmp(&original, &args, sizeof(args)));
	EXPECT_EQ(MSHV_TEST_POISON_BYTE, self->bitmap.before);
	EXPECT_EQ(MSHV_TEST_POISON_BYTE, self->bitmap.after);

	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
	     type++) {
		args.access_type = type;
		original = args;
		self->bitmap.bits = MSHV_TEST_POISON_BYTE;
		ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
			TH_LOG("querying baseline access type %u: %s", type, strerror(errno));
		tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 0);
	}
	return true;
}

/*
 * Live Migration: reading a page while RAM is copied must not add it to the
 * dirty resend set. With tracking enabled and a warmed, clear baseline, a
 * guest read sets only accessed. Repeated NOOP queries preserve that state;
 * both neighboring pages remain untracked and all memory stays unchanged.
 */
TEST_F_TIMEOUT(mshv_page_tracking, gpap_guest_read, 20)
{
	const __u8 expected[] = {
		[MSHV_GPAP_ACCESS_TYPE_ACCESSED] = 1,
		[MSHV_GPAP_ACCESS_TYPE_DIRTY] = 0,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_op = MSHV_GPAP_ACCESS_OP_NOOP,
		.page_count = MSHV_TEST_TRACKING_PAGES,
		.gpap_base = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.bitmap_ptr = (uintptr_t)&self->bitmap.bits,
	};
	unsigned int pass;
	__u8 type;

	if (!tracking_setup_guest(_metadata, self))
		return;
	tracking_expect_guest_read(_metadata, &self->runner, MSHV_TEST_POISON_U32);
	tracking_expect_memory(_metadata, &self->memory, MSHV_TEST_POISON_U32);
	for (pass = 0; pass < 2; pass++) {
		for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
		     type++) {
			struct mshv_gpap_access_bitmap original;

			args.access_type = type;
			original = args;
			self->bitmap.bits = MSHV_TEST_POISON_BYTE;
			ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP,
					   &args))
				TH_LOG("querying access type %u: %s", type, strerror(errno));
			tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap,
					       expected[type]);
		}
	}
	tracking_expect_memory(_metadata, &self->memory, MSHV_TEST_POISON_U32);
}

/*
 * Live Migration: a store during RAM copying must mark its page for recopy.
 * With tracking enabled and a warmed, clear baseline, the guest changes only
 * the target word and sets accessed and dirty only on that page. Repeated
 * NOOP queries preserve both bits; neighboring pages remain clean and intact.
 */
TEST_F_TIMEOUT(mshv_page_tracking, gpap_guest_write, 20)
{
	const __u32 value = MSHV_TEST_COW_VALUE;
	struct mshv_gpap_access_bitmap args = {
		.access_op = MSHV_GPAP_ACCESS_OP_NOOP,
		.page_count = MSHV_TEST_TRACKING_PAGES,
		.gpap_base = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.bitmap_ptr = (uintptr_t)&self->bitmap.bits,
	};
	unsigned int pass;
	__u8 type;

	if (!tracking_setup_guest(_metadata, self))
		return;
	tracking_run_guest(_metadata, &self->runner, mshv_guest_cow_write);
	tracking_expect_memory(_metadata, &self->memory, value);
	for (pass = 0; pass < 2; pass++) {
		for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
		     type++) {
			struct mshv_gpap_access_bitmap original;

			args.access_type = type;
			original = args;
			self->bitmap.bits = MSHV_TEST_POISON_BYTE;
			ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP,
					   &args))
				TH_LOG("querying access type %u: %s", type, strerror(errno));
			tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 1);
		}
	}
	tracking_expect_memory(_metadata, &self->memory, value);
}

/*
 * Live Migration: clearing access state between observation rounds must rearm
 * detection without making a read-only page dirty. Starting from a warmed,
 * clear baseline, CLEAR returns the guest-established accessed bit and leaves
 * both bits clear. A second read on the same VP and mappings sets only accessed
 * again; neighboring pages and all memory remain unchanged throughout.
 */
TEST_F_TIMEOUT(mshv_page_tracking, gpap_guest_read_after_clear, 20)
{
	const __u8 expected[] = {
		[MSHV_GPAP_ACCESS_TYPE_ACCESSED] = 1,
		[MSHV_GPAP_ACCESS_TYPE_DIRTY] = 0,
	};
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_ACCESSED,
		.access_op = MSHV_GPAP_ACCESS_OP_CLEAR,
		.page_count = MSHV_TEST_TRACKING_PAGES,
		.gpap_base = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.bitmap_ptr = (uintptr_t)&self->bitmap.bits,
	};
	struct mshv_gpap_access_bitmap original = args;
	unsigned int pass;
	__u8 type;

	if (!tracking_setup_guest(_metadata, self))
		return;
	tracking_expect_guest_read(_metadata, &self->runner, MSHV_TEST_POISON_U32);
	tracking_expect_memory(_metadata, &self->memory, MSHV_TEST_POISON_U32);
	self->bitmap.bits = MSHV_TEST_POISON_BYTE;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
		TH_LOG("clearing accessed after guest read: %s", strerror(errno));
	tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 1);

	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
	     type++) {
		args.access_type = type;
		original = args;
		self->bitmap.bits = MSHV_TEST_POISON_BYTE;
		ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
			TH_LOG("querying cleared access type %u: %s", type, strerror(errno));
		tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 0);
	}

	tracking_expect_guest_read(_metadata, &self->runner, MSHV_TEST_POISON_U32);
	tracking_expect_memory(_metadata, &self->memory, MSHV_TEST_POISON_U32);
	for (pass = 0; pass < 2; pass++) {
		for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
		     type++) {
			args.access_type = type;
			original = args;
			self->bitmap.bits = MSHV_TEST_POISON_BYTE;
			ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP,
					   &args))
				TH_LOG("querying access type %u: %s", type, strerror(errno));
			tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap,
					       expected[type]);
		}
	}
	tracking_expect_memory(_metadata, &self->memory, MSHV_TEST_POISON_U32);
}

/*
 * Live Migration: each precopy round must detect new stores, even when they
 * write the existing value. With tracking enabled and a warmed, clear baseline,
 * the first store dirties the target. CLEAR returns dirty and preserves accessed;
 * the identical store on the same VP and mappings sets dirty again. Repeated
 * NOOP queries preserve both bits and neighboring pages stay clean and intact.
 */
TEST_F_TIMEOUT(mshv_page_tracking, gpap_guest_write_after_clear, 20)
{
	const __u8 after_clear[] = {
		[MSHV_GPAP_ACCESS_TYPE_ACCESSED] = 1,
		[MSHV_GPAP_ACCESS_TYPE_DIRTY] = 0,
	};
	const __u32 value = MSHV_TEST_COW_VALUE;
	struct mshv_gpap_access_bitmap args = {
		.access_type = MSHV_GPAP_ACCESS_TYPE_DIRTY,
		.access_op = MSHV_GPAP_ACCESS_OP_CLEAR,
		.page_count = MSHV_TEST_TRACKING_PAGES,
		.gpap_base = MSHV_TEST_COW_GPA / MSHV_HV_PAGE_SIZE,
		.bitmap_ptr = (uintptr_t)&self->bitmap.bits,
	};
	struct mshv_gpap_access_bitmap original = args;
	unsigned int pass;
	__u8 type;

	if (!tracking_setup_guest(_metadata, self))
		return;
	tracking_run_guest(_metadata, &self->runner, mshv_guest_cow_write);
	tracking_expect_memory(_metadata, &self->memory, value);
	self->bitmap.bits = MSHV_TEST_POISON_BYTE;
	ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
		TH_LOG("clearing dirty after guest write: %s", strerror(errno));
	tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 1);

	args.access_op = MSHV_GPAP_ACCESS_OP_NOOP;
	for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
	     type++) {
		args.access_type = type;
		original = args;
		self->bitmap.bits = MSHV_TEST_POISON_BYTE;
		ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP, &args))
			TH_LOG("querying cleared access type %u: %s", type, strerror(errno));
		tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap,
				       after_clear[type]);
	}

	tracking_run_guest(_metadata, &self->runner, mshv_guest_cow_write);
	tracking_expect_memory(_metadata, &self->memory, value);
	for (pass = 0; pass < 2; pass++) {
		for (type = MSHV_GPAP_ACCESS_TYPE_ACCESSED; type <= MSHV_GPAP_ACCESS_TYPE_DIRTY;
		     type++) {
			args.access_type = type;
			original = args;
			self->bitmap.bits = MSHV_TEST_POISON_BYTE;
			ASSERT_EQ(0, ioctl(self->vm.partition_fd, MSHV_GET_GPAP_ACCESS_BITMAP,
					   &args))
				TH_LOG("querying access type %u: %s", type, strerror(errno));
			tracking_expect_bitmap(_metadata, &original, &args, &self->bitmap, 1);
		}
	}
	tracking_expect_memory(_metadata, &self->memory, value);
}
#endif /* __x86_64__ */

#if defined(MSHV_GET_GPAP_RANGE_ACCESS)
#define MSHV_TEST_RANGE_SENTINEL	MSHV_TEST_POISON_BYTE
#define MSHV_TEST_RANGE_BASE	0x100
#define MSHV_TEST_RANGE_PAGES	(MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE + 1)

static void gpap_expect_completed(struct __test_metadata *_metadata,
					 __u64 status, unsigned int count)
{
	ASSERT_EQ(0U, mshv_test_hv_result(status))
		TH_LOG("range hypercall status=%#llx", (unsigned long long)status);
	ASSERT_EQ(count, mshv_test_hv_repcomp(status));
}

static bool gpap_range_prepare(struct __test_metadata *_metadata,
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

static void gpap_expect_invalid(struct __test_metadata *_metadata,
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

FIXTURE(mshv_range)
{
	int fd;
	int partition_fd;
	struct mshv_test_memory memory;
	__u8 *scratch;
	size_t page_size;
};

FIXTURE_SETUP(mshv_range)
{
	long page_size;

	self->fd = -1;
	self->partition_fd = -1;
	self->memory.addr = MAP_FAILED;
	self->scratch = MAP_FAILED;
	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;
	self->partition_fd = create_initialized_partition(self->fd, 0);
	ASSERT_GE(self->partition_fd, 0)
		TH_LOG("initializing range-query partition: %s", strerror(errno));
	page_size = sysconf(_SC_PAGESIZE);
	ASSERT_GT(page_size, 0);
	self->page_size = page_size;
	self->scratch = mmap(NULL, 2 * self->page_size, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(MAP_FAILED, self->scratch);
	ASSERT_EQ(0, mprotect(self->scratch + self->page_size,
			      self->page_size, PROT_NONE));
}

FIXTURE_TEARDOWN(mshv_range)
{
	/* ASSERT can enter teardown with its optional-handler trigger still set. */
	_metadata->trigger = 0;
	if (self->memory.registered) {
		self->memory.region.flags = 1U << MSHV_SET_MEM_BIT_UNMAP;
		EXPECT_EQ(0, ioctl(self->partition_fd, MSHV_SET_GUEST_MEMORY,
				   &self->memory.region));
	}
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->memory.addr != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->memory.addr, self->memory.region.size));
	if (self->scratch != MAP_FAILED)
		EXPECT_EQ(0, munmap(self->scratch, 2 * self->page_size));
	if (self->fd >= 0)
		EXPECT_EQ(0, close(self->fd));
}

/*
 * With an initialized partition and no tracking prerequisite, malformed
 * fields must return EINVAL without changing the request or output buffer.
 * The partition must remain usable after every rejected request.
 */
TEST_F(mshv_range, range_access_invalid_args)
{
	__u8 output[8];
	const struct mshv_gpap_range_access_states valid = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
		.range_count = 1,
		.output_buffer = (uintptr_t)output,
		.hvcall_status = UINT64_MAX,
	};
	struct mshv_gpap_range_access_states args;
	size_t i;

	memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
	for (i = 0; i < 5 + sizeof(args.rsvd); i++) {
		args = valid;
		switch (i) {
		case 0:
			args.flags = 1U << 4;
			break;
		case 1:
			args.range_size = MSHV_GPAP_ACCESS_RANGE_COUNT;
			break;
		case 2:
			args.range_size = UINT8_MAX;
			break;
		case 3:
			args.range_count = 0;
			break;
		case 4:
			args.output_buffer = 0;
			break;
		default:
			args.rsvd[i - 5] = 1;
			break;
		}
		gpap_expect_invalid(_metadata, self->partition_fd, &args,
				    output, sizeof(output));
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, 0));
	}
}

/*
 * With tracking disabled, conflicting 4 KiB flags and unsupported larger-range
 * flag combinations must be rejected before reaching the hypervisor, leaving
 * request fields and output sentinels intact.
 */
TEST_F(mshv_range, range_access_invalid_flags)
{
	const __u8 invalid_4k[] = { 3, 7, 11, 12, 13, 14, 15 };
	const __u8 invalid_large[] = { 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
	__u8 output[8];
	struct mshv_gpap_range_access_states args = {
		.range_count = 1,
		.output_buffer = (uintptr_t)output,
		.hvcall_status = UINT64_MAX,
	};
	unsigned int range;
	size_t i;

	memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
	for (range = MSHV_GPAP_ACCESS_RANGE_4K;
	     range < MSHV_GPAP_ACCESS_RANGE_COUNT; range++) {
		const __u8 *flags = range ? invalid_large : invalid_4k;
		size_t count = range ? ARRAY_SIZE(invalid_large) : ARRAY_SIZE(invalid_4k);

		for (i = 0; i < count; i++) {
			args.range_size = range;
			args.flags = flags[i];
			gpap_expect_invalid(_metadata, self->partition_fd, &args,
					    output, sizeof(output));
		}
	}
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, 0));
}

/*
 * Without requiring tracking support, misaligned base PFNs and overflowing
 * range sequences must return EINVAL for every applicable range size.
 * Rejection must not modify either userspace buffer or poison the partition.
 */
TEST_F(mshv_range, range_access_invalid_ranges)
{
	__u8 output[8];
	struct mshv_gpap_range_access_states args = {
		.output_buffer = (uintptr_t)output,
		.hvcall_status = UINT64_MAX,
	};
	__u64 range_pages;
	unsigned int range;

	memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
	for (range = MSHV_GPAP_ACCESS_RANGE_4K;
	     range < MSHV_GPAP_ACCESS_RANGE_COUNT; range++) {
		range_pages = 1ULL << (9 * range);
		args.range_size = range;
		if (range != MSHV_GPAP_ACCESS_RANGE_4K) {
			args.range_count = 1;
			args.gpap_base = 1;
			gpap_expect_invalid(_metadata, self->partition_fd, &args,
					    output, sizeof(output));
			args.gpap_base = range_pages - 1;
			gpap_expect_invalid(_metadata, self->partition_fd, &args,
					    output, sizeof(output));
			args.gpap_base = 0;
			args.range_count = UINT64_MAX;
			gpap_expect_invalid(_metadata, self->partition_fd, &args,
					    output, sizeof(output));
		}
		args.gpap_base = UINT64_MAX & ~(range_pages - 1);
		args.range_count = 2;
		gpap_expect_invalid(_metadata, self->partition_fd, &args,
				    output, sizeof(output));
	}
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, 0));
}

/*
 * An initialized partition must reject unreadable or partially readable
 * argument structures with EFAULT, without requiring tracking support.
 * A subsequent initialize operation must still succeed.
 */
TEST_F(mshv_range, range_access_input_fault)
{
	void *guard = self->scratch + self->page_size;
	void *partial = self->scratch + self->page_size - 8;

	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, NULL, EFAULT);
	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, guard, EFAULT);
	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, partial, EFAULT);
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_INITIALIZE_PARTITION, 0));
}

/*
 * With range tracking and ten mapped 4 KiB pages, seed known states through
 * the bitmap ioctl and query a nonzero subrange twice. Both queries must
 * return the expected states and completion count without changing state
 * or writing outside the output range.
 */
TEST_F(mshv_range, range_access_query_4k)
{
	const __u8 expected[] = { 0, 0, 1, 1, 0, 3, 3, 0, 0, 0 };
	__u8 output[10];
	struct mshv_gpap_range_access_states args = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
		.range_count = 8,
		.gpap_base = MSHV_TEST_RANGE_BASE + 1,
		.output_buffer = (uintptr_t)&output[1],
	};
	unsigned int pass;
	size_t i;

	if (!gpap_range_prepare(_metadata, self->partition_fd,
				&self->memory, ARRAY_SIZE(expected)))
		SKIP(return, "GPA range access tracking unsupported");
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   ARRAY_SIZE(expected), MSHV_GPAP_ACCESS_TYPE_ACCESSED,
			   MSHV_GPAP_ACCESS_OP_CLEAR);
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE + 2,
			   2, MSHV_GPAP_ACCESS_TYPE_ACCESSED, MSHV_GPAP_ACCESS_OP_SET);
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE + 5,
			   2, MSHV_GPAP_ACCESS_TYPE_DIRTY, MSHV_GPAP_ACCESS_OP_SET);
	gpap_bitmap_expect(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   expected, ARRAY_SIZE(expected));
	for (pass = 0; pass < 2; pass++) {
		memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
		args.hvcall_status = UINT64_MAX;
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_GET_GPAP_RANGE_ACCESS, &args));
		gpap_expect_completed(_metadata, args.hvcall_status, 8);
		EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
		EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[9]);
		for (i = 1; i < 9; i++) {
			EXPECT_EQ(expected[i], output[i] & 3)
				TH_LOG("query %u PFN %#llx raw state %#x", pass,
				       (unsigned long long)(args.gpap_base + i - 1),
				       output[i]);
		}
	}
	gpap_bitmap_expect(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   expected, ARRAY_SIZE(expected));
}

/*
 * With tracking enabled and known clean pages, SET/CLEAR updates must affect
 * only the selected 4 KiB subrange. No-op queries through both interfaces
 * must confirm each new state and preserve the untouched neighbors.
 */
TEST_F(mshv_range, range_access_update_4k)
{
	const struct {
		__u8 flags;
		__u8 state;
	} updates[] = {
		{ MSHV_GPAP_ACCESS_SET_ACCESSED, 1 },
		{ MSHV_GPAP_ACCESS_SET_ACCESSED | MSHV_GPAP_ACCESS_SET_DIRTY, 3 },
		{ MSHV_GPAP_ACCESS_CLEAR_DIRTY, 1 },
		{ MSHV_GPAP_ACCESS_CLEAR_ACCESSED | MSHV_GPAP_ACCESS_CLEAR_DIRTY, 0 },
	};
	__u8 expected[6] = {};
	__u8 output[8];
	struct mshv_gpap_range_access_states args = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
	};
	size_t i, j;
	unsigned int pass;

	if (!gpap_range_prepare(_metadata, self->partition_fd,
				&self->memory, ARRAY_SIZE(expected)))
		SKIP(return, "GPA range access tracking unsupported");
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   ARRAY_SIZE(expected), MSHV_GPAP_ACCESS_TYPE_ACCESSED,
			   MSHV_GPAP_ACCESS_OP_CLEAR);
	/* Dirty neighbors also detect updates incorrectly clearing the whole region. */
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   1, MSHV_GPAP_ACCESS_TYPE_DIRTY, MSHV_GPAP_ACCESS_OP_SET);
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE + 5,
			   1, MSHV_GPAP_ACCESS_TYPE_DIRTY, MSHV_GPAP_ACCESS_OP_SET);
	expected[0] = expected[5] = 3;
	for (i = 0; i < ARRAY_SIZE(updates); i++) {
		args.flags = updates[i].flags;
		args.gpap_base = MSHV_TEST_RANGE_BASE + 2;
		args.range_count = 2;
		args.output_buffer = (uintptr_t)&output[1];
		args.hvcall_status = UINT64_MAX;
		memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
		ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_GET_GPAP_RANGE_ACCESS, &args));
		gpap_expect_completed(_metadata, args.hvcall_status, 2);
		EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
		for (j = 3; j < sizeof(output); j++) {
			EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[j])
				TH_LOG("update %zu wrote beyond completion at byte %zu", i, j);
		}
		expected[2] = expected[3] = updates[i].state;
		args.flags = 0;
		args.gpap_base = MSHV_TEST_RANGE_BASE;
		args.range_count = ARRAY_SIZE(expected);
		for (pass = 0; pass < 2; pass++) {
			memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
			args.hvcall_status = UINT64_MAX;
			ASSERT_EQ(0, ioctl(self->partition_fd,
					   MSHV_GET_GPAP_RANGE_ACCESS, &args));
			gpap_expect_completed(_metadata, args.hvcall_status,
					      ARRAY_SIZE(expected));
			EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
			EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[7]);
			for (j = 0; j < ARRAY_SIZE(expected); j++) {
				EXPECT_EQ(expected[j], output[j + 1] & 3)
					TH_LOG("update %zu query %u PFN %#llx raw state %#x",
					       i, pass,
					       (unsigned long long)(args.gpap_base + j),
					       output[j + 1]);
			}
		}
		gpap_bitmap_expect(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
				   expected, ARRAY_SIZE(expected));
	}
}

/*
 * With 4096 tracked pages and distinct states around the batch boundary,
 * requests below, at, and above the 4095-entry limit must report exact progress.
 * Only completed bytes may change; continuation must return the final page.
 */
TEST_F(mshv_range, range_access_batch_limit)
{
	const unsigned int counts[] = {
		MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE - 1,
		MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE,
		MSHV_TEST_RANGE_PAGES,
	};
	__u8 output[MSHV_TEST_RANGE_PAGES + 2];
	__u8 expected[MSHV_TEST_RANGE_PAGES];
	struct mshv_gpap_range_access_states args = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
	};
	unsigned int count, completed, written;
	size_t i, j;

	if (!gpap_range_prepare(_metadata, self->partition_fd,
				&self->memory, MSHV_TEST_RANGE_PAGES))
		SKIP(return, "GPA range access tracking unsupported");
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   MSHV_TEST_RANGE_PAGES, MSHV_GPAP_ACCESS_TYPE_ACCESSED,
			   MSHV_GPAP_ACCESS_OP_CLEAR);
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   MSHV_TEST_RANGE_PAGES - 2, MSHV_GPAP_ACCESS_TYPE_DIRTY,
			   MSHV_GPAP_ACCESS_OP_SET);
	gpap_bitmap_update(_metadata, self->partition_fd,
			   MSHV_TEST_RANGE_BASE + MSHV_TEST_RANGE_PAGES - 2,
			   1, MSHV_GPAP_ACCESS_TYPE_ACCESSED, MSHV_GPAP_ACCESS_OP_SET);
	memset(expected, 3, sizeof(expected));
	expected[MSHV_TEST_RANGE_PAGES - 2] = 1;
	expected[MSHV_TEST_RANGE_PAGES - 1] = 0;
	for (i = 0; i < ARRAY_SIZE(counts); i++) {
		count = counts[i];
		completed = 0;
		memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
		while (completed < count) {
			args.range_count = count - completed;
			args.gpap_base = MSHV_TEST_RANGE_BASE + completed;
			args.output_buffer = (uintptr_t)&output[1 + completed];
			args.hvcall_status = UINT64_MAX;
			ASSERT_EQ(0, ioctl(self->partition_fd,
					   MSHV_GET_GPAP_RANGE_ACCESS, &args));
			written = count - completed;
			if (written > MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE)
				written = MSHV_GET_GPA_ACCESS_STATES_BATCH_SIZE;
			gpap_expect_completed(_metadata, args.hvcall_status, written);
			completed += mshv_test_hv_repcomp(args.hvcall_status);
			EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
			for (j = 0; j < completed; j++) {
				EXPECT_EQ(expected[j], output[j + 1] & 3)
					TH_LOG("request %u page %zu", count, j);
			}
			for (j = completed + 1; j < sizeof(output); j++) {
				EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[j])
					TH_LOG("write beyond completion at byte %zu", j);
			}
		}
	}
	gpap_bitmap_expect(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   expected, ARRAY_SIZE(expected));
}

/*
 * With four mapped, dirty pages, no-op queries into inaccessible or partly
 * accessible output buffers must fail with EFAULT. A read-only argument
 * structure must fail on status copyback even after state bytes are copied.
 * No rollback of partial copies is assumed; a valid query must still work.
 */
TEST_F(mshv_range, range_access_output_faults)
{
	const __u8 expected[] = { 3, 3, 3, 3 };
	__u8 output[6];
	struct mshv_gpap_range_access_states args = {
		.range_size = MSHV_GPAP_ACCESS_RANGE_4K,
		.range_count = ARRAY_SIZE(expected),
		.gpap_base = MSHV_TEST_RANGE_BASE,
		.hvcall_status = UINT64_MAX,
	};
	size_t i;

	if (!gpap_range_prepare(_metadata, self->partition_fd,
				&self->memory, ARRAY_SIZE(expected)))
		SKIP(return, "GPA range access tracking unsupported");
	gpap_bitmap_update(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   ARRAY_SIZE(expected), MSHV_GPAP_ACCESS_TYPE_DIRTY,
			   MSHV_GPAP_ACCESS_OP_SET);
	args.output_buffer = (uintptr_t)(self->scratch + self->page_size);
	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, &args, EFAULT);
	args.output_buffer -= 2;
	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, &args, EFAULT);

	args.output_buffer = (uintptr_t)&output[1];
	memcpy(self->scratch, &args, sizeof(args));
	memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
	ASSERT_EQ(0, mprotect(self->scratch, self->page_size, PROT_READ));
	expect_ioctl_errno(_metadata, self->partition_fd,
			   MSHV_GET_GPAP_RANGE_ACCESS, self->scratch, EFAULT);
	EXPECT_EQ(0, memcmp(self->scratch, &args, sizeof(args)));
	ASSERT_EQ(0, mprotect(self->scratch, self->page_size, PROT_READ | PROT_WRITE));
	EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
	EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[5]);
	for (i = 0; i < ARRAY_SIZE(expected); i++) {
		EXPECT_EQ(expected[i], output[i + 1] & 3)
			TH_LOG("page %zu after failed status copyback", i);
	}

	memset(output, MSHV_TEST_RANGE_SENTINEL, sizeof(output));
	args.hvcall_status = UINT64_MAX;
	ASSERT_EQ(0, ioctl(self->partition_fd, MSHV_GET_GPAP_RANGE_ACCESS, &args));
	gpap_expect_completed(_metadata, args.hvcall_status, ARRAY_SIZE(expected));
	EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[0]);
	EXPECT_EQ(MSHV_TEST_RANGE_SENTINEL, output[5]);
	for (i = 0; i < ARRAY_SIZE(expected); i++) {
		EXPECT_EQ(expected[i], output[i + 1] & 3)
			TH_LOG("page %zu after output faults", i);
	}
	gpap_bitmap_expect(_metadata, self->partition_fd, MSHV_TEST_RANGE_BASE,
			   expected, ARRAY_SIZE(expected));
}
#endif

FIXTURE(mshv_vp)
{
	int fd;
	int partition_fd;
};

FIXTURE_SETUP(mshv_vp)
{
	self->fd = -1;
	self->partition_fd = -1;

	if (!mshv_test_open_dev_mshv(_metadata, &self->fd, false))
		return;

	self->partition_fd = create_initialized_partition(self->fd,
							 1ULL << MSHV_PT_BIT_LAPIC);
	ASSERT_GE(self->partition_fd, 0)
		TH_LOG("partition initialization failed: %s", strerror(errno));
}

FIXTURE_TEARDOWN(mshv_vp)
{
	if (self->partition_fd >= 0)
		EXPECT_EQ(0, close(self->partition_fd));
	if (self->fd >= 0)
		close(self->fd);
}

TEST_F(mshv_vp, derived_fd_duplication)
{
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *state_page;
	int partition_dup;
	int vp_dup;
	int vp_fd;

	partition_dup = fcntl(self->partition_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(partition_dup, 0);

	vp_fd = ioctl(partition_dup, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));
	vp_dup = fcntl(vp_fd, F_DUPFD_CLOEXEC, 0);
	ASSERT_GE(vp_dup, 0);

	EXPECT_EQ(0, close(self->partition_fd));
	self->partition_fd = -1;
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

/*
 * With a LAPIC-enabled VP, two-page register and intercept-message mappings
 * must fail with EINVAL. A single-page register mapping must succeed, but
 * expanding it to two pages must fail.
 */
TEST_F(mshv_vp, vp_mmap_length)
{
	struct mshv_create_vp create_vp = {};
	long page_size;
	void *mapping;
	int vp_fd;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
}

TEST_F(mshv_vp, vp_ioctl_validation)
{
	struct mshv_create_vp create_vp = {};
	int vp_fd;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd, 0)
		TH_LOG("MSHV_CREATE_VP failed: %s", strerror(errno));

	expect_ioctl_errno(_metadata, vp_fd, MSHV_INVALID_IOCTL, NULL,
			   ENOTTY);

	EXPECT_EQ(0, close(vp_fd));
}

TEST_F(mshv_vp, vp_mapping_survives_fd_close)
{
	struct mshv_create_vp create_vp = {};
	long page_size;
	void *intercept_page;
	void *register_page;
	int vp_fd;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
	EXPECT_EQ(0, close(self->partition_fd));
	self->partition_fd = -1;

	ASSERT_EQ(0, mlock(intercept_page, MSHV_HV_PAGE_SIZE));
	ASSERT_EQ(0, mlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munlock(intercept_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(register_page, MSHV_HV_PAGE_SIZE));
	EXPECT_EQ(0, munmap(intercept_page, MSHV_HV_PAGE_SIZE));
}

TEST_F(mshv_vp, vp_state_faults)
{
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *fault_page;
	int vp_fd;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
}

TEST_F(mshv_vp, vp_state_partial_mapping)
{
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = 2 * MSHV_HV_PAGE_SIZE,
	};
	struct mshv_create_vp create_vp = {};
	void *state_pages;
	int vp_fd;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
}

TEST_F(mshv_vp, multiple_vps)
{
	struct mshv_create_vp create_vp = {};
	int vp_fd[2];

	vp_fd[0] = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd[0], 0)
		TH_LOG("creating VP 0 failed: %s", strerror(errno));
	create_vp.vp_index = 1;
	vp_fd[1] = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
	ASSERT_GE(vp_fd[1], 0)
		TH_LOG("creating VP 1 failed: %s", strerror(errno));

	expect_cloexec(_metadata, vp_fd[0]);
	expect_cloexec(_metadata, vp_fd[1]);
	EXPECT_NE(vp_fd[0], vp_fd[1]);

	EXPECT_EQ(0, close(vp_fd[1]));
	EXPECT_EQ(0, close(vp_fd[0]));
}

TEST_F(mshv_vp, vp_state_types)
{
	const __u8 state_types[] = {
		MSHV_VP_STATE_SIMP,
		MSHV_VP_STATE_SIEFP,
		MSHV_VP_STATE_SYNTHETIC_TIMERS,
	};
	struct mshv_get_set_vp_state state;
	struct mshv_create_vp create_vp = {};
	void *state_page;
	int vp_fd;
	size_t i;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
}

#if defined(__x86_64__)
TEST_F(mshv_vp, vp_xsave_state)
{
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_XSAVE,
	};
	struct mshv_create_vp create_vp = {};
	size_t buffer_size = MSHV_HV_PAGE_SIZE;
	void *state_buffer;
	int vp_fd;
	int ret;

	vp_fd = ioctl(self->partition_fd, MSHV_CREATE_VP, &create_vp);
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
}
#endif

TEST_HARNESS_MAIN