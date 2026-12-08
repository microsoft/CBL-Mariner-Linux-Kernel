// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2025, Microsoft Corporation.
 *
 * Memory region management for mshv_root module.
 *
 * Authors: Microsoft Linux virtualization team
 */

#include <linux/hmm.h>
#include <linux/hyperv.h>
#include <linux/kref.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#include <asm/mshyperv.h>

#include "mshv_root.h"

/* Process memory regions in chunks to avoid soft lockups and livelock */
#define MSHV_MAX_PAGES_BATCH (SZ_2M / PAGE_SIZE)

/* Hypervisor base pages per large page (2 MiB / 4 KiB) */
#define HV_PAGES_PER_LARGE_PAGE	(SZ_2M / HV_HYP_PAGE_SIZE)

#define MSHV_MAP_FAULT_IN_PAGES				PTRS_PER_PMD

typedef int (*gfn_handler_t)(struct mshv_mem_region *region,
			      u64 gfn, u64 count, u32 flags);

typedef int (*page_handler_t)(struct mshv_mem_region *region, u32 flags,
			      u64 page_offset, u64 page_count,
			      struct page **pages, bool huge_page);

/**
 * mshv_chunk_stride - Compute stride for mapping guest memory
 * @page      : The page to check for huge page backing
 * @gfn       : Guest frame number for the mapping
 * @page_count: Total number of pages in the mapping
 *
 * Determines the appropriate stride (in pages) for mapping guest memory.
 * Uses huge page stride if the backing page is huge and the guest mapping
 * is properly aligned; otherwise falls back to single page stride.
 *
 * Return: Stride in pages.
 */
static unsigned int mshv_chunk_stride(struct page *page, u64 gfn,
				      u64 page_count)
{
	unsigned int page_order = folio_order(page_folio(page));

	/*
	 * Use single page stride by default. For huge page stride, the
	 * folio order must be at least PMD_ORDER, the page's PFN must be
	 * 2M-aligned (so that a 2M-aligned tail page of a larger folio is
	 * acceptable), and both gfn and page_count must be 2M-aligned.
	 */
	if (page_order < PMD_ORDER ||
	    !IS_ALIGNED(page_to_pfn(page), PTRS_PER_PMD) ||
	    !IS_ALIGNED(gfn, PTRS_PER_PMD) ||
	    !IS_ALIGNED(page_count, PTRS_PER_PMD))
		return 1;

	/* Use 2M stride always i.e. process 1G folios as 2M chunks */
	return 1 << PMD_ORDER;
}

/**
 * mshv_region_process_chunk - Processes a contiguous chunk of memory pages
 *                             in a region.
 * @region     : Pointer to the memory region structure.
 * @flags      : Flags to pass to the handler.
 * @page_offset: Offset into the region's pages array to start processing.
 * @page_count : Number of pages to process.
 * @pages      : Pointer to the pages array starting at @page_offset.
 * @handler    : Callback function to handle the chunk.
 *
 * This function scans @pages, checking for contiguous present pages of the
 * same size (normal or huge). It invokes @handler for the chunk of
 * contiguous pages found. Returns the number of pages handled, or a
 * negative error code if the first page is not present or the handler fails.
 *
 * Note: The @handler callback must be able to handle both normal and huge
 * pages.
 *
 * Return: Number of pages handled, or negative error code.
 */
static long mshv_region_process_chunk(struct mshv_mem_region *region,
				      u32 flags,
				      u64 page_offset, u64 page_count,
				      struct page **pages,
				      page_handler_t handler)
{
	u64 gfn = region->start_gfn + page_offset;
	u64 count;
	struct page *page;
	unsigned int stride;
	int ret;

	page = pages[0];
	if (!page)
		return -EINVAL;

	stride = mshv_chunk_stride(page, gfn, page_count);

	/* Start at stride since the first stride is validated */
	for (count = stride; count < page_count; count += stride) {
		page = pages[count];

		/* Break if current page is not present */
		if (!page)
			break;

		/* Break if stride size changes */
		if (stride != mshv_chunk_stride(page, gfn + count,
						page_count - count))
			break;
	}

	ret = handler(region, flags, page_offset, count, pages, stride > 1);
	if (ret)
		return ret;

	return count;
}

/**
 * mshv_region_process_range - Processes a range of memory pages in a
 *                             region.
 * @region     : Pointer to the memory region structure.
 * @flags      : Flags to pass to the handler.
 * @page_offset: Offset into the region's pages array to start processing.
 * @page_count : Number of pages to process.
 * @pages      : Pointer to the pages array starting at @page_offset.
 * @handler    : Callback function to handle each chunk of contiguous
 *               pages.
 *
 * Iterates over the specified range of pages, skipping non-present pages.
 * For each contiguous chunk of present pages, invokes @handler via
 * mshv_region_process_chunk.
 *
 * Note: The @handler callback must be able to handle both normal and huge
 * pages.
 *
 * Returns 0 on success, or a negative error code on failure.
 */
static int mshv_region_process_range(struct mshv_mem_region *region,
				     u32 flags,
				     u64 page_offset, u64 page_count,
				     struct page **pages,
				     page_handler_t handler)
{
	long ret;

	if (page_offset + page_count > region->nr_pages)
		return -EINVAL;

	while (page_count) {
		/* Skip non-present pages */
		if (!*pages) {
			page_offset++;
			page_count--;
			pages++;
			continue;
		}

		ret = mshv_region_process_chunk(region, flags,
						page_offset,
						page_count,
						pages,
						handler);
		if (ret < 0)
			return ret;

		page_offset += ret;
		page_count -= ret;
		pages += ret;
	}

	return 0;
}

struct mshv_mem_region *mshv_region_create(u64 guest_pfn, u64 nr_pages,
					   u64 uaddr, u32 flags)
{
	struct mshv_mem_region *region;

	region = kzalloc(sizeof(*region), GFP_KERNEL);
	if (!region)
		return ERR_PTR(-ENOMEM);

	region->nr_pages = nr_pages;
	region->start_gfn = guest_pfn;
	region->start_uaddr = uaddr;
	region->hv_map_flags = HV_MAP_GPA_READABLE | HV_MAP_GPA_ADJUSTABLE;
	if (flags & BIT(MSHV_SET_MEM_BIT_WRITABLE))
		region->hv_map_flags |= HV_MAP_GPA_WRITABLE;
	if (flags & BIT(MSHV_SET_MEM_BIT_EXECUTABLE))
		region->hv_map_flags |= HV_MAP_GPA_EXECUTABLE;

	kref_init(&region->mreg_refcount);

	return region;
}

static int mshv_region_chunk_share(struct mshv_mem_region *region,
				   u32 flags,
				   u64 page_offset, u64 page_count,
				   struct page **pages,
				   bool huge_page)
{
	if (huge_page)
		flags |= HV_MODIFY_SPA_PAGE_HOST_ACCESS_LARGE_PAGE;

	return hv_call_modify_spa_host_access(region->partition->pt_id,
					      pages, page_count,
					      HV_MAP_GPA_READABLE |
					      HV_MAP_GPA_WRITABLE,
					      flags, true);
}

int mshv_region_share(struct mshv_mem_region *region)
{
	u32 flags = HV_MODIFY_SPA_PAGE_HOST_ACCESS_MAKE_SHARED;

	if (!region->mreg_pages)
		return 0;

	return mshv_region_process_range(region, flags,
					 0, region->nr_pages,
					 region->mreg_pages,
					 mshv_region_chunk_share);
}

static int mshv_region_chunk_unshare(struct mshv_mem_region *region,
				     u32 flags,
				     u64 page_offset, u64 page_count,
				     struct page **pages,
				     bool huge_page)
{
	if (huge_page)
		flags |= HV_MODIFY_SPA_PAGE_HOST_ACCESS_LARGE_PAGE;

	return hv_call_modify_spa_host_access(region->partition->pt_id,
					      pages, page_count, 0,
					      flags, false);
}

int mshv_region_unshare(struct mshv_mem_region *region)
{
	u32 flags = HV_MODIFY_SPA_PAGE_HOST_ACCESS_MAKE_EXCLUSIVE;

	if (region->mreg_type != MSHV_REGION_TYPE_MEM_PINNED)
		return -EINVAL;

	return mshv_region_process_range(region, flags,
					 0, region->nr_pages,
					 region->mreg_pages,
					 mshv_region_chunk_unshare);
}

static int mshv_region_chunk_remap(struct mshv_mem_region *region,
				   u32 flags,
				   u64 page_offset, u64 page_count,
				   struct page **pages,
				   bool huge_page)
{
	if (huge_page)
		flags |= HV_MAP_GPA_LARGE_PAGE;

	return hv_call_map_gpa_pages(region->partition->pt_id,
				     region->start_gfn + page_offset,
				     page_count, flags,
				     pages);
}

static int mshv_region_remap_pages(struct mshv_mem_region *region,
				   u32 map_flags,
				   u64 page_offset, u64 page_count,
				   struct page **pages)
{
	return mshv_region_process_range(region, map_flags,
					 page_offset, page_count,
					 pages,
					 mshv_region_chunk_remap);
}

int mshv_region_map(struct mshv_mem_region *region)
{
	u32 map_flags = region->hv_map_flags;

	region->mreg_unmapped = false;
	return mshv_region_remap_pages(region, map_flags,
				       0, region->nr_pages,
				       region->mreg_pages);
}

static void mshv_region_invalidate_pages(struct mshv_mem_region *region,
					 u64 page_offset, u64 page_count)
{
	if (region->mreg_type != MSHV_REGION_TYPE_MEM_PINNED ||
	    !region->mreg_pages)
		return;

	unpin_user_pages(region->mreg_pages + page_offset, page_count);

	memset(region->mreg_pages + page_offset, 0,
	       page_count * sizeof(struct page *));
}

void mshv_region_invalidate(struct mshv_mem_region *region)
{
	mshv_region_invalidate_pages(region, 0, region->nr_pages);
}

int mshv_region_pin(struct mshv_mem_region *region)
{
	u64 done_count, nr_pages;
	struct page **pages;
	__u64 userspace_addr;
	int ret;

	region->mreg_pages = vcalloc(region->nr_pages,
				     sizeof(*region->mreg_pages));
	if (!region->mreg_pages)
		return -ENOMEM;

	for (done_count = 0; done_count < region->nr_pages; done_count += ret) {
		pages = region->mreg_pages + done_count;
		userspace_addr = region->start_uaddr +
				 done_count * HV_HYP_PAGE_SIZE;
		nr_pages = min(region->nr_pages - done_count,
			       MSHV_PIN_PAGES_BATCH_SIZE);

		/*
		 * Pinning assuming 4k pages works for large pages too.
		 * All page structs within the large page are returned.
		 *
		 * Pin requests are batched because pin_user_pages_fast
		 * with the FOLL_LONGTERM flag does a large temporary
		 * allocation of contiguous memory.
		 */
		ret = pin_user_pages_fast(userspace_addr, nr_pages,
					  FOLL_WRITE | FOLL_LONGTERM,
					  pages);
		if (ret != nr_pages)
			goto release_pages;
	}

	return 0;

release_pages:
	if (ret > 0)
		done_count += ret;
	mshv_region_invalidate_pages(region, 0, done_count);
	return ret < 0 ? ret : -ENOMEM;
}

/*
 * Split a GFN range into head (unaligned), large-page-aligned middle,
 * and tail, invoking @fn for each non-empty piece. Ranges without a
 * large-page-aligned middle are processed in one call.
 */
static int mshv_region_for_each_gfn_chunk(struct mshv_mem_region *region,
					  u64 gfn, u64 nr_pages,
					  u32 base_flags, u32 large_flag,
					  gfn_handler_t fn)
{
	u64 head, aligned, tail;
	int ret;

	head = min(ALIGN(gfn, HV_PAGES_PER_LARGE_PAGE) - gfn, nr_pages);
	aligned = ALIGN_DOWN(nr_pages - head, HV_PAGES_PER_LARGE_PAGE);
	tail = nr_pages - head - aligned;

	if (!aligned)
		return nr_pages ? fn(region, gfn, nr_pages, base_flags) : 0;

	if (head) {
		ret = fn(region, gfn, head, base_flags);
		if (ret)
			return ret;
	}
	if (aligned) {
		ret = fn(region, gfn + head, aligned,
			 base_flags | large_flag);
		if (ret)
			return ret;
	}
	if (tail) {
		ret = fn(region, gfn + head + aligned, tail, base_flags);
		if (ret)
			return ret;
	}
	return 0;
}

static int mshv_unmap_gfns(struct mshv_mem_region *region,
			   u64 gfn, u64 count, u32 flags)
{
	return hv_call_unmap_gpa_pages(region->partition->pt_id,
				       gfn, count, flags);
}

int mshv_region_unmap(struct mshv_mem_region *region)
{
	int ret;

	if (region->mreg_unmapped)
		return 0;

	/* Partition finalization already revoked its mappings. */
	if (!region->partition->pt_initialized) {
		region->mreg_unmapped = true;
		return 0;
	}

	/*
	 * NULL page entries can still have no-access GPA mappings. Unmap the
	 * entire range, including MMIO mappings with no struct page entries.
	 */
	ret = mshv_region_for_each_gfn_chunk(region, region->start_gfn,
					     region->nr_pages, 0,
					     HV_UNMAP_GPA_LARGE_PAGE,
					     mshv_unmap_gfns);
	if (!ret)
		region->mreg_unmapped = true;
	return ret;
}

int mshv_region_reclaim(struct mshv_mem_region *region)
{
	int ret;

	if (region->partition->pt_initialized)
		return -EBUSY;

	ret = mshv_region_share(region);
	if (ret)
		return ret;

	mshv_region_invalidate(region);
	return 0;
}

static void mshv_region_destroy(struct kref *ref)
{
	struct mshv_mem_region *region =
		container_of(ref, struct mshv_mem_region, mreg_refcount);
	struct mshv_partition *partition = region->partition;
	u64 i;

	if (region->mreg_type == MSHV_REGION_TYPE_MEM_MOVABLE)
		mshv_region_movable_fini(region);

	if (mshv_partition_encrypted(partition) && region->mreg_pages) {
		for (i = 0; i < region->nr_pages; i++) {
			if (region->mreg_pages[i]) {
				pt_err(partition,
				       "SNP region released before backing reclamation\n");
				return;
			}
		}
	}

	mshv_region_unmap(region);

	mshv_region_invalidate(region);

	if (region->mreg_type == MSHV_REGION_TYPE_MEM_PINNED)
		vfree(region->mreg_pages);
	kfree(region);
}

void mshv_region_put(struct mshv_mem_region *region)
{
	kref_put(&region->mreg_refcount, mshv_region_destroy);
}

int mshv_region_get(struct mshv_mem_region *region)
{
	return kref_get_unless_zero(&region->mreg_refcount);
}

/**
 * mshv_region_hmm_fault_and_lock - Handle HMM faults and lock the memory region
 * @region: Pointer to the memory region structure
 * @range: Pointer to the HMM range structure
 *
 * This function performs the following steps:
 * 1. Reads the notifier sequence for the HMM range.
 * 2. Acquires a read lock on the memory map.
 * 3. Handles HMM faults for the specified range.
 * 4. Releases the read lock on the memory map.
 * 5. If successful, locks the memory region mutex.
 * 6. Verifies if the notifier sequence has changed during the operation.
 *    If it has, releases the mutex and returns -EBUSY to match with
 *    hmm_range_fault() return code for repeating.
 *
 * Return: 0 on success, a negative error code otherwise.
 */
static int mshv_region_hmm_fault_and_lock(struct mshv_mem_region *region,
					  struct hmm_range *range)
{
	int ret;

	range->notifier_seq = mmu_interval_read_begin(range->notifier);
	mmap_read_lock(region->mreg_mni.mm);
	ret = hmm_range_fault(range);
	mmap_read_unlock(region->mreg_mni.mm);
	if (ret)
		return ret;

	mutex_lock(&region->mreg_mutex);

	if (mmu_interval_read_retry(range->notifier, range->notifier_seq)) {
		mutex_unlock(&region->mreg_mutex);
		cond_resched();
		return -EBUSY;
	}

	return 0;
}

/**
 * mshv_region_range_fault - Handle memory range faults for a given region.
 * @region: Pointer to the memory region structure.
 * @page_offset: Offset of the page within the region.
 * @page_count: Number of pages to handle.
 *
 * This function resolves memory faults for a specified range of pages
 * within a memory region. It uses HMM (Heterogeneous Memory Management)
 * to fault in the required pages and updates the region's page array.
 *
 * Return: 0 on success, negative error code on failure.
 */
static int mshv_region_collect_and_map(struct mshv_mem_region *region,
				       u64 page_offset, u64 page_count,
				       bool do_fault)
{
	struct hmm_range range = {
		.notifier = &region->mreg_mni,
	};
	struct page **pages;
	unsigned long *pfns;
	int ret;
	u64 i;

	if (do_fault)
		range.default_flags = HMM_PFN_REQ_FAULT | HMM_PFN_REQ_WRITE;

	pfns = vmalloc_array(page_count, sizeof(*pfns));
	if (!pfns)
		return -ENOMEM;

	range.hmm_pfns = pfns;
	range.start = region->start_uaddr + page_offset * HV_HYP_PAGE_SIZE;
	range.end = range.start + page_count * HV_HYP_PAGE_SIZE;

	do {
		ret = mshv_region_hmm_fault_and_lock(region, &range);
	} while (ret == -EBUSY);

	if (ret)
		goto out;

	pages = (struct page **)pfns;
	for (i = 0; i < page_count; i++) {
		if ((pfns[i] & HMM_PFN_VALID) &&
			(!(region->hv_map_flags & HV_MAP_GPA_WRITABLE) ||
			 (pfns[i] & HMM_PFN_WRITE)))
			pages[i] = hmm_pfn_to_page(pfns[i]);
		else
			pages[i] = NULL;
	}

	ret = mshv_region_remap_pages(region, region->hv_map_flags,
				      page_offset, page_count, pages);

	mutex_unlock(&region->mreg_mutex);
out:
	vfree(pfns);
	return ret;
}

static int mshv_region_range_fault(struct mshv_mem_region *region,
				   u64 page_offset, u64 page_count)
{
	return mshv_region_collect_and_map(region, page_offset, page_count,
					   true);
}

static int mshv_map_no_access_gfns(struct mshv_mem_region *region,
				   u64 gfn, u64 count, u32 flags)
{
	return hv_call_map_gpa_pages(region->partition->pt_id,
				     gfn, count, flags, NULL);
}

static int mshv_region_map_no_access_range(struct mshv_mem_region *region,
					   u64 page_offset, u64 page_count)
{
	return mshv_region_for_each_gfn_chunk(region,
			region->start_gfn + page_offset, page_count,
			HV_MAP_GPA_NO_ACCESS, HV_MAP_GPA_LARGE_PAGE,
			mshv_map_no_access_gfns);
}

/* No-access mappings have no backing pages, so only GFN alignment matters */
int mshv_region_map_no_access(struct mshv_mem_region *region)
{
	return mshv_region_map_no_access_range(region, 0, region->nr_pages);
}

/*
 * Collect any pages already populated in the userspace mapping and map
 * them into the hypervisor with full access. Missing pages remain
 * unmapped (NO_ACCESS) and will be faulted in on demand.
 */
int mshv_region_map_populated(struct mshv_mem_region *region)
{
	u64 page_offset, count;
	int ret;

	for (page_offset = 0; page_offset < region->nr_pages;
	     page_offset += MSHV_MAX_PAGES_BATCH) {
		count = min_t(u64, MSHV_MAX_PAGES_BATCH,
			      region->nr_pages - page_offset);

		ret = mshv_region_collect_and_map(region, page_offset,
						  count, false);
		if (ret)
			return ret;

		cond_resched();
	}

	return 0;
}

bool mshv_region_handle_gfn_fault(struct mshv_mem_region *region, u64 gfn)
{
	u64 page_offset, page_count;
	int ret;

	/* Align the page offset to the nearest MSHV_MAP_FAULT_IN_PAGES. */
	page_offset = ALIGN_DOWN(gfn - region->start_gfn,
				 MSHV_MAP_FAULT_IN_PAGES);

	/* Map more pages than requested to reduce the number of faults. */
	page_count = min(region->nr_pages - page_offset,
			 MSHV_MAP_FAULT_IN_PAGES);

	ret = mshv_region_range_fault(region, page_offset, page_count);

	WARN_ONCE(ret,
		  "p%llu: GPA intercept failed: region %#llx-%#llx, gfn %#llx, page_offset %llu, page_count %llu\n",
		  region->partition->pt_id, region->start_uaddr,
		  region->start_uaddr + (region->nr_pages << HV_HYP_PAGE_SHIFT),
		  gfn, page_offset, page_count);

	return !ret;
}

/**
 * mshv_region_interval_invalidate - Invalidate a range of memory region
 * @mni: Pointer to the mmu_interval_notifier structure
 * @range: Pointer to the mmu_notifier_range structure
 * @cur_seq: Current sequence number for the interval notifier
 *
 * This function invalidates a memory region by remapping its pages with
 * no access permissions. It locks the region's mutex to ensure thread safety
 * and updates the sequence number for the interval notifier. If the range
 * is blockable, it uses a blocking lock; otherwise, it attempts a non-blocking
 * lock and returns false if unsuccessful.
 *
 * NOTE: Failure to invalidate a region is a serious error, as the pages will
 * be considered freed while they are still mapped by the hypervisor.
 * Any attempt to access such pages will likely crash the system.
 *
 * Return: true if the region was successfully invalidated, false otherwise.
 */
static bool mshv_region_interval_invalidate(struct mmu_interval_notifier *mni,
					    const struct mmu_notifier_range *range,
					    unsigned long cur_seq)
{
	struct mshv_mem_region *region = container_of(mni,
						      struct mshv_mem_region,
						      mreg_mni);
	u64 page_offset, page_count;
	unsigned long mstart, mend;
	int ret = -EPERM;

	mstart = max(range->start, region->start_uaddr);
	mend = min(range->end, region->start_uaddr +
		   (region->nr_pages << HV_HYP_PAGE_SHIFT));

	page_offset = HVPFN_DOWN(mstart - region->start_uaddr);
	page_count = HVPFN_DOWN(mend - mstart);

	if (mmu_notifier_range_blockable(range))
		mutex_lock(&region->mreg_mutex);
	else if (!mutex_trylock(&region->mreg_mutex))
		goto out_fail;

	mmu_interval_set_seq(mni, cur_seq);

	ret = mshv_region_map_no_access_range(region, page_offset, page_count);
	if (ret)
		goto out_unlock;

	mutex_unlock(&region->mreg_mutex);

	return true;

out_unlock:
	mutex_unlock(&region->mreg_mutex);
out_fail:
	WARN_ONCE(ret,
		  "Failed to invalidate region %#llx-%#llx (range %#lx-%#lx, event: %u, pages %#llx-%#llx, mm: %#llx): %d\n",
		  region->start_uaddr,
		  region->start_uaddr + (region->nr_pages << HV_HYP_PAGE_SHIFT),
		  range->start, range->end, range->event,
		  page_offset, page_offset + page_count - 1, (u64)range->mm, ret);
	return false;
}

static const struct mmu_interval_notifier_ops mshv_region_mni_ops = {
	.invalidate = mshv_region_interval_invalidate,
};

void mshv_region_movable_fini(struct mshv_mem_region *region)
{
	mmu_interval_notifier_remove(&region->mreg_mni);
}

bool mshv_region_movable_init(struct mshv_mem_region *region)
{
	int ret;

	ret = mmu_interval_notifier_insert(&region->mreg_mni, current->mm,
					   region->start_uaddr,
					   region->nr_pages << HV_HYP_PAGE_SHIFT,
					   &mshv_region_mni_ops);
	if (ret)
		return false;

	mutex_init(&region->mreg_mutex);

	return true;
}
