// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "mshv_vp.h"

#if defined(__x86_64__)
int mshv_test_vp_set_entry(int vp_fd, __u64 entry_gpa)
{
	struct hv_register_assoc regs[] = {
		{
			.name = MSHV_TEST_REG_RIP,
			.value.reg64 = entry_gpa & (MSHV_HV_PAGE_SIZE - 1),
		},
		{
			.name = MSHV_TEST_REG_CS,
			.value.segment = {
				.base = entry_gpa & ~(MSHV_HV_PAGE_SIZE - 1ULL),
				.limit = 0xffff,
				.selector = (entry_gpa &
					     ~(MSHV_HV_PAGE_SIZE - 1ULL)) >> 4,
				.attributes = 0x9b,
			},
		},
	};
	struct mshv_vp_registers args = {
		.count = ARRAY_SIZE(regs),
		.regs = regs,
	};

	if (entry_gpa >= MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT) {
		errno = EINVAL;
		return -1;
	}
	return ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args);
}

int mshv_test_vp_setup(int vp_fd, __u64 entry_gpa, __u64 data_gpa)
{
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_CR0, .value.reg64 = 0x60000010 },
		{ .name = MSHV_TEST_REG_CR3 },
		{ .name = MSHV_TEST_REG_CR4 },
		{ .name = MSHV_TEST_REG_EFER },
		{ .name = MSHV_TEST_REG_RFLAGS, .value.reg64 = 2 },
		{
			.name = MSHV_TEST_REG_RIP,
			.value.reg64 = entry_gpa & (MSHV_HV_PAGE_SIZE - 1),
		},
		{
			.name = MSHV_TEST_REG_CS,
			.value.segment = {
				.base = entry_gpa & ~(MSHV_HV_PAGE_SIZE - 1ULL),
				.limit = 0xffff,
				.selector = (entry_gpa &
					     ~(MSHV_HV_PAGE_SIZE - 1ULL)) >> 4,
				.attributes = 0x9b,
			},
		},
		{ .name = MSHV_TEST_REG_ES },
		{ .name = MSHV_TEST_REG_SS },
		{ .name = MSHV_TEST_REG_DS },
		{ .name = MSHV_TEST_REG_FS },
		{ .name = MSHV_TEST_REG_GS },
		/* Non-bootstrap VPs must also leave startup suspend. */
		{ .name = MSHV_TEST_REG_INTERNAL_ACTIVITY_STATE },
	};
	struct mshv_vp_registers args = {
		.count = ARRAY_SIZE(regs),
		.regs = regs,
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(regs); i++) {
		if (regs[i].name < MSHV_TEST_REG_ES ||
		    regs[i].name > MSHV_TEST_REG_GS ||
		    regs[i].name == MSHV_TEST_REG_CS)
			continue;
		regs[i].value.segment.base = data_gpa;
		regs[i].value.segment.limit = 0xffff;
		regs[i].value.segment.selector = data_gpa >> 4;
		regs[i].value.segment.attributes = 0x93;
	}

	if (entry_gpa >= MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT ||
	    data_gpa >= MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT ||
	    (data_gpa & 0xf)) {
		errno = EINVAL;
		return -1;
	}

	return ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args);
}

/*
 * Set up a virtual processor with 32-bit paging enabled.
 * The page_directory_gpa must be page-aligned and within the first 4GB of guest physical memory.
 */
int mshv_test_vp_setup_paging32(int vp_fd, __u64 page_directory_gpa)
{
	struct hv_register_assoc regs[] = {
		/* Paging, supervisor write protection, and protected mode. */
		{ .name = MSHV_TEST_REG_CR0, .value.reg64 = 0x80010011 },
		{ .name = MSHV_TEST_REG_CR3, .value.reg64 = page_directory_gpa },
		{ .name = MSHV_TEST_REG_CR4 },
		{ .name = MSHV_TEST_REG_EFER },
		{ .name = MSHV_TEST_REG_RFLAGS, .value.reg64 = 2 },
		{ .name = MSHV_TEST_REG_RIP },
		{
			.name = MSHV_TEST_REG_CS,
			.value.segment = {
				.limit = UINT32_MAX,
				.selector = 8,
				.attributes = 0xc09b,
			},
		},
		{ .name = MSHV_TEST_REG_ES },
		{ .name = MSHV_TEST_REG_SS },
		{ .name = MSHV_TEST_REG_DS },
		{ .name = MSHV_TEST_REG_FS },
		{ .name = MSHV_TEST_REG_GS },
		{ .name = MSHV_TEST_REG_INTERNAL_ACTIVITY_STATE },
	};
	struct mshv_vp_registers args = {
		.count = ARRAY_SIZE(regs),
		.regs = regs,
	};
	size_t i;

	if (page_directory_gpa > UINT32_MAX ||
	    page_directory_gpa % MSHV_HV_PAGE_SIZE) {
		errno = EINVAL;
		return -1;
	}
	for (i = 0; i < ARRAY_SIZE(regs); i++) {
		if (regs[i].name < MSHV_TEST_REG_ES ||
		    regs[i].name > MSHV_TEST_REG_GS ||
		    regs[i].name == MSHV_TEST_REG_CS)
			continue;
		regs[i].value.segment.limit = UINT32_MAX;
		regs[i].value.segment.selector = 16;
		regs[i].value.segment.attributes = 0xc093;
	}
	return ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args);
}

static void *mshv_test_vp_map_lapic(int vp_fd, const char **step)
{
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	void *page;
	int saved_errno;

	*step = "allocating LAPIC state buffer";
	page = mmap(NULL, MSHV_HV_PAGE_SIZE, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (page == MAP_FAILED)
		return MAP_FAILED;
	state.buf_ptr = (uintptr_t)page;
	*step = "MSHV_GET_VP_STATE (LAPIC)";
	if (ioctl(vp_fd, MSHV_GET_VP_STATE, &state))
		goto unmap;
	if (state.buf_sz == MSHV_HV_PAGE_SIZE)
		return page;
	*step = "checking LAPIC state buffer size";
	errno = EPROTO;
unmap:
	saved_errno = errno;
	munmap(page, MSHV_HV_PAGE_SIZE);
	errno = saved_errno;
	return MAP_FAILED;
}

/*
 * Extend real-mode setup for an xAPIC-only partition, using the end of the
 * control page as the stack. Report the failing operation through step.
 */
int mshv_test_vp_setup_interrupts(int vp_fd, __u64 ivt_gpa, __u32 *apic_id,
				 const char **step)
{
	struct hv_register_assoc initial = {
		.name = MSHV_TEST_REG_APIC_BASE,
	};
	struct hv_register_assoc regs[] = {
		{ .name = MSHV_TEST_REG_APIC_BASE },
		{ .name = MSHV_TEST_REG_CR8 },
		{ .name = MSHV_TEST_REG_RSP, .value.reg64 = MSHV_HV_PAGE_SIZE },
		{
			.name = MSHV_TEST_REG_IDTR,
			.value.table = {
				.base = ivt_gpa,
				.limit = MSHV_TEST_IVT_ENTRIES *
					 sizeof(struct mshv_test_ivt_entry) - 1,
			},
		},
	};
	struct mshv_vp_registers args = {
		.count = 1,
		.regs = &initial,
	};
	struct mshv_get_set_vp_state state = {
		.type = MSHV_VP_STATE_LAPIC,
		.buf_sz = MSHV_HV_PAGE_SIZE,
	};
	struct mshv_test_lapic_state *lapic;
	int ret, saved_errno;

	*step = "checking IVT address";
	if (ivt_gpa >= MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT ||
	    ivt_gpa % MSHV_HV_PAGE_SIZE) {
		errno = EINVAL;
		return -1;
	}
	*step = "MSHV_GET_VP_REGISTERS (APIC base)";
	if (ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args))
		return -1;
	regs[0].value.reg64 = initial.value.reg64 | MSHV_TEST_APIC_BASE_ENABLE;
	args.count = ARRAY_SIZE(regs);
	args.regs = regs;
	*step = "MSHV_SET_VP_REGISTERS (APIC base, CR8, RSP, IDTR)";
	if (ioctl(vp_fd, MSHV_SET_VP_REGISTERS, &args))
		return -1;

	lapic = mshv_test_vp_map_lapic(vp_fd, step);
	if (lapic == MAP_FAILED)
		return -1;
	*apic_id = lapic->apic_id >> MSHV_TEST_XAPIC_ID_SHIFT;
	lapic->apic_spurious |= MSHV_TEST_APIC_SOFTWARE_ENABLE |
			       MSHV_TEST_APIC_SPURIOUS_VECTOR;
	state.buf_ptr = (uintptr_t)lapic;
	*step = "MSHV_SET_VP_STATE (LAPIC)";
	ret = ioctl(vp_fd, MSHV_SET_VP_STATE, &state);
	saved_errno = errno;
	munmap(lapic, MSHV_HV_PAGE_SIZE);
	errno = saved_errno;
	return ret;
}

/*
 * Retrieve the current interrupt state of the specified virtual processor.
 * The state is returned in the provided mshv_test_interrupt_state structure.
 * Report the failing operation through step.
 */
int mshv_test_vp_get_interrupt_state(int vp_fd, struct mshv_test_interrupt_state *state,
				    const char **step)
{
	struct hv_register_assoc pending = {
		.name = MSHV_TEST_REG_PENDING_INTERRUPTION,
	};
	struct mshv_vp_registers args = {
		.count = 1,
		.regs = &pending,
	};
	struct mshv_test_lapic_state *lapic;

	*step = "MSHV_GET_VP_REGISTERS (pending interruption)";
	if (ioctl(vp_fd, MSHV_GET_VP_REGISTERS, &args))
		return -1;
	lapic = mshv_test_vp_map_lapic(vp_fd, step);
	if (lapic == MAP_FAILED)
		return -1;
	state->pending = pending.value.reg64;
	memcpy(state->irr, lapic->apic_irr, sizeof(state->irr));
	memcpy(state->isr, lapic->apic_isr, sizeof(state->isr));
	*step = "unmapping LAPIC state buffer";
	return munmap(lapic, MSHV_HV_PAGE_SIZE);
}

int mshv_test_vp_destroy(struct mshv_test_vp *vp)
{
	struct mshv_user_mem_region mem = {
		.size = MSHV_HV_PAGE_SIZE,
		.guest_pfn = vp->control_gpa / MSHV_HV_PAGE_SIZE,
		.userspace_addr = (uintptr_t)vp->control,
		.flags = 1U << MSHV_SET_MEM_BIT_UNMAP,
	};
	int error = 0;

	if (vp->fd >= 0 && close(vp->fd))
		error = errno;
	vp->fd = -1;
	if (vp->control_registered &&
	    ioctl(vp->vm->partition_fd, MSHV_SET_GUEST_MEMORY, &mem) && !error)
		error = errno;
	vp->control_registered = false;
	if (vp->control != MAP_FAILED &&
	    munmap(vp->control, MSHV_HV_PAGE_SIZE) && !error)
		error = errno;
	vp->control = MAP_FAILED;
	if (error)
		errno = error;
	return error ? -1 : 0;
}

int mshv_test_vp_init(struct mshv_test_vp *vp,
		      struct mshv_test_vm *vm, __u32 index,
		      __u64 entry_gpa, __u64 control_gpa)
{
	struct mshv_test_memory memory = {
		.region = {
			.size = MSHV_HV_PAGE_SIZE,
			.guest_pfn = control_gpa / MSHV_HV_PAGE_SIZE,
			.flags = 1U << MSHV_SET_MEM_BIT_WRITABLE,
		},
	};
	struct mshv_create_vp create = { .vp_index = index };
	int saved_errno;

	*vp = (struct mshv_test_vp) {
		.vm = vm, .fd = -1, .control = MAP_FAILED,
		.control_gpa = control_gpa,
	};
	if (control_gpa >= MSHV_TEST_REAL_MODE_LOW_MEM_LIMIT ||
	    control_gpa % MSHV_HV_PAGE_SIZE) {
		errno = EINVAL;
		return -1;
	}
	/* Scrub tests must not depend on first-touch guest memory faults. */
	if (mshv_test_memory_map(vm->partition_fd, &memory, true))
		return -1;
	vp->control = memory.addr;
	vp->control_registered = memory.registered;
	vp->fd = ioctl(vm->partition_fd, MSHV_CREATE_VP, &create);
	if (vp->fd < 0 || mshv_test_vp_setup(vp->fd, entry_gpa, control_gpa))
		goto fail;
	return 0;

fail:
	saved_errno = errno;
	mshv_test_vp_destroy(vp);
	errno = saved_errno;
	return -1;
}

int mshv_test_vp_run(int vp_fd, struct mshv_run_vp *exit)
{
	memset(exit, 0, sizeof(*exit));
	return ioctl(vp_fd, MSHV_RUN_VP, exit);
}

static void mshv_test_run_interrupt(int signal)
{
	(void)signal;
}

/* Signal handler for VP run loop interrupts */
static int mshv_test_run_signal(bool acquire)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static struct sigaction old_action;
	static unsigned int users;
	struct sigaction action = { .sa_handler = mshv_test_run_interrupt };
	int error;

	error = pthread_mutex_lock(&lock);
	if (error)
		goto out;
	sigemptyset(&action.sa_mask);
	if (acquire) {
		if (!users && sigaction(SIGUSR1, &action, &old_action))
			error = errno;
		else
			users++;
	} else {
		if (users == 1 && sigaction(SIGUSR1, &old_action, NULL))
			error = errno;
		users--;
	}
	pthread_mutex_unlock(&lock);
out:
	if (error)
		errno = error;
	return error ? -1 : 0;
}

/*
 * Thread function for running the VP loop.
 * This function is executed in a separate thread and handles the VP run.
 */
static void *mshv_test_run_thread(void *arg)
{
	struct mshv_test_runner *runner = arg;
	sigset_t signals;
	int error;

	sigemptyset(&signals);
	sigaddset(&signals, SIGUSR1);
	error = pthread_sigmask(SIG_UNBLOCK, &signals, NULL);
	if (error) {
		runner->result = -1;
		runner->error = error;
	} else {
		runner->result = mshv_test_vp_run(runner->vp->fd, &runner->exit);
		runner->error = runner->result < 0 ? errno : 0;
	}
	__atomic_store_n(&runner->done, 1, __ATOMIC_RELEASE);
	return NULL;
}

/*
 * Start the VP run loop in a separate thread.
 * Returns 0 on success, -1 on failure.
 */
int mshv_test_vp_run_start(struct mshv_test_runner *runner,
			   struct mshv_test_vp *vp)
{
	int error;

	if (runner->active) {
		errno = EBUSY;
		return -1;
	}
	*runner = (struct mshv_test_runner) { .vp = vp };
	if (mshv_test_run_signal(true))
		return -1;
	__atomic_store_n(&vp->control->stop, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&vp->control->started, 0, __ATOMIC_RELEASE);
	error = pthread_create(&runner->thread, NULL, mshv_test_run_thread,
			       runner);
	if (error) {
		mshv_test_run_signal(false);
		errno = error;
		return -1;
	}
	runner->active = true;
	return 0;
}

/* Wait for the VP run loop to start */
int mshv_test_vp_run_wait(struct mshv_test_runner *runner, unsigned int timeout_ms)
{
	int64_t start = mshv_test_now_ms(), now;

	if (start < 0)
		return -1;
	while (!__atomic_load_n(&runner->done, __ATOMIC_ACQUIRE)) {
		now = mshv_test_now_ms();
		if (now < 0)
			return -1;
		if (now - start >= timeout_ms) {
			errno = ETIMEDOUT;
			return -1;
		}
		usleep(1000);
	}
	return 0;
}

int mshv_test_loop_wait_started(struct mshv_test_runner *runner,
				unsigned int timeout_ms)
{
	int64_t start = mshv_test_now_ms(), now;

	if (start < 0)
		return -1;
	do {
		if (__atomic_load_n(&runner->done, __ATOMIC_ACQUIRE)) {
			errno = runner->error ? runner->error : EIO;
			return -1;
		}
		if (__atomic_load_n(&runner->vp->control->started,
				    __ATOMIC_ACQUIRE))
			return 0;
		usleep(1000);
		now = mshv_test_now_ms();
		if (now < 0)
			return -1;
	} while (now - start < timeout_ms);
	errno = ETIMEDOUT;
	return -1;
}

/* Stop the VP run loop and join the runner thread, with a timeout. */
int mshv_test_loop_stop_and_join(struct mshv_test_runner *runner,
				 unsigned int timeout_ms)
{
	int64_t start, now;
	int error;

	if (!runner->active)
		return 0;
	__atomic_store_n(&runner->vp->control->stop, 1, __ATOMIC_RELEASE);
	start = mshv_test_now_ms();
	if (start < 0)
		return -1;
	while (!__atomic_load_n(&runner->done, __ATOMIC_ACQUIRE)) {
		now = mshv_test_now_ms();
		if (now < 0)
			return -1;
		if (now - start >= 2LL * timeout_ms) {
			errno = ETIMEDOUT;
			return -1;
		}
		/* Repeated signals cover a signal arriving just before RUN. */
		if (now - start >= timeout_ms)
			pthread_kill(runner->thread, SIGUSR1);
		usleep(1000);
	}
	error = pthread_join(runner->thread, NULL);
	if (error) {
		errno = error;
		return -1;
	}
	runner->active = false;
	return mshv_test_run_signal(false);
}
#endif
