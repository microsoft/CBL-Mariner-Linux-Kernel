/* SPDX-License-Identifier: GPL-2.0-only */
/* How to use this file?
	You can add any code that you want a VP to execute in this file.
	1. Add a new symbol like mshv_guest_my_code.
	2. add your instructions.
	3. Finish the code with an infinite loop as a defensice guard.
	4. Use the outb %al, $MSHV_TEST_IO_PORT instructions to force an exit of the VP as
		this is registered as an intercept.
	5. Reference the symbol using MSHV_TEST_START_CODE() in the tests.
	All programs share one code image, which must fit in a single 4 KiB page.
*/
#include "guest.h"

#if defined(__x86_64__)
	.section .rodata
	.code16

	/* GAS comparisons return -1 for true, making an oversized .org go backwards. */
	.macro check_guest_size start, end
	.org . + ((\end - \start) > 4096)
	.endm

	.global mshv_guest_code_start, mshv_guest_code_end
mshv_guest_code_start:
	.global mshv_guest_io_start, mshv_guest_io_end
mshv_guest_io_start:
	incl %ds:MSHV_TEST_LOOP_EXITS
	movb $MSHV_TEST_IO_VALUE, %al
	outb %al, $MSHV_TEST_IO_PORT
1:
	jmp 1b
mshv_guest_io_end:
	check_guest_size mshv_guest_io_start, mshv_guest_io_end

	.global mshv_guest_loop_start, mshv_guest_loop_end
mshv_guest_loop_start:
	movl $1, %ds:MSHV_TEST_LOOP_STARTED
1:
	cmpl $0, %ds:MSHV_TEST_LOOP_STOP
	jne 2f
	pause
	jmp 1b
2:
	incl %ds:MSHV_TEST_LOOP_EXITS
	movb $MSHV_TEST_IO_VALUE, %al
	outb %al, $MSHV_TEST_IO_PORT
3:
	jmp 3b
mshv_guest_loop_end:
	check_guest_size mshv_guest_loop_start, mshv_guest_loop_end

	/* One-shot receiver: exit inside the handler; EOI/IRET are not exercised. */
	.global mshv_guest_interrupt_start, mshv_guest_interrupt_end
	.global mshv_guest_interrupt_handler, mshv_guest_interrupt_unexpected
	.global mshv_guest_interrupt_exit
mshv_guest_interrupt_start:
	sti
	nop
	movl $1, %ds:MSHV_TEST_LOOP_STARTED
1:
	cmpl $0, %ds:MSHV_TEST_LOOP_STOP
	jne 2f
	pause
	jmp 1b
mshv_guest_interrupt_handler:
	movl $MSHV_TEST_INTERRUPT_VECTOR, %ds:MSHV_TEST_INTERRUPT_RECEIVED
	jmp 3f
mshv_guest_interrupt_unexpected:
	movl $MSHV_TEST_INTERRUPT_UNEXPECTED, %ds:MSHV_TEST_INTERRUPT_RECEIVED
3:
	incl %ds:MSHV_TEST_INTERRUPT_COUNT
2:
	cli
	incl %ds:MSHV_TEST_LOOP_EXITS
	movb $MSHV_TEST_IO_VALUE, %al
mshv_guest_interrupt_exit:
	outb %al, $MSHV_TEST_IO_PORT
4:
	jmp 4b
mshv_guest_interrupt_end:
	check_guest_size mshv_guest_interrupt_start, mshv_guest_interrupt_end

	/*
	 * DS points at the control page; the adjacent MMIO page stays unmapped.
	 * Use ModRM stores: the Hyper-V doorbell fast path may reject moffs stores.
	 */
	.global mshv_guest_ioeventfd_start, mshv_guest_ioeventfd_end
	.global mshv_guest_ioeventfd_write8, mshv_guest_ioeventfd_store8
	.global mshv_guest_ioeventfd_write16, mshv_guest_ioeventfd_store16
	.global mshv_guest_ioeventfd_write32, mshv_guest_ioeventfd_store32
	.global mshv_guest_ioeventfd_exit
mshv_guest_ioeventfd_start:
mshv_guest_ioeventfd_write8:
	movl $1, %ds:MSHV_TEST_LOOP_STARTED
	movw $MSHV_TEST_IOEVENTFD_OFFSET, %bx
	movb %ds:MSHV_TEST_IOEVENTFD_VALUE, %al
mshv_guest_ioeventfd_store8:
	movb %al, (%bx)
	jmp 1f
mshv_guest_ioeventfd_write16:
	movl $1, %ds:MSHV_TEST_LOOP_STARTED
	movw $MSHV_TEST_IOEVENTFD_OFFSET, %bx
	movw %ds:MSHV_TEST_IOEVENTFD_VALUE, %ax
mshv_guest_ioeventfd_store16:
	movw %ax, (%bx)
	jmp 1f
mshv_guest_ioeventfd_write32:
	movl $1, %ds:MSHV_TEST_LOOP_STARTED
	movw $MSHV_TEST_IOEVENTFD_OFFSET, %bx
	movl %ds:MSHV_TEST_IOEVENTFD_VALUE, %eax
mshv_guest_ioeventfd_store32:
	movl %eax, (%bx)
1:
	incl %ds:MSHV_TEST_LOOP_EXITS
	movb $MSHV_TEST_IO_VALUE, %al
mshv_guest_ioeventfd_exit:
	outb %al, $MSHV_TEST_IO_PORT
2:
	jmp 2b
mshv_guest_ioeventfd_end:
	check_guest_size mshv_guest_ioeventfd_start, mshv_guest_ioeventfd_end

	/* Real-mode COW guest: CS base 0x1000, DS base 0. */
	.global mshv_guest_cow_start, mshv_guest_cow_write, mshv_guest_cow_end
mshv_guest_cow_start:
	movl %ds:MSHV_TEST_COW_GPA, %eax
	outb %al, $MSHV_TEST_IO_PORT
1:
	jmp 1b
mshv_guest_cow_write:
	movl $MSHV_TEST_COW_VALUE, %ds:MSHV_TEST_COW_GPA
	outb %al, $MSHV_TEST_IO_PORT
2:
	jmp 2b
mshv_guest_cow_end:
	check_guest_size mshv_guest_cow_start, mshv_guest_cow_end

	/* DS points at the CPUID control page. Save EAX before preparing OUT. */
	.global mshv_guest_cpuid_start, mshv_guest_cpuid_end
mshv_guest_cpuid_start:
	movl %ds:MSHV_TEST_CPUID_FUNCTION, %eax
	movl %ds:MSHV_TEST_CPUID_INDEX, %ecx
	cpuid
	movl %eax, %ds:MSHV_TEST_CPUID_EAX
	movl %ebx, %ds:MSHV_TEST_CPUID_EBX
	movl %ecx, %ds:MSHV_TEST_CPUID_ECX
	movl %edx, %ds:MSHV_TEST_CPUID_EDX
	movl $1, %ds:MSHV_TEST_CPUID_COMPLETED
	movb $MSHV_TEST_IO_VALUE, %al
	outb %al, $MSHV_TEST_IO_PORT
1:
	jmp 1b
mshv_guest_cpuid_end:
	check_guest_size mshv_guest_cpuid_start, mshv_guest_cpuid_end

	/* DS points at the MSR control page; a fault leaves completed clear. */
	.global mshv_guest_msr_start, mshv_guest_msr_end
	.global mshv_guest_msr_read, mshv_guest_msr_write
	.global mshv_guest_msr_rdmsr, mshv_guest_msr_wrmsr
mshv_guest_msr_start:
mshv_guest_msr_read:
	movl %ds:MSHV_TEST_MSR_INDEX, %ecx
	movl %ds:MSHV_TEST_MSR_RESULT_LOW, %eax
	movl %ds:MSHV_TEST_MSR_RESULT_HIGH, %edx
mshv_guest_msr_rdmsr:
	rdmsr
	movl %eax, %ds:MSHV_TEST_MSR_RESULT_LOW
	movl %edx, %ds:MSHV_TEST_MSR_RESULT_HIGH
	movl $1, %ds:MSHV_TEST_MSR_COMPLETED
	movb $MSHV_TEST_IO_VALUE, %al
	outb %al, $MSHV_TEST_IO_PORT
1:
	jmp 1b
mshv_guest_msr_write:
	movl %ds:MSHV_TEST_MSR_INDEX, %ecx
	movl %ds:MSHV_TEST_MSR_VALUE_LOW, %eax
	movl %ds:MSHV_TEST_MSR_VALUE_HIGH, %edx
mshv_guest_msr_wrmsr:
	wrmsr
	movl $1, %ds:MSHV_TEST_MSR_COMPLETED
	movb $MSHV_TEST_IO_VALUE, %al
	outb %al, $MSHV_TEST_IO_PORT
2:
	jmp 2b
mshv_guest_msr_end:
	check_guest_size mshv_guest_msr_start, mshv_guest_msr_end
mshv_guest_code_end:
	check_guest_size mshv_guest_code_start, mshv_guest_code_end
#endif

	.section .note.GNU-stack,"",%progbits
