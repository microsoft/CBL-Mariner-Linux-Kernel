# SPDX-License-Identifier: GPL-2.0-only
TEST_GEN_PROGS := mshv

CFLAGS += $(KHDR_INCLUDES) -pthread -Wall -Wextra -Werror
LDLIBS += -pthread

include ../../lib.mk

C_HELPER_OBJS := $(addprefix $(OUTPUT)/,mshv_helpers.o mshv_vp.o)
HELPER_OBJS := $(C_HELPER_OBJS)
ARCH ?= $(shell uname -m)
# The guest programs are x86 real-mode code.
ifneq ($(filter x86 x86_64,$(ARCH)),)
HELPER_OBJS += $(OUTPUT)/guest_x86.o
endif
HELPER_HEADERS := mshv_helpers.h mshv_vp.h mshv_test_helpers.h guest.h

EXTRA_CLEAN := $(HELPER_OBJS)

$(C_HELPER_OBJS): $(OUTPUT)/%.o: %.c mshv_helpers.h guest.h
	$(call msg,CC,,$@)
	$(Q)$(COMPILE.c) $< -o $@

$(OUTPUT)/mshv_vp.o: mshv_vp.h

$(OUTPUT)/guest_x86.o: guest_x86.S guest.h
	$(call msg,AS,,$@)
	$(Q)$(CC) $(CPPFLAGS) $(CFLAGS) $(ASFLAGS) $(TARGET_ARCH) -c $< -o $@

$(OUTPUT)/mshv: mshv.c $(HELPER_HEADERS) $(HELPER_OBJS)
	$(call msg,CC,,$@)
	$(Q)$(LINK.c) $< $(HELPER_OBJS) $(LDLIBS) -o $@
