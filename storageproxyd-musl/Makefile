# SPDX-License-Identifier: Apache-2.0
# Build storageproxyd natively for Alpine/musl from the unmodified AOSP core
# plus thin stubs for the Android-only bits (see src/stubs.c).
CC      ?= gcc
AOSP    := aosp/system/core/trusty
PROXY   := $(AOSP)/storage/proxy
IFACE   := iface/include

CFLAGS  := -O2 -Wall -Wno-unused-parameter -D_GNU_SOURCE=1 \
           -DSTORAGEPROXYD_RPMB_UFS_SUPPORT=1 \
           -I$(PROXY) -I$(AOSP)/libtrusty/include -I$(IFACE) -Ishim -include shim/compat.h -D'__packed=__attribute__((packed))'

SRCS := $(PROXY)/proxy.c $(PROXY)/ipc.c $(PROXY)/rpmb.c $(PROXY)/storage.c \
        $(AOSP)/libtrusty/trusty.c src/stubs.c

storageproxyd: $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f storageproxyd
