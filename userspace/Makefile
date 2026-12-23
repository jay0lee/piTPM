# SPDX-License-Identifier: GPL-2.0-only
CC ?= gcc
CFLAGS ?= -O2 -std=gnu11 -Wall -Wextra -Werror
CPPFLAGS += -I../include -std=gnu11

BINS := rpi-ftpm-nvsyncd rpi-ftpm-ctl

all: $(BINS)

rpi-ftpm-nvsyncd: rpi-ftpm-nvsyncd.c ../include/rpi_ftpm_abi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

rpi-ftpm-ctl: rpi-ftpm-ctl.c ../include/rpi_ftpm_abi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f $(BINS)

.PHONY: all clean
