# SPDX-License-Identifier: GPL-2.0-only
obj-m += rpi_ftpm.o
rpi_ftpm-y := rpi_ftpm_main.o

ccflags-y += -I$(src) -I$(src)/../../include

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
