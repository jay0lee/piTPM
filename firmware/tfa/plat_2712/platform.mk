# SPDX-License-Identifier: BSD-3-Clause
include lib/libfdt/libfdt.mk
include lib/xlat_tables_v2/xlat_tables.mk
include drivers/arm/gic/v2/gicv2.mk

PL011_INHERIT_SETUP     := 1

PLAT_INCLUDES           := -Iplat/rpi/common/include \
                           -Iplat/rpi/rpi5/include

PLAT_BL_COMMON_SOURCES  := drivers/ti/uart/aarch64/16550_console.S \
                           drivers/arm/pl011/aarch64/pl011_console.S \
                           plat/rpi/rpi5/rpi5_private.c \
                           ${XLAT_TABLES_LIB_SRCS}

BL31_SOURCES            += lib/cpus/aarch64/cortex_a76.S \
                           plat/rpi/rpi5/aarch64/plat_helpers.S \
                           plat/rpi/rpi5/aarch64/armstub8_header.S \
                           drivers/delay_timer/delay_timer.c \
                           drivers/gpio/gpio.c \
                           common/fdt_fixup.c \
                           common/fdt_wrappers.c \
                           plat/common/plat_gicv2.c \
                           plat/rpi/rpi5/rpi5_bl31_setup.c \
                           plat/rpi/rpi5/rpi_ftpm_el3_svc.c \
                           plat/rpi/rpi5/rpi5_topology.c \
                           plat/rpi/rpi5/rpi5_pm.c \
                           plat/common/plat_psci_common.c \
                           ${LIBFDT_SRCS} \
                           ${GICV2_SOURCES}

RESET_TO_BL31           := 1
COLD_BOOT_SINGLE_CPU    := 0

ifeq ($(notdir $(CC)),armclang)
    TF_CFLAGS_aarch64   += -mcpu=cortex-a76
else ifneq ($(findstring clang,$(notdir $(CC))),)
    TF_CFLAGS_aarch64   += -mcpu=cortex-a76
else
    TF_CFLAGS_aarch64   += -mtune=cortex-a76
endif

TF_CFLAGS_aarch64       += -DRPI_FTPM_TARGET_SOC=0x2712

$(eval $(call add_define,PLAT_EXTRA_LD_SCRIPT))

ERRATA_A76_1257314      := 0
ERRATA_A76_1262606      := 0
ERRATA_A76_1262888      := 0
ERRATA_A76_1275112      := 0
ERRATA_A76_1286807      := 1
ERRATA_A76_1791580      := 0
ERRATA_A76_1165522      := 1
ERRATA_A76_1868343      := 0
ERRATA_A76_1946160      := 1

all: bl31

ENABLE_STACK_PROTECTOR  := 0
SEPARATE_CODE_AND_RODATA := 1
HW_ASSISTED_COHERENCY   := 1
USE_COHERENT_MEM        := 0
CTX_INCLUDE_AARCH32_REGS := 0

SEPARATE_NOBITS_REGION  := 1
$(eval $(call add_define,SEPARATE_NOBITS_REGION))

ifdef FTPM_EL3_LIB
BL31_LIBS               += $(FTPM_EL3_LIB)
endif

RPI5_DIRECT_LINUX_BOOT  := 1
RPI3_RUNTIME_UART       := -1
RPI5_RUNTIME_UART       := -1
RPI5_USE_UEFI_MAP       := 0
SMC_PCI_SUPPORT         := 0

$(eval $(call add_define,RPI5_DIRECT_LINUX_BOOT))
$(eval $(call add_define,RPI5_RUNTIME_UART))
$(eval $(call add_define,RPI5_USE_UEFI_MAP))
$(eval $(call add_define,SMC_PCI_SUPPORT))

ifeq ($(SMC_PCI_SUPPORT), 1)
BL31_SOURCES            += plat/rpi/rpi5/rpi5_pci_svc.c
endif
