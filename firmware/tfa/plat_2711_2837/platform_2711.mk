# SPDX-License-Identifier: BSD-3-Clause
# Direct-boot BL31 platform.mk for BCM2711 (Pi 4 / CM4 / Pi 400)
include lib/libfdt/libfdt.mk
include lib/xlat_tables_v2/xlat_tables.mk
include drivers/arm/gic/v2/gicv2.mk

PLAT_INCLUDES           := -Iplat/rpi/common/include \
                           -Iplat/rpi/rpi4/include

PLAT_BL_COMMON_SOURCES  := drivers/arm/pl011/aarch64/pl011_console.S \
                           drivers/rpi3/gpio/rpi3_gpio.c \
                           drivers/ti/uart/aarch64/16550_console.S \
                           plat/rpi/common/rpi3_common.c \
                           plat/rpi/common/rpi3_console_dual.c \
                           ${XLAT_TABLES_LIB_SRCS}

BL31_SOURCES            += common/fdt_fixup.c \
                           common/fdt_wrappers.c \
                           drivers/delay_timer/delay_timer.c \
                           drivers/gpio/gpio.c \
                           lib/cpus/aarch64/cortex_a72.S \
                           plat/common/plat_gicv2.c \
                           plat/common/plat_psci_common.c \
                           plat/rpi/common/aarch64/armstub8_header.S \
                           plat/rpi/common/aarch64/plat_helpers.S \
                           plat/rpi/common/rpi3_pm.c \
                           plat/rpi/common/rpi3_topology.c \
                           plat/rpi/common/rpi_direct_bl31_setup.c \
                           plat/rpi/common/rpi_ftpm_el3_svc.c \
                           ${LIBFDT_SRCS} \
                           ${GICV2_SOURCES}

RESET_TO_BL31           := 1
COLD_BOOT_SINGLE_CPU    := 0

TF_CFLAGS_aarch64       += -mtune=cortex-a72 -DRPI_FTPM_TARGET_SOC=0x2711

$(eval $(call add_define,PLAT_EXTRA_LD_SCRIPT))

ERRATA_A72_859971       := 1
WORKAROUND_CVE_2017_5715 := 1

all: bl31

ENABLE_STACK_PROTECTOR  := 0
SEPARATE_CODE_AND_RODATA := 1
USE_COHERENT_MEM        := 1
SEPARATE_NOBITS_REGION  := 1
$(eval $(call add_define,SEPARATE_NOBITS_REGION))

ifdef FTPM_EL3_LIB
BL31_LIBS               += $(FTPM_EL3_LIB)
endif

RPI3_DIRECT_LINUX_BOOT  := 1
RPI3_BL33_IN_AARCH32    := 0
RPI3_RUNTIME_UART       := -1
RPI3_USE_UEFI_MAP       := 0
SMC_PCI_SUPPORT         := 0

$(eval $(call add_define,RPI3_BL33_IN_AARCH32))
$(eval $(call add_define,RPI3_DIRECT_LINUX_BOOT))
$(eval $(call add_define,RPI3_RUNTIME_UART))
$(eval $(call add_define,RPI3_USE_UEFI_MAP))
$(eval $(call add_define,SMC_PCI_SUPPORT))
