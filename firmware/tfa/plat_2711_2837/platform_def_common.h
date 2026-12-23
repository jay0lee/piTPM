/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PLATFORM_DEF_H
#define PLATFORM_DEF_H

#include <arch.h>
#include <common/tbbr/tbbr_img_def.h>
#include <lib/utils_def.h>
#include <plat/common/common_def.h>

#include "rpi_hw.h"

#define PLATFORM_STACK_SIZE             ULL(0xD000)

#define PLATFORM_MAX_CPUS_PER_CLUSTER   U(4)
#define PLATFORM_CLUSTER_COUNT          U(1)
#define PLATFORM_CLUSTER0_CORE_COUNT    PLATFORM_MAX_CPUS_PER_CLUSTER
#define PLATFORM_CORE_COUNT             PLATFORM_CLUSTER0_CORE_COUNT

#define RPI_PRIMARY_CPU                 U(0)

#define PLAT_MAX_PWR_LVL                MPIDR_AFFLVL1
#define PLAT_NUM_PWR_DOMAINS            (PLATFORM_CLUSTER_COUNT + PLATFORM_CORE_COUNT)

#define PLAT_MAX_RET_STATE              U(1)
#define PLAT_MAX_OFF_STATE              U(2)

#define PLAT_LOCAL_STATE_RUN            U(0)
#define PLAT_LOCAL_STATE_RET            U(1)
#define PLAT_LOCAL_STATE_OFF            U(2)

#define PLAT_LOCAL_PSTATE_WIDTH         U(4)
#define PLAT_LOCAL_PSTATE_MASK          ((U(1) << PLAT_LOCAL_PSTATE_WIDTH) - 1)

#define CACHE_WRITEBACK_SHIFT           U(6)
#define CACHE_WRITEBACK_GRANULE         (U(1) << CACHE_WRITEBACK_SHIFT)

#define DEVICE0_BASE                    RPI_IO_BASE
#define DEVICE0_SIZE                    RPI_IO_SIZE

#define PLAT_RPI3_TM_ENTRYPOINT         0x100
#define PLAT_RPI3_TM_ENTRYPOINT_SIZE    ULL(8)
#define PLAT_RPI3_TM_HOLD_BASE          (PLAT_RPI3_TM_ENTRYPOINT + PLAT_RPI3_TM_ENTRYPOINT_SIZE)
#define PLAT_RPI3_TM_HOLD_ENTRY_SIZE    ULL(8)
#define PLAT_RPI3_TM_HOLD_SIZE          (PLAT_RPI3_TM_HOLD_ENTRY_SIZE * PLATFORM_CORE_COUNT)
#define PLAT_RPI3_TRUSTED_MAILBOX_SIZE  (PLAT_RPI3_TM_ENTRYPOINT_SIZE + PLAT_RPI3_TM_HOLD_SIZE)

#define PLAT_RPI3_TM_HOLD_STATE_WAIT    ULL(0)
#define PLAT_RPI3_TM_HOLD_STATE_GO      ULL(1)
#define PLAT_RPI3_TM_HOLD_STATE_BSP_OFF ULL(2)

#define PLAT_MAX_BL31_SIZE              ULL(0x80000)

#define BL31_BASE                       ULL(0x00001000)
#define BL31_LIMIT                      ULL(0x0004FF00)
#define BL31_PROGBITS_LIMIT             ULL(0x0004FF00)
#define BL31_NOBITS_BASE                ULL(0x00060000)
#define BL31_NOBITS_LIMIT               ULL(0x000D0000)

#define SEC_SRAM_ID                     0
#define SEC_DRAM_ID                     1

#define PLAT_PHY_ADDR_SPACE_SIZE        (ULL(1) << 32)
#define PLAT_VIRT_ADDR_SPACE_SIZE       (ULL(1) << 32)

#define MAX_MMAP_REGIONS                16
#define MAX_XLAT_TABLES                 10

#define MAX_IO_DEVICES                  U(3)
#define MAX_IO_HANDLES                  U(4)
#define MAX_IO_BLOCK_DEVICES            U(1)

#if RPI_FTPM_TARGET_SOC == 0x2711
#define PLAT_RPI_MINI_UART_BASE         RPI4_MINI_UART_BASE
#define PLAT_RPI_PL011_UART_BASE        RPI4_PL011_UART_BASE
#define PLAT_RPI_PL011_UART_CLOCK       RPI4_PL011_UART_CLOCK
#define SYS_COUNTER_FREQ_IN_TICKS       ULL(54000000)
#else
#define PLAT_RPI_MINI_UART_BASE         RPI3_MINI_UART_BASE
#define PLAT_RPI_PL011_UART_BASE        RPI3_PL011_UART_BASE
#define PLAT_RPI_PL011_UART_CLOCK       RPI3_PL011_UART_CLOCK
#define SYS_COUNTER_FREQ_IN_TICKS       ULL(19200000)
#endif

#define PLAT_RPI_UART_BAUDRATE          ULL(115200)
#define PLAT_RPI_CRASH_UART_BASE        PLAT_RPI_MINI_UART_BASE

#endif /* PLATFORM_DEF_H */
