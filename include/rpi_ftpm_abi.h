/* SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause */
/*
 * rpi_ftpm_abi.h - Unified EL3 <-> Linux <-> Userspace ABI for rpi-ftpm
 *
 * Shared across:
 *   - EL3 TF-A BL31 (BCM2712 Pi 5, BCM2711 Pi 4, BCM2837 Pi 3 / Zero 2 W)
 *   - Bare-metal libftpm_el3 (ms-tpm-20-ref + wolfCrypt)
 *   - Linux DKMS driver (rpi_ftpm.ko)
 *   - Userspace NV sync daemon & admin CLI (rpi-ftpm-nvsyncd, rpi-ftpm-ctl)
 */

#ifndef RPI_FTPM_ABI_H
#define RPI_FTPM_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#ifndef __ASSEMBLER__
#if defined(__linux__) && defined(__STDC_HOSTED__) && (__STDC_HOSTED__ == 1)
#include <sys/ioctl.h>
#define RPI_FTPM_HAVE_IOCTL 1
#endif
#endif
#endif

/*
 * Unified Physical Memory Map (All 64-bit Raspberry Pi SoCs load Linux >= 0x00200000):
 *   0x00000000 .. 0x00000FFF : armstub8 header + PSCI hold-pen + S3 timer (4 KB)
 *   0x00001000 .. 0x0004FEFF : BL31 + libftpm_el3 PROGBITS (~316 KB, MT_SECURE)
 *   0x0004FF00 .. 0x0004FFFF : Provisioned install-seed & boot flags block (256 B, MT_SECURE)
 *   0x00050000 .. 0x00054FFF : Boot-preloaded Sealed NV Slot A (20 KB, MT_SECURE)
 *   0x00055000 .. 0x00059FFF : Boot-preloaded Sealed NV Slot B (20 KB, MT_SECURE)
 *   0x0005A000 .. 0x0005FFFF : Guard pad (24 KB, MT_SECURE)
 *   0x00060000 .. 0x000CFFFF : BL31 .bss / NOBITS (448 KB, MT_SECURE)
 *   0x000D0000 .. 0x000DFFFF : PTP 2.0 CRB Window (64 KB, MT_NON_CACHEABLE | MT_NS)
 *   0x000E0000 .. 0x000EFFFF : Encrypted NV Sync Window (64 KB, MT_NON_CACHEABLE | MT_NS)
 *   0x000F0000 .. 0x000FFFFF : TCG2 Crypto Agile Event Log (64 KB, MT_MEMORY | MT_NS)
 *   0x00100000 .. 0x0017FFFF : Relocated Patched FDT Window (512 KB, MT_MEMORY | MT_NS)
 */
#define RPI_FTPM_ATF_SECURE_BASE        0x00000000ULL
#define RPI_FTPM_ATF_SECURE_SIZE        0x000D0000ULL

#define RPI_FTPM_PROGBITS_LIMIT         0x0004FF00ULL
#define RPI_FTPM_BOOT_CFG_OFFSET        0x0004FF00U
#define RPI_FTPM_BOOT_CFG_SIZE          256U

#define RPI_FTPM_NV_RAW_SIZE            16384U
#define RPI_FTPM_NV_HDR_SIZE            4096U
#define RPI_FTPM_NV_SLOT_SIZE           (RPI_FTPM_NV_HDR_SIZE + RPI_FTPM_NV_RAW_SIZE) /* 20480 */

#define RPI_FTPM_SLOT_A_FILE_OFFSET     0x00050000U
#define RPI_FTPM_SLOT_B_FILE_OFFSET     0x00055000U
#define RPI_FTPM_ARMSTUB_TOTAL_SIZE     0x0005A000U /* 368,640 bytes */

#define RPI_FTPM_NOBITS_BASE            0x00060000ULL
#define RPI_FTPM_NOBITS_LIMIT           0x000D0000ULL

#define RPI_FTPM_CRB_BASE               0x000D0000ULL
#define RPI_FTPM_CRB_REGION_SIZE        0x00010000ULL

#define RPI_FTPM_NVSYNC_BASE            0x000E0000ULL
#define RPI_FTPM_NVSYNC_REGION_SIZE     0x00010000ULL

#define RPI_FTPM_EVENTLOG_BASE          0x000F0000ULL
#define RPI_FTPM_EVENTLOG_REGION_SIZE   0x00010000ULL

#define RPI_FTPM_RELOC_FDT_BASE         0x00100000ULL
#define RPI_FTPM_RELOC_FDT_MAXSZ        0x00080000U

/* ARM SiP Fast-Call SMCCC Function IDs */
#define RPI_FTPM_SMC32_TPM2_START       0x82000001U
#define RPI_FTPM_SMC64_TPM2_START       0xC2000001U
#define RPI_FTPM_SMC32_GET_INFO         0x82000002U
#define RPI_FTPM_SMC32_NV_SYNC          0x82000003U
#define RPI_FTPM_SMC32_ADMIN            0x82000004U

/* NV_SYNC sub-operations (x1) */
#define RPI_FTPM_NVSYNC_OP_STATUS       0U
#define RPI_FTPM_NVSYNC_OP_ACK          1U
#define RPI_FTPM_NVSYNC_OP_FORCE_STAGE  2U

/* ADMIN sub-operations (x1, x2 = magic) */
#define RPI_FTPM_ADMIN_OP_FACTORY_RESET 1U
#define RPI_FTPM_ADMIN_OP_LOCK_RESET    2U
#define RPI_FTPM_ADMIN_MAGIC            0x52504654U /* "RPFT" */

/* ABI Version & SoC Identifiers */
#define RPI_FTPM_ABI_VERSION            0x00010000U
#define RPI_FTPM_SOC_BCM2712            0x2712U
#define RPI_FTPM_SOC_BCM2711            0x2711U
#define RPI_FTPM_SOC_BCM2837            0x2837U

/* Key-binding & boot status flags returned by RPI_FTPM_SMC32_GET_INFO (x3) */
#define RPI_FTPM_FLAG_SERIAL_BOUND      (1U << 0)
#define RPI_FTPM_FLAG_SEED_BOUND        (1U << 1)
#define RPI_FTPM_FLAG_OTP_HMAC_BOUND    (1U << 2)
#define RPI_FTPM_FLAG_NV_RESTORED       (1U << 3)
#define RPI_FTPM_FLAG_MEASURED_BOOT     (1U << 4)
#define RPI_FTPM_FLAG_RESET_LOCKED      (1U << 5)
#define RPI_FTPM_FLAG_BOOT_WDOG_ARMED   (1U << 6)

/* PTP 2.0 CRB Register Offsets within RPI_FTPM_CRB_BASE */
#define RPI_CRB_LOC_STATE               0x00U
#define RPI_CRB_LOC_CTRL                0x08U
#define RPI_CRB_LOC_STS                 0x0CU
#define RPI_CRB_INTF_ID                 0x30U
#define RPI_CRB_VID_DID                 0x34U
#define RPI_CRB_CTRL_REQ                0x40U
#define RPI_CRB_CTRL_STS                0x44U
#define RPI_CRB_CTRL_CANCEL             0x48U
#define RPI_CRB_CTRL_START              0x4CU
#define RPI_CRB_CTRL_INT_EN             0x50U
#define RPI_CRB_CTRL_INT_STS            0x54U
#define RPI_CRB_CTRL_CMD_SIZE           0x58U
#define RPI_CRB_CTRL_CMD_PA_LO          0x5CU
#define RPI_CRB_CTRL_CMD_PA_HI          0x60U
#define RPI_CRB_CTRL_RSP_SIZE           0x64U
#define RPI_CRB_CTRL_RSP_PA_LO          0x68U
#define RPI_CRB_CTRL_RSP_PA_HI          0x6CU
#define RPI_CRB_DATA_BUFFER_OFF         0x80U
#define RPI_CRB_DATA_BUFFER_SIZE        0xF80U /* 3968 bytes */

/* Provisioned Boot Configuration Block @ 0x0004FF00 (256 bytes) */
#define RPI_FTPM_BOOT_CFG_MAGIC         0x474643424D505452ULL /* "RTPMBCFG" */
#define RPI_FTPM_BOOT_FLAG_ARM_WDOG     (1U << 0)

/* Sealed NV Slot Magic & Version */
#define RPI_FTPM_SLOT_MAGIC             0x32564E4D50544950ULL /* "PITPMNV2" */
#define RPI_FTPM_SLOT_VERSION           2U

/* Shared NV Sync Window Magic @ 0x000E0000 */
#define RPI_FTPM_NVSYNC_MAGIC           0x434E5953564E5450ULL /* "PTNVSYNC" */

#ifndef __ASSEMBLER__

struct rpi_ftpm_boot_cfg {
	uint64_t magic;            /* RPI_FTPM_BOOT_CFG_MAGIC */
	uint32_t version;          /* 1 */
	uint32_t flags;            /* RPI_FTPM_BOOT_FLAG_* */
	uint32_t wdog_timeout_sec; /* Default 45 when ARM_WDOG set */
	uint32_t reserved0;
	uint8_t  install_seed[32]; /* 256-bit TRNG installation secret */
	uint8_t  reserved[256 - 56];
} __attribute__((packed));

struct rpi_ftpm_nv_slot_hdr {
	uint64_t magic;            /* RPI_FTPM_SLOT_MAGIC */
	uint32_t version;          /* RPI_FTPM_SLOT_VERSION */
	uint32_t payload_size;     /* RPI_FTPM_NV_RAW_SIZE (16384) */
	uint64_t seq;              /* Monotonic sequence >= 1 */
	uint32_t soc_id;           /* 0x2712 / 0x2711 / 0x2837 */
	uint32_t key_flags;        /* Binding flags active when sealed */
	uint8_t  salt[16];         /* Per-write TRNG salt */
	uint8_t  iv[16];           /* Per-write TRNG AES-256-CTR IV */
	uint8_t  hmac[32];         /* HMAC-SHA256 over [0..63) + 16KB ciphertext */
	uint8_t  pad[4096 - 96];
} __attribute__((packed));

/* Shared memory layout at RPI_FTPM_NVSYNC_BASE (0x000E0000) */
struct rpi_ftpm_nvsync_shm {
	uint64_t magic;            /* RPI_FTPM_NVSYNC_MAGIC */
	uint64_t staged_seq;       /* Latest sealed sequence staged in slot_data */
	uint64_t synced_seq;       /* Latest sequence acknowledged persisted to disk */
	uint32_t target_slot;      /* 0 = Slot A (odd seq), 1 = Slot B (even seq) */
	uint32_t slot_size;        /* RPI_FTPM_NV_SLOT_SIZE (20480) */
	uint32_t soc_id;           /* 0x2712 / 0x2711 / 0x2837 */
	uint32_t flags;            /* RPI_FTPM_FLAG_* */
	uint8_t  hdr_pad[4096 - 40];
	uint8_t  slot_data[RPI_FTPM_NV_SLOT_SIZE]; /* 20480-byte sealed slot */
} __attribute__((packed));

/* Linux /dev/rpi-ftpm-nv ioctl interface */
struct rpi_ftpm_status_ioc {
	uint32_t abi_version;
	uint32_t soc_id;
	uint32_t flags;
	uint32_t target_slot;
	uint64_t staged_seq;
	uint64_t synced_seq;
};

#if defined(__KERNEL__) || defined(RPI_FTPM_HAVE_IOCTL)
#define RPI_FTPM_IOC_MAGIC              'T'
#define RPI_FTPM_IOC_GET_STATUS         _IOR(RPI_FTPM_IOC_MAGIC, 0x01, struct rpi_ftpm_status_ioc)
#define RPI_FTPM_IOC_ACK_NV             _IOW(RPI_FTPM_IOC_MAGIC, 0x02, uint64_t)
#define RPI_FTPM_IOC_FORCE_STAGE        _IOR(RPI_FTPM_IOC_MAGIC, 0x03, struct rpi_ftpm_status_ioc)
#define RPI_FTPM_IOC_FACTORY_RESET      _IO(RPI_FTPM_IOC_MAGIC,  0x04)
#define RPI_FTPM_IOC_LOCK_RESET         _IO(RPI_FTPM_IOC_MAGIC,  0x05)
#endif

#endif /* !__ASSEMBLER__ */
#endif /* RPI_FTPM_ABI_H */
