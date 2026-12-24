/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * rpi_ftpm_el3_svc.c - Unified EL3 TrustZone fTPM 2.0 Service for Raspberry Pi
 *
 * Targets:
 *   - RPI_FTPM_SOC_BCM2712 (0x2712): Pi 5, Pi 500, CM5
 *   - RPI_FTPM_SOC_BCM2711 (0x2711): Pi 4B, Pi 400, CM4, CM4S
 *   - RPI_FTPM_SOC_BCM2837 (0x2837): Pi 3B/3B+/3A+, Zero 2 W, CM3, Pi 2 v1.2
 */

#include <stdint.h>
#include <string.h>

#include <arch_helpers.h>
#include <common/bl_common.h>
#include <common/debug.h>
#include <common/fdt_fixup.h>
#include <common/runtime_svc.h>
#include <lib/mmio.h>
#include <lib/spinlock.h>
#include <libfdt.h>
#include <plat/common/platform.h>
#include <platform_def.h>
#include <smccc_helpers.h>

#include "../../ftpm-el3/plat/rpi_ftpm_el3.h"

#ifndef RPI_FTPM_TARGET_SOC
#error "RPI_FTPM_TARGET_SOC must be defined (0x2712, 0x2711, or 0x2837)"
#endif

#if RPI_FTPM_TARGET_SOC == 0x2712
#define SOC_MBOX_BASE           ULL(0x107c013880)
#define SOC_PM_BASE             ULL(0x107d200000)
#define SOC_RNG_TYPE            RPI_FTPM_RNG_IPROC200
#define SOC_RNG_BASE            ULL(0x107d208000)
#define SOC_HAS_RPIFWCRYPTO     1
#elif RPI_FTPM_TARGET_SOC == 0x2711
#define SOC_MBOX_BASE           ULL(0xfe00b880)
#define SOC_PM_BASE             ULL(0xfe100000)
#define SOC_RNG_TYPE            RPI_FTPM_RNG_IPROC200
#define SOC_RNG_BASE            ULL(0xfe104000)
#define SOC_HAS_RPIFWCRYPTO     0
#elif RPI_FTPM_TARGET_SOC == 0x2837
#define SOC_MBOX_BASE           ULL(0x3f00b880)
#define SOC_PM_BASE             ULL(0x3f100000)
#define SOC_RNG_TYPE            RPI_FTPM_RNG_BCM2835
#define SOC_RNG_BASE            ULL(0x3f104000)
#define SOC_HAS_RPIFWCRYPTO     0
#else
#error "Unsupported RPI_FTPM_TARGET_SOC value"
#endif

/* Broadcom PM Watchdog registers (max 20-bit counter @ 65536 Hz = ~16.0s) */
#define PM_RSTC_OFF             U(0x1C)
#define PM_WDOG_OFF             U(0x24)
#define PM_PASSWORD             U(0x5A000000)
#define PM_RSTC_WRCFG_MASK      U(0x00000030)
#define PM_RSTC_WRCFG_FULL_RST  U(0x00000020)
#define PM_WDOG_MAX_TICKS       U(0x000FFFFF)

/* VideoCore Property Mailbox (cold-boot only, zero runtime contention) */
#define MBOX_READ_OFF           U(0x00)
#define MBOX_STATUS_OFF         U(0x18)
#define MBOX_WRITE_OFF          U(0x20)
#define MBOX_STATUS_FULL        (1U << 31)
#define MBOX_STATUS_EMPTY       (1U << 30)
#define MBOX_CHAN_PROP          U(8)
#define MBOX_DMA_BUS_OFFSET     U(0xC0000000)

#define MBOX_TAG_GET_BOARD_REV      U(0x00010002)
#define MBOX_TAG_GET_BOARD_SERIAL   U(0x00010004)
#define MBOX_TAG_CRYPTO_KEY_STATUS  U(0x00030090)
#define MBOX_TAG_CRYPTO_HMAC_SHA256 U(0x00030092)

/* TCG2 Event Log types */
#define EV_PLATFORM_CONFIG_FLAGS    U(0x00000001)
#define EV_S_CRTM_CONTENTS          U(0x00000008)
#define EV_IPL                      U(0x0000000D)

#define TICKS_PER_MS                (SYS_COUNTER_FREQ_IN_TICKS / ULL(1000))

static spinlock_t s_ftpm_lock;
static uint8_t    s_el3_cmd_buf[RPI_CRB_DATA_BUFFER_SIZE] __aligned(16);
static uint8_t    s_last_nv_sha256[32];
static uint64_t   s_active_seq;
static uint64_t   s_staged_seq;
static uint64_t   s_synced_seq;
static uint32_t   s_info_flags;
static int        s_wdog_armed;

/*
 * Override TF-A's default infinite wfi() panic loop so an unexpected EL3
 * fault records diagnostic syndrome registers at 0x000E0F00 and cleanly
 * resets the SoC via PM_WDOG rather than leaving one CPU wedged in EL3.
 */
void __dead2 plat_panic_handler(void)
{
	volatile uint64_t *diag =
		(volatile uint64_t *)(uintptr_t)(RPI_FTPM_NVSYNC_BASE + 0xF00U);
	uint64_t esr, elr, far_v, sp_v, mpidr;
	uint32_t rstc;

	__asm__ volatile("mrs %0, esr_el3"   : "=r"(esr));
	__asm__ volatile("mrs %0, elr_el3"   : "=r"(elr));
	__asm__ volatile("mrs %0, far_el3"   : "=r"(far_v));
	__asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
	__asm__ volatile("mov %0, sp"        : "=r"(sp_v));

	diag[0] = 0xDEADCAFE52504654ULL;
	diag[1] = esr;
	diag[2] = elr;
	diag[3] = far_v;
	diag[4] = sp_v;
	diag[5] = mpidr;
	dsbsy();

	for (volatile uint64_t i = 0; i < 200000000ULL; i++) {
		__asm__ volatile("nop");
	}

	mmio_write_32(SOC_PM_BASE + PM_WDOG_OFF, PM_PASSWORD | 10U);
	rstc = mmio_read_32(SOC_PM_BASE + PM_RSTC_OFF);
	rstc &= ~PM_RSTC_WRCFG_MASK;
	rstc |= PM_PASSWORD | PM_RSTC_WRCFG_FULL_RST;
	mmio_write_32(SOC_PM_BASE + PM_RSTC_OFF, rstc);
	dsbsy();
	for (;;) {
		wfi();
	}
}

static void secure_wipe(volatile void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len-- > 0) {
		*p++ = 0;
	}
}

static void rpi_ftpm_wdog_kick(void)
{
	uint32_t rstc;

	if (!s_wdog_armed) {
		return;
	}
	mmio_write_32(SOC_PM_BASE + PM_WDOG_OFF, PM_PASSWORD | PM_WDOG_MAX_TICKS);
	rstc = mmio_read_32(SOC_PM_BASE + PM_RSTC_OFF);
	rstc &= ~PM_RSTC_WRCFG_MASK;
	rstc |= PM_PASSWORD | PM_RSTC_WRCFG_FULL_RST;
	mmio_write_32(SOC_PM_BASE + PM_RSTC_OFF, rstc);
	dsbsy();
}

/*
 * Pre-MMU hardware watchdog hook invoked at the very start of
 * bl31_early_platform_setup2() so even an early MMU/GIC/UART fault during a
 * headless SSH tryboot automatically resets back to stock config.txt in 16s.
 */
void rpi_ftpm_el3_early_wdog(void)
{
	const volatile struct rpi_ftpm_boot_cfg *bcfg =
		(const volatile struct rpi_ftpm_boot_cfg *)(uintptr_t)RPI_FTPM_BOOT_CFG_OFFSET;

	if (bcfg->magic == RPI_FTPM_BOOT_CFG_MAGIC &&
	    bcfg->version == 1U &&
	    (bcfg->flags & RPI_FTPM_BOOT_FLAG_ARM_WDOG) != 0U) {
		uint32_t rstc;

		mmio_write_32(SOC_PM_BASE + PM_WDOG_OFF, PM_PASSWORD | PM_WDOG_MAX_TICKS);
		rstc = mmio_read_32(SOC_PM_BASE + PM_RSTC_OFF);
		rstc &= ~PM_RSTC_WRCFG_MASK;
		rstc |= PM_PASSWORD | PM_RSTC_WRCFG_FULL_RST;
		mmio_write_32(SOC_PM_BASE + PM_RSTC_OFF, rstc);
		dsbsy();
	}
}

/*
 * Cold-boot-only VPU mailbox helper using RPI_FTPM_NVSYNC_BASE (0x000E0000,
 * mapped MT_NON_CACHEABLE | MT_NS) as temporary bounce buffer before Linux runs.
 */
static int rpi_ftpm_cold_mbox_call(uint32_t timeout_ms)
{
	volatile uint32_t *buf = (volatile uint32_t *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;
	uint32_t bus_addr = MBOX_DMA_BUS_OFFSET | (uint32_t)RPI_FTPM_NVSYNC_BASE | MBOX_CHAN_PROP;
	uint64_t start;
	uint64_t timeout_ticks = (uint64_t)timeout_ms * TICKS_PER_MS;
	uint64_t drain_ticks   = ULL(50) * TICKS_PER_MS;

	start = read_cntpct_el0();
	while ((mmio_read_32(SOC_MBOX_BASE + MBOX_STATUS_OFF) & MBOX_STATUS_EMPTY) == 0U) {
		(void)mmio_read_32(SOC_MBOX_BASE + MBOX_READ_OFF);
		if ((read_cntpct_el0() - start) >= drain_ticks) {
			break;
		}
	}

	start = read_cntpct_el0();
	while ((mmio_read_32(SOC_MBOX_BASE + MBOX_STATUS_OFF) & MBOX_STATUS_FULL) != 0U) {
		if ((read_cntpct_el0() - start) >= drain_ticks) {
			return -1;
		}
	}

	dsbsy();
	mmio_write_32(SOC_MBOX_BASE + MBOX_WRITE_OFF, bus_addr);
	dsbsy();

	start = read_cntpct_el0();
	for (;;) {
		if ((mmio_read_32(SOC_MBOX_BASE + MBOX_STATUS_OFF) & MBOX_STATUS_EMPTY) == 0U) {
			uint32_t resp = mmio_read_32(SOC_MBOX_BASE + MBOX_READ_OFF);

			if ((resp & 0xFU) == MBOX_CHAN_PROP) {
				dsbsy();
				return (buf[1] == 0x80000000U) ? 0 : -1;
			}
		}
		if ((read_cntpct_el0() - start) >= timeout_ticks) {
			return -1;
		}
	}
}

static uint64_t cold_get_board_serial(void)
{
	volatile uint32_t *buf = (volatile uint32_t *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;

	buf[0] = 8U * 4U;
	buf[1] = 0U;
	buf[2] = MBOX_TAG_GET_BOARD_SERIAL;
	buf[3] = 8U;
	buf[4] = 0U;
	buf[5] = 0U;
	buf[6] = 0U;
	buf[7] = 0U;
	if (rpi_ftpm_cold_mbox_call(100U) == 0) {
		return ((uint64_t)buf[6] << 32) | buf[5];
	}
	return 0ULL;
}

static uint32_t cold_get_board_rev(void)
{
	volatile uint32_t *buf = (volatile uint32_t *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;

	buf[0] = 7U * 4U;
	buf[1] = 0U;
	buf[2] = MBOX_TAG_GET_BOARD_REV;
	buf[3] = 4U;
	buf[4] = 0U;
	buf[5] = 0U;
	buf[6] = 0U;
	if (rpi_ftpm_cold_mbox_call(100U) == 0) {
		return buf[5];
	}
	return 0U;
}

#if SOC_HAS_RPIFWCRYPTO
static int cold_try_rpifwcrypto_hmac(uint64_t board_serial, uint8_t out_hmac[32])
{
	volatile uint32_t *buf = (volatile uint32_t *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;
	static const char label[20] = "RPI-FTPM-EL3-OTP-V2";
	uint8_t msg[28];

	/* 1. Probe key_id = 1 status cleanly without modifying OTP */
	buf[0] = 8U * 4U;
	buf[1] = 0U;
	buf[2] = MBOX_TAG_CRYPTO_KEY_STATUS;
	buf[3] = 8U;
	buf[4] = 8U;
	buf[5] = 0U; /* flags */
	buf[6] = 1U; /* key_id = 1 */
	buf[7] = 0U;
	if (rpi_ftpm_cold_mbox_call(100U) != 0 || (buf[4] & 0x80000000U) == 0U) {
		return -1;
	}

	/* 2. Request HMAC-SHA256(OTP_KEY_1, label || board_serial_le64) */
	memcpy(msg, label, 20U);
	for (unsigned int i = 0; i < 8U; i++) {
		msg[20U + i] = (uint8_t)((board_serial >> (i * 8U)) & 0xFFU);
	}

	memset((void *)buf, 0, 128U);
	buf[0] = 20U + 12U + 64U + 4U; /* hdr(20) + req_hdr(12) + msg_buf(64) + end(4) = 100 */
	buf[1] = 0U;
	buf[2] = MBOX_TAG_CRYPTO_HMAC_SHA256;
	buf[3] = 12U + 64U;
	buf[4] = 12U + 28U;
	buf[5] = 0U;  /* flags */
	buf[6] = 1U;  /* key_id = 1 */
	buf[7] = 28U; /* message length */
	memcpy((void *)&buf[8], msg, sizeof(msg));
	buf[24] = 0U; /* end tag */

	if (rpi_ftpm_cold_mbox_call(150U) == 0 &&
	    (buf[4] & 0x80000000U) != 0U &&
	    buf[5] == 0U &&   /* status == 0 */
	    buf[6] == 32U) {  /* hmac length == 32 */
		memcpy(out_hmac, (const void *)&buf[7], 32U);
		return 0;
	}
	return -1;
}
#endif

static void nvsync_shm_init(void)
{
	struct rpi_ftpm_nvsync_shm *shm =
		(struct rpi_ftpm_nvsync_shm *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;

	memset(shm, 0, sizeof(*shm));
	shm->magic       = RPI_FTPM_NVSYNC_MAGIC;
	shm->staged_seq  = 0ULL;
	shm->synced_seq  = s_synced_seq;
	shm->target_slot = 0U;
	shm->slot_size   = RPI_FTPM_NV_SLOT_SIZE;
	shm->soc_id      = RPI_FTPM_TARGET_SOC;
	shm->flags       = s_info_flags;
	dsbsy();
}

static int stage_nv_if_dirty_locked(int force)
{
	struct rpi_ftpm_nvsync_shm *shm =
		(struct rpi_ftpm_nvsync_shm *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;
	uint8_t cur_sha[32];
	uint64_t next_seq;

	if (!force && !rpi_ftpm_is_nv_dirty()) {
		return 0;
	}

	rpi_ftpm_digest_nv(cur_sha);
	if (!force && s_active_seq > 0ULL &&
	    memcmp(cur_sha, s_last_nv_sha256, sizeof(cur_sha)) == 0) {
		rpi_ftpm_clear_nv_dirty();
		return 0;
	}

	next_seq = s_active_seq + 1ULL;
	if (rpi_ftpm_seal_nv(next_seq, shm->slot_data) != 0) {
		return -1;
	}

	s_active_seq = next_seq;
	s_staged_seq = next_seq;
	memcpy(s_last_nv_sha256, cur_sha, sizeof(cur_sha));

	/* odd seq -> Slot A (0), even seq -> Slot B (1) */
	shm->target_slot = ((next_seq & 1ULL) != 0ULL) ? 0U : 1U;
	shm->slot_size   = RPI_FTPM_NV_SLOT_SIZE;
	shm->soc_id      = RPI_FTPM_TARGET_SOC;
	shm->flags       = s_info_flags;
	dsbsy();
	shm->staged_seq  = next_seq;
	dsbsy();
	return 0;
}

void rpi_ftpm_crb_init_regs(void)
{
	memset((void *)(uintptr_t)RPI_FTPM_CRB_BASE, 0, RPI_FTPM_CRB_REGION_SIZE);

	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STATE, 0x00000083U);
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STS,   0x00000001U);
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_INTF_ID,   0x000A5A11U);
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_VID_DID,   0x00011414U);

	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_CMD_SIZE, RPI_CRB_DATA_BUFFER_SIZE);
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_CMD_PA_LO,
		      (uint32_t)(RPI_FTPM_CRB_BASE + RPI_CRB_DATA_BUFFER_OFF));
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_CMD_PA_HI, 0U);

	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_RSP_SIZE, RPI_CRB_DATA_BUFFER_SIZE);
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_RSP_PA_LO,
		      (uint32_t)(RPI_FTPM_CRB_BASE + RPI_CRB_DATA_BUFFER_OFF));
	mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_RSP_PA_HI, 0U);
	dsbsy();
}

static uint64_t rpi_ftpm_handle_tpm2_start(uint64_t ns_ent0, uint64_t ns_ent1)
{
	uint32_t loc_ctrl, ctrl_req, ctrl_start;
	uint64_t pending_seq;

	spin_lock(&s_ftpm_lock);
	rpi_ftpm_mix_ns_entropy(ns_ent0, ns_ent1);

	loc_ctrl = mmio_read_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_CTRL);
	if ((loc_ctrl & 0x1U) != 0U) {
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STS,   0x1U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STATE, 0x83U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_CTRL,  0U);
	} else if ((loc_ctrl & 0x2U) != 0U) {
		secure_wipe((void *)(uintptr_t)(RPI_FTPM_CRB_BASE + RPI_CRB_DATA_BUFFER_OFF),
			    RPI_CRB_DATA_BUFFER_SIZE);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STS,   0x0U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_STATE, 0x81U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_LOC_CTRL,  0U);
	}

	ctrl_req = mmio_read_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_REQ);
	if ((ctrl_req & 0x1U) != 0U) {
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_STS, 0x0U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_REQ, 0U);
	} else if ((ctrl_req & 0x2U) != 0U) {
		secure_wipe((void *)(uintptr_t)(RPI_FTPM_CRB_BASE + RPI_CRB_DATA_BUFFER_OFF),
			    RPI_CRB_DATA_BUFFER_SIZE);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_STS, 0x2U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_REQ, 0U);
	}

	ctrl_start = mmio_read_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_START);
	if ((ctrl_start & 0x1U) != 0U) {
		uint8_t *buf = (uint8_t *)(uintptr_t)(RPI_FTPM_CRB_BASE + RPI_CRB_DATA_BUFFER_OFF);
		uint32_t cmd_len = ((uint32_t)buf[2] << 24) |
				   ((uint32_t)buf[3] << 16) |
				   ((uint32_t)buf[4] << 8)  |
				    (uint32_t)buf[5];

		if (cmd_len >= 10U && cmd_len <= RPI_CRB_DATA_BUFFER_SIZE) {
			uint32_t resp_len = 0;

			/*
			 * Copy request into 16-byte-aligned Secure cacheable RAM before
			 * executing to prevent Non-Secure TOCTOU double-fetches and avoid
			 * unaligned accesses on MT_NON_CACHEABLE memory.
			 */
			memcpy(s_el3_cmd_buf, buf, cmd_len);
			if (cmd_len < RPI_CRB_DATA_BUFFER_SIZE) {
				memset(s_el3_cmd_buf + cmd_len, 0,
				       RPI_CRB_DATA_BUFFER_SIZE - cmd_len);
			}
			rpi_ftpm_exec(0, s_el3_cmd_buf, cmd_len,
				      RPI_CRB_DATA_BUFFER_SIZE, &resp_len);
			if (resp_len > RPI_CRB_DATA_BUFFER_SIZE) {
				resp_len = RPI_CRB_DATA_BUFFER_SIZE;
			}
			if (resp_len > 0U) {
				memcpy(buf, s_el3_cmd_buf, resp_len);
			}
			if (resp_len < RPI_CRB_DATA_BUFFER_SIZE) {
				secure_wipe(buf + resp_len, RPI_CRB_DATA_BUFFER_SIZE - resp_len);
			}
			secure_wipe(s_el3_cmd_buf, sizeof(s_el3_cmd_buf));
			if (rpi_ftpm_is_nv_dirty()) {
				(void)stage_nv_if_dirty_locked(0);
			}
		} else {
			static const uint8_t err_rsp[10] = {
				0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x42
			};
			memcpy(buf, err_rsp, sizeof(err_rsp));
			secure_wipe(buf + sizeof(err_rsp),
				    RPI_CRB_DATA_BUFFER_SIZE - sizeof(err_rsp));
		}

		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_STS,    0x0U);
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_CANCEL, 0x0U);
		dsbsy();
		mmio_write_32(RPI_FTPM_CRB_BASE + RPI_CRB_CTRL_START,  0x0U);
		dsbsy();
	}

	pending_seq = (s_staged_seq > s_synced_seq) ? s_staged_seq : 0ULL;
	spin_unlock(&s_ftpm_lock);
	return pending_seq;
}

static uintptr_t rpi_ftpm_sip_handler(uint32_t smc_fid, u_register_t x1,
				      u_register_t x2, u_register_t x3,
				      u_register_t x4, void *cookie,
				      void *handle, u_register_t flags)
{
	struct rpi_ftpm_nvsync_shm *shm =
		(struct rpi_ftpm_nvsync_shm *)(uintptr_t)RPI_FTPM_NVSYNC_BASE;

	(void)x3;
	(void)x4;
	(void)cookie;
	(void)flags;

	switch (smc_fid) {
	case RPI_FTPM_SMC32_TPM2_START:
	case RPI_FTPM_SMC64_TPM2_START: {
		uint64_t pending_seq = rpi_ftpm_handle_tpm2_start((uint64_t)x1, (uint64_t)x2);

		SMC_RET2(handle, 0, (u_register_t)pending_seq);
	}

	case RPI_FTPM_SMC32_GET_INFO:
		SMC_RET4(handle, 0,
			 (u_register_t)((RPI_FTPM_ABI_VERSION & 0xFFFF0000U) | RPI_FTPM_TARGET_SOC),
			 (u_register_t)s_active_seq,
			 (u_register_t)s_info_flags);

	case RPI_FTPM_SMC32_NV_SYNC: {
		uint64_t out_staged, out_synced;
		uint32_t out_slot;
		int rc = 0;

		spin_lock(&s_ftpm_lock);
		if (x1 == RPI_FTPM_NVSYNC_OP_ACK) {
			if (x2 >= s_synced_seq && x2 <= s_staged_seq) {
				s_synced_seq    = (uint64_t)x2;
				shm->synced_seq = s_synced_seq;
				dsbsy();
			}
		} else if (x1 == RPI_FTPM_NVSYNC_OP_FORCE_STAGE) {
			rc = stage_nv_if_dirty_locked(1);
		}
		out_staged = s_staged_seq;
		out_synced = s_synced_seq;
		out_slot   = shm->target_slot;
		spin_unlock(&s_ftpm_lock);

		SMC_RET4(handle, (rc == 0) ? 0 : (u_register_t)-1,
			 (u_register_t)out_staged,
			 (u_register_t)out_synced,
			 (u_register_t)out_slot);
	}

	case RPI_FTPM_SMC32_ADMIN: {
		int rc = -1;
		uint64_t out_staged = 0ULL;

		if ((uint32_t)x2 != RPI_FTPM_ADMIN_MAGIC) {
			SMC_RET1(handle, (u_register_t)-1);
		}
		spin_lock(&s_ftpm_lock);
		if (x1 == RPI_FTPM_ADMIN_OP_LOCK_RESET) {
			s_info_flags |= RPI_FTPM_FLAG_RESET_LOCKED;
			shm->flags    = s_info_flags;
			dsbsy();
			rc = 0;
		} else if (x1 == RPI_FTPM_ADMIN_OP_FACTORY_RESET &&
			   (s_info_flags & RPI_FTPM_FLAG_RESET_LOCKED) == 0U) {
			rpi_ftpm_factory_reset();
			(void)rpi_ftpm_boot_startup_and_selftest();
			rc = stage_nv_if_dirty_locked(1);
		}
		out_staged = s_staged_seq;
		spin_unlock(&s_ftpm_lock);
		SMC_RET2(handle, (rc == 0) ? 0 : (u_register_t)-1, (u_register_t)out_staged);
	}

	default:
		SMC_RET1(handle, SMC_UNK);
	}
}

DECLARE_RT_SVC(
	rpi_ftpm_sip_svc,
	OEN_SIP_START,
	OEN_SIP_END,
	SMC_TYPE_FAST,
	NULL,
	rpi_ftpm_sip_handler
);

/* FDT helpers for dynamic 1-cell or 2-cell address/size encoding */
static int encode_reg_cells(uint32_t *out, int acells, int scells, uint64_t addr, uint64_t size)
{
	int idx = 0;

	if (acells == 2) {
		out[idx++] = cpu_to_fdt32((uint32_t)(addr >> 32));
		out[idx++] = cpu_to_fdt32((uint32_t)addr);
	} else if (acells == 1) {
		out[idx++] = cpu_to_fdt32((uint32_t)addr);
	} else {
		return -1;
	}

	if (scells == 2) {
		out[idx++] = cpu_to_fdt32((uint32_t)(size >> 32));
		out[idx++] = cpu_to_fdt32((uint32_t)size);
	} else if (scells == 1) {
		out[idx++] = cpu_to_fdt32((uint32_t)size);
	} else {
		return -1;
	}
	return idx * 4;
}

static uint64_t read_fdt_prop_addr(const void *prop, int len)
{
	const uint32_t *p = (const uint32_t *)prop;

	if (len == 8) {
		return ((uint64_t)fdt32_to_cpu(p[0]) << 32) | fdt32_to_cpu(p[1]);
	}
	if (len == 4) {
		return (uint64_t)fdt32_to_cpu(p[0]);
	}
	return 0ULL;
}

static void remove_spintable_memreserve(void *dtb)
{
	int regions = fdt_num_mem_rsv(dtb);

	for (int i = 0; i < regions; i++) {
		uint64_t addr = 0, size = 0;

		if (fdt_get_mem_rsv(dtb, i, &addr, &size) != 0 || size == 0U) {
			return;
		}
		if (addr == 0ULL && size <= 0x80000ULL) {
			(void)fdt_del_mem_rsv(dtb, i);
			return;
		}
	}
}

static int upsert_reserved_node(void *dtb, int rmem_off, int acells, int scells,
				const char *name, uint64_t base, uint64_t size,
				uint32_t phandle)
{
	uint32_t reg_cells[4];
	int reg_bytes = encode_reg_cells(reg_cells, acells, scells, base, size);
	int node;

	if (reg_bytes <= 0) {
		return -1;
	}
	node = fdt_subnode_offset(dtb, rmem_off, name);
	if (node < 0) {
		node = fdt_add_subnode(dtb, rmem_off, name);
		if (node < 0) {
			return node;
		}
	}
	if (fdt_setprop(dtb, node, "reg", reg_cells, reg_bytes) < 0) {
		return -1;
	}
	if (fdt_setprop_empty(dtb, node, "no-map") < 0) {
		return -1;
	}
	if (phandle != 0U) {
		if (fdt_setprop_u32(dtb, node, "phandle", phandle) < 0) {
			return -1;
		}
	}
	return node;
}

static uintptr_t rpi_ftpm_patch_fdt(const void *src_dtb, uintptr_t kernel_pa)
{
	void *dtb;
	uint32_t open_sz;
	int root_acells, root_scells, rmem_off, rmem_acells, rmem_scells, ftpm_off;
	uint32_t max_ph = 0U, log_ph;
	uint32_t ftpm_regs[8];
	int b0, b1;

	if (!src_dtb || fdt_check_header(src_dtb) != 0) {
		return (uintptr_t)src_dtb;
	}

	/*
	 * Relocate patched FDT into the dedicated Non-Secure window at
	 * 0x00100000..0x00180000 (below 0x00200000 Linux Image) because
	 * Raspberry Pi firmware packs initramfs immediately above src_dtb.
	 */
	if (kernel_pa >= (RPI_FTPM_RELOC_FDT_BASE + RPI_FTPM_RELOC_FDT_MAXSZ) &&
	    fdt_totalsize(src_dtb) + 16384U <= RPI_FTPM_RELOC_FDT_MAXSZ) {
		dtb     = (void *)(uintptr_t)RPI_FTPM_RELOC_FDT_BASE;
		open_sz = RPI_FTPM_RELOC_FDT_MAXSZ;
	} else {
		dtb     = (void *)src_dtb;
		open_sz = fdt_totalsize(src_dtb) + 8192U;
	}

	if (fdt_open_into(src_dtb, dtb, (int)open_sz) < 0) {
		ERROR("rpi-ftpm: fdt_open_into failed\n");
		return (uintptr_t)src_dtb;
	}

	remove_spintable_memreserve(dtb);

#if RPI_FTPM_TARGET_SOC != 0x2712
	if (fdt_path_offset(dtb, "/psci") < 0) {
		if (dt_add_psci_node(dtb)) {
			WARN("rpi-ftpm: Failed to add /psci node\n");
		}
		if (dt_add_psci_cpu_enable_methods(dtb)) {
			WARN("rpi-ftpm: Failed to switch CPUs to psci\n");
		}
	}
#if RPI_FTPM_TARGET_SOC == 0x2711
	{
		int gic_off = fdt_node_offset_by_compatible(dtb, 0, "arm,gic-400");

		if (gic_off >= 0) {
			uint32_t gic_int[3] = {
				cpu_to_fdt32(1U),
				cpu_to_fdt32(9U),
				cpu_to_fdt32(0x0f04U)
			};
			(void)fdt_setprop(dtb, gic_off, "interrupts", gic_int, sizeof(gic_int));
		}
	}
#endif
#endif

	root_acells = fdt_address_cells(dtb, 0);
	root_scells = fdt_size_cells(dtb, 0);
	if (root_acells < 1) root_acells = 1;
	if (root_scells < 1) root_scells = 1;

	if (fdt_find_max_phandle(dtb, &max_ph) < 0) {
		max_ph = 0x7000U;
	}
	log_ph = max_ph + 1U;

	rmem_off = fdt_path_offset(dtb, "/reserved-memory");
	if (rmem_off < 0) {
		rmem_off = fdt_add_subnode(dtb, 0, "reserved-memory");
		if (rmem_off >= 0) {
			(void)fdt_setprop_u32(dtb, rmem_off, "#address-cells", (uint32_t)root_acells);
			(void)fdt_setprop_u32(dtb, rmem_off, "#size-cells", (uint32_t)root_scells);
			(void)fdt_setprop_empty(dtb, rmem_off, "ranges");
		}
	}
	if (rmem_off >= 0) {
		rmem_acells = fdt_address_cells(dtb, rmem_off);
		rmem_scells = fdt_size_cells(dtb, rmem_off);
		if (rmem_acells < 1) rmem_acells = root_acells;
		if (rmem_scells < 1) rmem_scells = root_scells;

		(void)upsert_reserved_node(dtb, rmem_off, rmem_acells, rmem_scells,
					   "atf@0", RPI_FTPM_ATF_SECURE_BASE, RPI_FTPM_ATF_SECURE_SIZE, 0U);
		(void)upsert_reserved_node(dtb, rmem_off, rmem_acells, rmem_scells,
					   "ftpm_crb@d0000", RPI_FTPM_CRB_BASE, RPI_FTPM_CRB_REGION_SIZE, 0U);
		(void)upsert_reserved_node(dtb, rmem_off, rmem_acells, rmem_scells,
					   "ftpm_nvsync@e0000", RPI_FTPM_NVSYNC_BASE, RPI_FTPM_NVSYNC_REGION_SIZE, 0U);
		(void)upsert_reserved_node(dtb, rmem_off, rmem_acells, rmem_scells,
					   "ftpm_eventlog@f0000", RPI_FTPM_EVENTLOG_BASE, RPI_FTPM_EVENTLOG_REGION_SIZE, log_ph);
	}

	ftpm_off = fdt_subnode_offset(dtb, 0, "ftpm@d0000");
	if (ftpm_off < 0) {
		ftpm_off = fdt_add_subnode(dtb, 0, "ftpm@d0000");
	}
	if (ftpm_off >= 0) {
		b0 = encode_reg_cells(ftpm_regs, root_acells, root_scells,
				      RPI_FTPM_CRB_BASE, RPI_FTPM_CRB_REGION_SIZE);
		b1 = encode_reg_cells(&ftpm_regs[b0 / 4], root_acells, root_scells,
				      RPI_FTPM_NVSYNC_BASE, RPI_FTPM_NVSYNC_REGION_SIZE);
		(void)fdt_setprop_string(dtb, ftpm_off, "compatible", "raspberrypi,ftpm-crb");
		(void)fdt_setprop(dtb, ftpm_off, "reg", ftpm_regs, b0 + b1);
		(void)fdt_setprop(dtb, ftpm_off, "reg-names", "crb\0nvsync", 11);
		(void)fdt_setprop_u32(dtb, ftpm_off, "memory-region", log_ph);
		(void)fdt_setprop_u32(dtb, ftpm_off, "smc-func-id", RPI_FTPM_SMC32_TPM2_START);
		(void)fdt_setprop_u32(dtb, ftpm_off, "rpi,soc-id", RPI_FTPM_TARGET_SOC);
		(void)fdt_setprop_empty(dtb, ftpm_off, "powered-while-suspended");
		(void)fdt_setprop_string(dtb, ftpm_off, "status", "okay");
	}

	(void)fdt_pack(dtb);
	clean_dcache_range((uintptr_t)dtb, fdt_totalsize(dtb));
	return (uintptr_t)dtb;
}

static void rpi_ftpm_run_measured_boot(void *dtb, uintptr_t kernel_pa)
{
	void *log_buf = (void *)(uintptr_t)RPI_FTPM_EVENTLOG_BASE;
	int init_rc = rpi_ftpm_eventlog_init(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE);
	size_t log_off;
	uint8_t dig[32];

	if (init_rc < 0) {
		return;
	}
	log_off = (size_t)init_rc;

	/* 1. PCR[0]: BL31 + libftpm_el3 Secure Code & Rodata */
	if (rpi_ftpm_sha256((const void *)BL_CODE_BASE,
			    (size_t)(BL_RO_DATA_END - BL_CODE_BASE), dig) == 0) {
		(void)rpi_ftpm_measure_and_log(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE, &log_off,
					       0U, EV_S_CRTM_CONTENTS, dig, "rpi-ftpm-bl31");
	}

	/* 2. PCR[1], PCR[8], PCR[9]: Canonical FDT, /chosen/bootargs, /chosen/initrd */
	if (dtb && fdt_check_header(dtb) == 0) {
		if (rpi_ftpm_hash_canonical_fdt(dtb, 0x200000UL, dig) == 0) {
			(void)rpi_ftpm_measure_and_log(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE, &log_off,
						       1U, EV_PLATFORM_CONFIG_FLAGS, dig, "linux-fdt");
		}

		int chosen = fdt_path_offset(dtb, "/chosen");

		if (chosen >= 0) {
			int len = 0;
			const char *bootargs = (const char *)fdt_getprop(dtb, chosen, "bootargs", &len);

			if (bootargs && len > 0) {
				size_t slen = (bootargs[len - 1] == '\0') ? (size_t)(len - 1) : (size_t)len;

				if (rpi_ftpm_sha256(bootargs, slen, dig) == 0) {
					(void)rpi_ftpm_measure_and_log(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE,
								       &log_off, 8U, EV_IPL, dig, "kernel-cmdline");
				}
			}

			int s_len = 0, e_len = 0;
			const void *p_start = fdt_getprop(dtb, chosen, "linux,initrd-start", &s_len);
			const void *p_end   = fdt_getprop(dtb, chosen, "linux,initrd-end",   &e_len);

			if (p_start && p_end) {
				uint64_t ird_s = read_fdt_prop_addr(p_start, s_len);
				uint64_t ird_e = read_fdt_prop_addr(p_end,   e_len);

				if (ird_s >= 0x00100000ULL && ird_e > ird_s && ird_e <= 0x40000000ULL) {
					if (rpi_ftpm_sha256((const void *)(uintptr_t)ird_s,
							    (size_t)(ird_e - ird_s), dig) == 0) {
						(void)rpi_ftpm_measure_and_log(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE,
									       &log_off, 9U, EV_IPL, dig, "initramfs");
					}
				}
			}
		}
	}

	/* 3. PCR[4]: File-backed ARM64 Linux Image at kernel_pa (excluding DRAM .bss) */
	if (kernel_pa >= 0x00100000UL && kernel_pa < 0x38000000UL) {
		size_t ksz = rpi_ftpm_pe_image_file_size((const void *)kernel_pa,
							 0x40000000UL - kernel_pa);

		if (ksz > 0U && rpi_ftpm_sha256((const void *)kernel_pa, ksz, dig) == 0) {
			(void)rpi_ftpm_measure_and_log(log_buf, RPI_FTPM_EVENTLOG_REGION_SIZE, &log_off,
						       4U, EV_IPL, dig, "linux-kernel");
		}
	}

	clean_dcache_range(RPI_FTPM_EVENTLOG_BASE, RPI_FTPM_EVENTLOG_REGION_SIZE);
	s_info_flags |= RPI_FTPM_FLAG_MEASURED_BOOT;
}

uintptr_t rpi_ftpm_el3_cold_init(void *dtb, uintptr_t kernel_pa)
{
	uintptr_t out_dtb_pa;
	struct rpi_ftpm_hw_ctx hw;
	struct rpi_ftpm_boot_cfg *bcfg =
		(struct rpi_ftpm_boot_cfg *)(uintptr_t)RPI_FTPM_BOOT_CFG_OFFSET;
	const uint8_t *slot_a = (const uint8_t *)(uintptr_t)RPI_FTPM_SLOT_A_FILE_OFFSET;
	const uint8_t *slot_b = (const uint8_t *)(uintptr_t)RPI_FTPM_SLOT_B_FILE_OFFSET;
	uint64_t seq_a = 0ULL, seq_b = 0ULL;
	int valid_a, valid_b;
	const uint8_t *chosen_slot = NULL;
	uint64_t chosen_seq = 0ULL;

	memset(&hw, 0, sizeof(hw));
	hw.soc_id   = RPI_FTPM_TARGET_SOC;
	hw.rng_type = SOC_RNG_TYPE;
	hw.rng_base = SOC_RNG_BASE;

	/* 1. Read optional boot config & installation secret at 0x0004FF00, then scrub RAM */
	if (bcfg->magic == RPI_FTPM_BOOT_CFG_MAGIC && bcfg->version == 1U) {
		if ((bcfg->flags & RPI_FTPM_BOOT_FLAG_ARM_WDOG) != 0U) {
			s_wdog_armed  = 1;
			s_info_flags |= RPI_FTPM_FLAG_BOOT_WDOG_ARMED;
			rpi_ftpm_wdog_kick();
		}
		memcpy(hw.install_seed, bcfg->install_seed, sizeof(hw.install_seed));
		hw.key_flags |= RPI_FTPM_FLAG_SEED_BOUND;
		secure_wipe(bcfg, sizeof(*bcfg));
		flush_dcache_range(RPI_FTPM_BOOT_CFG_OFFSET, RPI_FTPM_BOOT_CFG_SIZE);
	}

	/* 2. Cold-boot-only VideoCore Mailbox queries (serial + board rev + optional Pi 5 OTP HMAC) */
	hw.board_serial = cold_get_board_serial();
	hw.board_rev    = cold_get_board_rev();
	if (hw.board_serial != 0ULL) {
		hw.key_flags |= RPI_FTPM_FLAG_SERIAL_BOUND;
	}
#if SOC_HAS_RPIFWCRYPTO
	if (cold_try_rpifwcrypto_hmac(hw.board_serial, hw.otp_hmac) == 0) {
		hw.key_flags |= RPI_FTPM_FLAG_OTP_HMAC_BOUND;
	}
#endif
	/* Scrub temporary mailbox buffer at 0x000E0000 before initializing NVSync struct */
	secure_wipe((void *)(uintptr_t)RPI_FTPM_NVSYNC_BASE, 4096U);
	dsbsy();

	s_info_flags |= hw.key_flags;
	(void)rpi_ftpm_configure_hw(&hw);
	secure_wipe(&hw, sizeof(hw));

	rpi_ftpm_wdog_kick();

	/* 3. Initialize CRB + NVSync shared memory & unseal newer preloaded A/B NV slot */
	rpi_ftpm_crb_init_regs();

	valid_a = (rpi_ftpm_verify_slot(slot_a, &seq_a) == 0);
	valid_b = (rpi_ftpm_verify_slot(slot_b, &seq_b) == 0);
	if (valid_a && valid_b) {
		if (seq_b >= seq_a) {
			chosen_slot = slot_b;
			chosen_seq  = seq_b;
		} else {
			chosen_slot = slot_a;
			chosen_seq  = seq_a;
		}
	} else if (valid_b) {
		chosen_slot = slot_b;
		chosen_seq  = seq_b;
	} else if (valid_a) {
		chosen_slot = slot_a;
		chosen_seq  = seq_a;
	}

	if (chosen_slot != NULL && rpi_ftpm_unseal_and_load(chosen_slot) == 0) {
		s_active_seq  = chosen_seq;
		s_staged_seq  = chosen_seq;
		s_synced_seq  = chosen_seq;
		s_info_flags |= RPI_FTPM_FLAG_NV_RESTORED;
		rpi_ftpm_digest_nv(s_last_nv_sha256);
		nvsync_shm_init();
		INFO("rpi-ftpm: Restored NV slot (seq=%llu, soc=0x%x)\n",
		     (unsigned long long)s_active_seq, RPI_FTPM_TARGET_SOC);
	} else {
		s_active_seq = 0ULL;
		s_staged_seq = 0ULL;
		s_synced_seq = 0ULL;
		nvsync_shm_init();
		rpi_ftpm_init_fresh();
		(void)stage_nv_if_dirty_locked(1);
		INFO("rpi-ftpm: Manufactured new TPM 2.0 NV (soc=0x%x)\n", RPI_FTPM_TARGET_SOC);
	}

	/* Scrub preloaded slot window in RAM now that s_NV is loaded */
	secure_wipe((void *)(uintptr_t)RPI_FTPM_SLOT_A_FILE_OFFSET, 2U * RPI_FTPM_NV_SLOT_SIZE);

	rpi_ftpm_wdog_kick();

	/* 4. Run TPM2_Startup(SU_CLEAR) + TPM2_SelfTest + Measured Boot + FDT Patching */
	if (rpi_ftpm_boot_startup_and_selftest() != 0) {
		WARN("rpi-ftpm: TPM2_Startup/SelfTest returned non-zero\n");
	}
	rpi_ftpm_wdog_kick();

	rpi_ftpm_run_measured_boot(dtb, kernel_pa);
	out_dtb_pa = rpi_ftpm_patch_fdt(dtb, kernel_pa);

	/* Final 16-second watchdog refresh right before handing off to Non-Secure EL2 Linux */
	rpi_ftpm_wdog_kick();
	INFO("rpi-ftpm: Ready at CRB=0x%llx NVSync=0x%llx EventLog=0x%llx FDT=0x%llx\n",
	     (unsigned long long)RPI_FTPM_CRB_BASE,
	     (unsigned long long)RPI_FTPM_NVSYNC_BASE,
	     (unsigned long long)RPI_FTPM_EVENTLOG_BASE,
	     (unsigned long long)out_dtb_pa);
	return out_dtb_pa;
}
