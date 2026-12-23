/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * rpi_ftpm_el3.h - Internal EL3 C interface exported by libftpm_el3.a to BL31
 */

#ifndef RPI_FTPM_EL3_H
#define RPI_FTPM_EL3_H

#include <stddef.h>
#include <stdint.h>
#include "../../../include/rpi_ftpm_abi.h"

/* Hardware TRNG driver variants */
#define RPI_FTPM_RNG_NONE       0U /* Userspace test PRNG */
#define RPI_FTPM_RNG_IPROC200   1U /* BCM2712 (Pi 5) & BCM2711 (Pi 4) */
#define RPI_FTPM_RNG_BCM2835    2U /* BCM2837 (Pi 3 / Zero 2 W) */

struct rpi_ftpm_hw_ctx {
	uint32_t soc_id;            /* RPI_FTPM_SOC_BCM2712 / 2711 / 2837 */
	uint32_t rng_type;          /* RPI_FTPM_RNG_* */
	uintptr_t rng_base;         /* Physical MMIO base of TRNG */
	uint64_t board_serial;      /* 64-bit Broadcom board serial */
	uint32_t board_rev;         /* 32-bit OTP board revision */
	uint32_t key_flags;         /* RPI_FTPM_FLAG_* */
	uint8_t  install_seed[32];  /* 256-bit secret from 0x0004FF00 */
	uint8_t  otp_hmac[32];      /* Optional 256-bit rpifwcrypto HMAC (Pi 5) */
};

/* Configure hardware RNG & derive master 256-bit HKDF-SHA256 sealing key */
int  rpi_ftpm_configure_hw(const struct rpi_ftpm_hw_ctx *ctx);

/* Mix additional runtime entropy into the Secure EL3 AES-256-CTR DRBG */
void rpi_ftpm_mix_ns_entropy(uint64_t ent0, uint64_t ent1);

/* Initialize fresh manufactured TPM 2.0 state */
void rpi_ftpm_init_fresh(void);

/* Execute TPM2_Startup(TPM_SU_CLEAR) + TPM2_SelfTest(full) */
int  rpi_ftpm_boot_startup_and_selftest(void);

/* Execute a raw TPM 2.0 command in-place */
void rpi_ftpm_exec(uint8_t locality, uint8_t *cmd_buf, uint32_t cmd_len,
		   uint32_t max_resp_len, uint32_t *out_resp_len);

/* NV dirty tracking & A/B authenticated encryption */
int  rpi_ftpm_is_nv_dirty(void);
void rpi_ftpm_clear_nv_dirty(void);
void rpi_ftpm_digest_nv(uint8_t out_sha256[32]);
int  rpi_ftpm_seal_nv(uint64_t seq, uint8_t out_slot[RPI_FTPM_NV_SLOT_SIZE]);
int  rpi_ftpm_verify_slot(const uint8_t in_slot[RPI_FTPM_NV_SLOT_SIZE], uint64_t *out_seq);
int  rpi_ftpm_unseal_and_load(const uint8_t in_slot[RPI_FTPM_NV_SLOT_SIZE]);
void rpi_ftpm_factory_reset(void);

/* Deterministic Pre-OS Measured Boot & TCG2 Crypto Agile Event Log */
int  rpi_ftpm_sha256(const void *data, size_t len, uint8_t out_digest[32]);
size_t rpi_ftpm_pe_image_file_size(const void *image_base, size_t max_map_bytes);
int  rpi_ftpm_hash_canonical_fdt(const void *fdt, size_t max_fdt_bytes, uint8_t out_digest[32]);
int  rpi_ftpm_pcr_extend_sha256(uint32_t pcr_index, const uint8_t digest[32]);

int  rpi_ftpm_eventlog_init(void *log_buf, size_t log_capacity);
int  rpi_ftpm_eventlog_append(void *log_buf, size_t log_capacity, size_t *io_offset,
			      uint32_t pcr_index, uint32_t event_type,
			      const uint8_t sha256_digest[32],
			      const void *event_data, uint32_t event_data_len);
int  rpi_ftpm_measure_and_log(void *log_buf, size_t log_capacity, size_t *io_offset,
			      uint32_t pcr_index, uint32_t event_type,
			      const uint8_t sha256_digest[32],
			      const char *desc_str);

#endif /* RPI_FTPM_EL3_H */
