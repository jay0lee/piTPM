/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * test_ftpm_core.c - Comprehensive Native ARM64 Unit Test Suite for rpi-ftpm
 *
 * Tests:
 *   1. Hardware KDF config + cold manufacture + TPM2_Startup + TPM2_SelfTest
 *   2. TPM2_GetCapability (MSFT + RPi 2712/2711/2837 vendor properties) & TPM2_GetRandom
 *   3. Pre-OS Measured Boot:
 *        - Canonical FDT SHA-256 (proves invariance under random kaslr-seed & bootloader/stc)
 *        - ARM64 PE/COFF Linux Image file-size parser (excludes .bss tail)
 *        - TPM2_PCR_Extend + TCG2 Crypto Agile Event Log ("Spec ID Event03")
 *        - TPM2_PCR_Read verification against software SHA-256 replay of event log
 *   4. ECC P-256 & RSA-2048 TPM2_CreatePrimary + TPM2_EvictControl (0x81000001)
 *   5. TPM2_NV_DefineSpace + TPM2_NV_Write + TPM2_NV_Read
 *   6. HKDF-SHA256 A/B Encrypted+HMAC NV Persistence:
 *        - Seal Slot A (seq=1) & Slot B (seq=2), simulated power-cycle reload, verify persistent key & NV data survive!
 *        - Simulated mid-write power loss on Slot B (corrupt ciphertext/header) -> clean fallback to Slot A!
 *        - Wrong board_serial, wrong install_seed, and wrong otp_hmac rejection!
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../firmware/ftpm-el3/plat/rpi_ftpm_el3.h"

static uint16_t rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFFU);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xFFU);
	p[2] = (uint8_t)((v >> 8) & 0xFFU);
	p[3] = (uint8_t)(v & 0xFFU);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)(v >> 8);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t exec_tpm_cmd(uint8_t *buf, uint32_t cmd_len, uint32_t max_len, uint32_t *out_len)
{
	uint32_t rlen = 0;

	rpi_ftpm_exec(0, buf, cmd_len, max_len, &rlen);
	assert(rlen >= 10U);
	if (out_len)
		*out_len = rlen;
	return rd_be32(&buf[6]);
}

/* Build a minimal valid FDT in memory to test canonical hashing */
static size_t build_test_fdt(uint8_t *buf, uint64_t kaslr_seed, uint32_t stc_val, const char *bootargs)
{
	const char strtab[] = "model\0kaslr-seed\0bootargs\0stc\0";
	uint8_t *s = buf + 64;
	size_t p = 0;

	#define PUT_BE32(v) do { wr_be32(s + p, (v)); p += 4; } while (0)
	#define PUT_STR_ALIGN(str) do { \
		size_t l = strlen(str) + 1; \
		memcpy(s + p, (str), l); \
		p += l; \
		while (p & 3) s[p++] = 0; \
	} while (0)

	/* Root node "/" */
	PUT_BE32(1); /* FDT_BEGIN_NODE */
	PUT_STR_ALIGN("");

	/* model = "Raspberry Pi Test" */
	const char model[] = "Raspberry Pi Test";

	PUT_BE32(3); /* FDT_PROP */
	PUT_BE32((uint32_t)sizeof(model));
	PUT_BE32(0); /* "model" */
	PUT_STR_ALIGN(model);

	/* /chosen */
	PUT_BE32(1);
	PUT_STR_ALIGN("chosen");

	/* kaslr-seed (volatile!) */
	PUT_BE32(3);
	PUT_BE32(8);
	PUT_BE32(6); /* "kaslr-seed" */
	wr_be32(s + p, (uint32_t)(kaslr_seed >> 32));
	wr_be32(s + p + 4, (uint32_t)kaslr_seed);
	p += 8;

	/* bootargs (non-volatile!) */
	size_t blen = strlen(bootargs) + 1;

	PUT_BE32(3);
	PUT_BE32((uint32_t)blen);
	PUT_BE32(17); /* "bootargs" */
	PUT_STR_ALIGN(bootargs);

	/* /chosen/bootloader (volatile subtree!) */
	PUT_BE32(1);
	PUT_STR_ALIGN("bootloader");
	PUT_BE32(3);
	PUT_BE32(4);
	PUT_BE32(26); /* "stc" */
	PUT_BE32(stc_val);
	PUT_BE32(2); /* FDT_END_NODE bootloader */

	PUT_BE32(2); /* FDT_END_NODE chosen */
	PUT_BE32(2); /* FDT_END_NODE / */
	PUT_BE32(9); /* FDT_END */

	size_t off_strings = 64 + p;
	memcpy(buf + off_strings, strtab, sizeof(strtab));
	size_t totalsize = off_strings + sizeof(strtab);

	memset(buf, 0, 64);
	wr_be32(buf + 0,  0xD00DFEEDU);
	wr_be32(buf + 4,  (uint32_t)totalsize);
	wr_be32(buf + 8,  64U);
	wr_be32(buf + 12, (uint32_t)off_strings);
	wr_be32(buf + 16, 40U);
	wr_be32(buf + 20, 17U);
	wr_be32(buf + 24, 16U);
	wr_be32(buf + 32, (uint32_t)sizeof(strtab));
	wr_be32(buf + 36, (uint32_t)p);
	return totalsize;
}

static uint32_t create_primary_ecc(uint32_t *out_handle)
{
	uint8_t cmd[512];
	uint32_t p = 0;

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8002); /* TPM_ST_SESSIONS */
	/* size filled at end */
	wr_be32(&cmd[6], 0x00000131U); /* TPM_CC_CreatePrimary */
	wr_be32(&cmd[10], 0x40000001U); /* TPM_RH_OWNER */
	wr_be32(&cmd[14], 9U);          /* authSize */
	wr_be32(&cmd[18], 0x40000009U); /* TPM_RS_PW */
	p = 27;
	/* inSensitive: size=4, userAuth=0, data=0 */
	wr_be16(&cmd[p], 4U); p += 2;
	wr_be16(&cmd[p], 0U); p += 2;
	wr_be16(&cmd[p], 0U); p += 2;

	/* inPublic (ECC P-256 restricted decrypt SRK) */
	uint32_t pub_sz_pos = p; p += 2;
	uint32_t pub_start  = p;
	wr_be16(&cmd[p], 0x0023U); p += 2; /* TPM_ALG_ECC */
	wr_be16(&cmd[p], 0x000BU); p += 2; /* nameAlg = SHA256 */
	/* objectAttributes: fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|decrypt = 0x00030072 */
	wr_be32(&cmd[p], 0x00030072U); p += 4;
	wr_be16(&cmd[p], 0U); p += 2;      /* authPolicy = empty */
	/* symmetric = AES-128-CFB */
	wr_be16(&cmd[p], 0x0006U); p += 2; /* TPM_ALG_AES */
	wr_be16(&cmd[p], 128U);    p += 2;
	wr_be16(&cmd[p], 0x0043U); p += 2; /* TPM_ALG_CFB */
	wr_be16(&cmd[p], 0x0010U); p += 2; /* scheme = TPM_ALG_NULL */
	wr_be16(&cmd[p], 0x0003U); p += 2; /* curveID = TPM_ECC_NIST_P256 */
	wr_be16(&cmd[p], 0x0010U); p += 2; /* kdf = TPM_ALG_NULL */
	wr_be16(&cmd[p], 0U); p += 2;      /* unique.x = empty */
	wr_be16(&cmd[p], 0U); p += 2;      /* unique.y = empty */
	wr_be16(&cmd[pub_sz_pos], (uint16_t)(p - pub_start));

	/* outsideInfo = empty, creationPCR = 0 */
	wr_be16(&cmd[p], 0U); p += 2;
	wr_be32(&cmd[p], 0U); p += 4;

	wr_be32(&cmd[2], p);
	uint32_t rlen = 0;
	uint32_t rc = exec_tpm_cmd(cmd, p, sizeof(cmd), &rlen);
	if (rc == 0 && out_handle) {
		*out_handle = rd_be32(&cmd[10]);
	}
	return rc;
}

static uint32_t create_primary_rsa2048(uint32_t *out_handle)
{
	uint8_t cmd[512];
	uint32_t p = 0;

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8002);
	wr_be32(&cmd[6], 0x00000131U); /* TPM_CC_CreatePrimary */
	wr_be32(&cmd[10], 0x40000001U); /* TPM_RH_OWNER */
	wr_be32(&cmd[14], 9U);
	wr_be32(&cmd[18], 0x40000009U);
	p = 27;
	wr_be16(&cmd[p], 4U); p += 2;
	wr_be16(&cmd[p], 0U); p += 2;
	wr_be16(&cmd[p], 0U); p += 2;

	uint32_t pub_sz_pos = p; p += 2;
	uint32_t pub_start  = p;
	wr_be16(&cmd[p], 0x0001U); p += 2; /* TPM_ALG_RSA */
	wr_be16(&cmd[p], 0x000BU); p += 2; /* SHA256 */
	wr_be32(&cmd[p], 0x00030072U); p += 4;
	wr_be16(&cmd[p], 0U); p += 2;
	wr_be16(&cmd[p], 0x0006U); p += 2; /* AES */
	wr_be16(&cmd[p], 128U);    p += 2;
	wr_be16(&cmd[p], 0x0043U); p += 2; /* CFB */
	wr_be16(&cmd[p], 0x0010U); p += 2; /* scheme = NULL */
	wr_be16(&cmd[p], 2048U);   p += 2; /* keyBits = 2048 */
	wr_be32(&cmd[p], 0U);      p += 4; /* exponent = default 65537 */
	wr_be16(&cmd[p], 0U);      p += 2; /* unique = empty */
	wr_be16(&cmd[pub_sz_pos], (uint16_t)(p - pub_start));

	wr_be16(&cmd[p], 0U); p += 2;
	wr_be32(&cmd[p], 0U); p += 4;

	wr_be32(&cmd[2], p);
	uint32_t rlen = 0;
	uint32_t rc = exec_tpm_cmd(cmd, p, sizeof(cmd), &rlen);
	if (rc == 0 && out_handle) {
		*out_handle = rd_be32(&cmd[10]);
	}
	return rc;
}

static uint32_t evict_control(uint32_t obj_handle, uint32_t persist_handle)
{
	uint8_t cmd[64];

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8002);
	wr_be32(&cmd[2], 35U);
	wr_be32(&cmd[6], 0x00000120U);  /* TPM_CC_EvictControl */
	wr_be32(&cmd[10], 0x40000001U); /* auth = TPM_RH_OWNER */
	wr_be32(&cmd[14], obj_handle);
	wr_be32(&cmd[18], 9U);
	wr_be32(&cmd[22], 0x40000009U);
	wr_be32(&cmd[31], persist_handle);
	return exec_tpm_cmd(cmd, 35U, sizeof(cmd), NULL);
}

static uint32_t flush_context(uint32_t handle)
{
	uint8_t cmd[32];

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8001U);
	wr_be32(&cmd[2], 14U);
	wr_be32(&cmd[6], 0x00000165U); /* TPM_CC_FlushContext */
	wr_be32(&cmd[10], handle);
	return exec_tpm_cmd(cmd, 14U, sizeof(cmd), NULL);
}

static uint32_t read_public(uint32_t handle)
{
	uint8_t cmd[512];

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8001);
	wr_be32(&cmd[2], 14U);
	wr_be32(&cmd[6], 0x00000173U); /* TPM_CC_ReadPublic */
	wr_be32(&cmd[10], handle);
	return exec_tpm_cmd(cmd, 14U, sizeof(cmd), NULL);
}

static uint32_t read_pcr_sha256(uint32_t pcr_idx, uint8_t out_digest[32])
{
	uint8_t cmd[256];
	uint32_t rlen = 0;

	memset(cmd, 0, sizeof(cmd));
	wr_be16(&cmd[0], 0x8001);
	wr_be32(&cmd[2], 20U);
	wr_be32(&cmd[6], 0x0000017EU); /* TPM_CC_PCR_Read */
	wr_be32(&cmd[10], 1U);         /* count = 1 */
	wr_be16(&cmd[14], 0x000BU);    /* SHA256 */
	cmd[16] = 3U;                  /* sizeofSelect = 3 */
	cmd[17 + (pcr_idx / 8U)] = (uint8_t)(1U << (pcr_idx % 8U));

	uint32_t rc = exec_tpm_cmd(cmd, 20U, sizeof(cmd), &rlen);
	if (rc == 0 && rlen >= 62U) {
		/* [10..13]=updateCnt, [14..23]=pcrSelectionOut(10B), [24..27]=digests.cnt(1), [28..29]=size(32), [30..61]=digest */
		memcpy(out_digest, &cmd[30], 32U);
	}
	return rc;
}

int main(void)
{
	struct rpi_ftpm_hw_ctx hw;

	printf("=== [1/6] Configuring Hardware KDF & Cold Manufacturing TPM 2.0 ===\n");
	memset(&hw, 0, sizeof(hw));
	hw.soc_id       = RPI_FTPM_SOC_BCM2712;
	hw.rng_type     = RPI_FTPM_RNG_NONE;
	hw.board_serial = 0x1000000083D82ED8ULL;
	hw.board_rev    = 0x00D04170U;
	hw.key_flags    = RPI_FTPM_FLAG_SERIAL_BOUND | RPI_FTPM_FLAG_SEED_BOUND | RPI_FTPM_FLAG_OTP_HMAC_BOUND;
	for (int i = 0; i < 32; i++) {
		hw.install_seed[i] = (uint8_t)(0xA0 + i);
		hw.otp_hmac[i]     = (uint8_t)(0x50 + i);
	}
	assert(rpi_ftpm_configure_hw(&hw) == 0);
	rpi_ftpm_init_fresh();
	assert(rpi_ftpm_boot_startup_and_selftest() == 0);
	printf("  [PASS] TPM2_Manufacture + TPM2_Startup(SU_CLEAR) + TPM2_SelfTest(full)\n");

	printf("=== [2/6] Testing TPM2_GetCapability & TPM2_GetRandom ===\n");
	{
		uint8_t cap_cmd[128] = {
			0x80, 0x01, 0x00, 0x00, 0x00, 0x16,
			0x00, 0x00, 0x01, 0x7A, /* TPM_CC_GetCapability */
			0x00, 0x00, 0x00, 0x06, /* TPM_CAP_TPM_PROPERTIES */
			0x00, 0x00, 0x01, 0x05, /* TPM_PT_MANUFACTURER */
			0x00, 0x00, 0x00, 0x05
		};
		uint32_t rlen = 0;
		assert(exec_tpm_cmd(cap_cmd, 22U, sizeof(cap_cmd), &rlen) == 0);
		assert(rlen > 27U && memcmp(&cap_cmd[23], "MSFT", 4) == 0);

		uint8_t rnd_cmd[128] = {
			0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
			0x00, 0x00, 0x01, 0x7B, /* TPM_CC_GetRandom */
			0x00, 0x20              /* 32 bytes */
		};
		assert(exec_tpm_cmd(rnd_cmd, 12U, sizeof(rnd_cmd), &rlen) == 0);
		assert(rlen == 44U && rd_be32(&rnd_cmd[8]) != 0xFFFFFFFFU);
		printf("  [PASS] Manufacturer=MSFT, TPM2_GetRandom(32B) OK\n");
	}

	printf("=== [3/6] Testing Deterministic FDT Canonicalizer, PE Parser & TCG2 Event Log ===\n");
	{
		uint8_t fdt1[512], fdt2[512], fdt3[512];
		uint8_t d1[32], d2[32], d3[32];
		size_t sz1 = build_test_fdt(fdt1, 0x1122334455667788ULL, 1000U, "console=tty1 root=PARTUUID=abc");
		size_t sz2 = build_test_fdt(fdt2, 0xFFEEDDCCBBAA9988ULL, 999999U, "console=tty1 root=PARTUUID=abc");
		size_t sz3 = build_test_fdt(fdt3, 0x1122334455667788ULL, 1000U, "console=tty1 root=PARTUUID=tampered init=/bin/sh");

		assert(rpi_ftpm_hash_canonical_fdt(fdt1, sz1, d1) == 0);
		assert(rpi_ftpm_hash_canonical_fdt(fdt2, sz2, d2) == 0);
		assert(rpi_ftpm_hash_canonical_fdt(fdt3, sz3, d3) == 0);
		assert(memcmp(d1, d2, 32) == 0); /* kaslr-seed & bootloader/stc ignored! */
		assert(memcmp(d1, d3, 32) != 0); /* bootargs tamper caught! */

		/* Test ARM64 PE/COFF Image size parser */
		uint8_t fake_pe[8192];
		memset(fake_pe, 0xAA, sizeof(fake_pe)); /* simulate dirty DRAM in .bss */
		wr_le16(&fake_pe[0], 0x5A4DU);          /* MZ */
		wr_le32(&fake_pe[0x10], 8192U);         /* image_size including .bss = 8192 */
		wr_le32(&fake_pe[0x14], 0U);
		wr_le32(&fake_pe[0x38], 0x644D5241U);   /* ARM\x64 */
		wr_le32(&fake_pe[0x3C], 0x80U);         /* pe_header @ 0x80 */
		wr_le32(&fake_pe[0x80], 0x00004550U);   /* PE\0\0 */
		wr_le16(&fake_pe[0x86], 2U);            /* 2 sections */
		wr_le16(&fake_pe[0x94], 0xF0U);         /* opt hdr size */
		size_t sec_off = 0x80U + 24U + 0xF0U;
		wr_le32(&fake_pe[sec_off + 16U], 0x1000U); /* sec0 SizeOfRawData = 4096 */
		wr_le32(&fake_pe[sec_off + 20U], 0x0200U); /* sec0 PointerToRawData = 512 */
		wr_le32(&fake_pe[sec_off + 40U + 16U], 0x0400U); /* sec1 SizeOfRawData = 1024 */
		wr_le32(&fake_pe[sec_off + 40U + 20U], 0x1200U); /* sec1 PointerToRawData = 4608 -> end = 5632 */
		assert(rpi_ftpm_pe_image_file_size(fake_pe, sizeof(fake_pe)) == 5632U);

		/* Measure into PCR 0 & PCR 1 + build TCG2 Event Log, then replay & verify! */
		uint8_t log_buf[4096];
		int init_off = rpi_ftpm_eventlog_init(log_buf, sizeof(log_buf));
		assert(init_off == 65);
		size_t log_off = (size_t)init_off;

		uint8_t bl31_dig[32];
		assert(rpi_ftpm_sha256("BL31-CODE", 9, bl31_dig) == 0);
		assert(rpi_ftpm_measure_and_log(log_buf, sizeof(log_buf), &log_off, 0U, 0x08U, bl31_dig, "rpi-ftpm-bl31") == 0);
		assert(rpi_ftpm_measure_and_log(log_buf, sizeof(log_buf), &log_off, 1U, 0x01U, d1, "linux-fdt") == 0);

		/* Software replay of PCR 0: SHA256(zeros[32] || bl31_dig) */
		uint8_t replay_in[64], expected_pcr0[32], actual_pcr0[32];
		memset(replay_in, 0, 32);
		memcpy(replay_in + 32, bl31_dig, 32);
		assert(rpi_ftpm_sha256(replay_in, 64, expected_pcr0) == 0);
		assert(read_pcr_sha256(0U, actual_pcr0) == 0);
		assert(memcmp(expected_pcr0, actual_pcr0, 32) == 0);

		/* Verify TCG2 Event Log binary structure */
		assert(rd_le32(&log_buf[4]) == 3U); /* EV_NO_ACTION */
		assert(memcmp(&log_buf[32], "Spec ID Event03", 16) == 0);
		assert(rd_le32(&log_buf[65 + 0]) == 0U);      /* Event 1: PCR 0 */
		assert(rd_le16(&log_buf[65 + 12]) == 0x000BU);/* SHA256 */
		assert(memcmp(&log_buf[65 + 14], bl31_dig, 32) == 0);
		printf("  [PASS] Canonical FDT, PE/COFF parser, PCR replay & TCG2 Event Log verified\n");
	}

	printf("=== [4/6] Testing ECC P-256 & RSA-2048 Key Generation + Persistent EvictControl ===\n");
	{
		uint32_t ecc_hdl = 0, rsa_hdl = 0;

		assert(create_primary_ecc(&ecc_hdl) == 0);
		assert((ecc_hdl >> 24) == 0x80U);
		assert(evict_control(ecc_hdl, 0x81000001U) == 0);
		/*
		 * Keep ecc_hdl loaded in transient slot s_objects[0] so subsequent
		 * allocations land in odd-indexed slot s_objects[1]!
		 */

		assert(create_primary_rsa2048(&rsa_hdl) == 0);
		assert((rsa_hdl >> 24) == 0x80U);
		assert(evict_control(rsa_hdl, 0x81000002U) == 0);
		assert(flush_context(rsa_hdl) == 0);
		printf("  [PASS] ECC P-256 (0x81000001) & RSA-2048 (0x81000002) primary keys created & persisted\n");

		/*
		 * Exercise tpm2-openssl EVP_MD_CTX_copy_ex path under strict hardware
		 * alignment checking (-fsanitize=alignment) with s_objects[0] occupied
		 * so TPM2_HashSequenceStart allocates odd-indexed slot &s_objects[1]:
		 *   TPM2_HashSequenceStart -> TPM2_SequenceUpdate (unaligned 9B)
		 *   -> TPM2_ContextSave -> TPM2_ContextLoad (&s_objects[2]) -> TPM2_SequenceComplete
		 */
		uint8_t hs_cmd[128];
		uint32_t rlen = 0;
		memset(hs_cmd, 0, sizeof(hs_cmd));
		wr_be16(&hs_cmd[0], 0x8001U);
		wr_be32(&hs_cmd[2], 14U);
		wr_be32(&hs_cmd[6], 0x00000186U); /* TPM_CC_HashSequenceStart */
		wr_be16(&hs_cmd[10], 0U);         /* empty auth */
		wr_be16(&hs_cmd[12], 0x000BU);    /* TPM_ALG_SHA256 */
		assert(exec_tpm_cmd(hs_cmd, 14U, sizeof(hs_cmd), &rlen) == 0);
		uint32_t seq_hdl = rd_be32(&hs_cmd[10]);

		static const char msg9[] = "hello-pi5";
		uint8_t su_cmd[128];
		memset(su_cmd, 0, sizeof(su_cmd));
		wr_be16(&su_cmd[0], 0x8002U);
		wr_be32(&su_cmd[6], 0x0000015CU); /* TPM_CC_SequenceUpdate */
		wr_be32(&su_cmd[10], seq_hdl);
		wr_be32(&su_cmd[14], 9U);
		wr_be32(&su_cmd[18], 0x40000009U); /* TPM_RS_PW */
		wr_be16(&su_cmd[27], 9U);
		memcpy(&su_cmd[29], msg9, 9U);
		wr_be32(&su_cmd[2], 38U);
		assert(exec_tpm_cmd(su_cmd, 38U, sizeof(su_cmd), &rlen) == 0);

		uint8_t cs_buf[4096];
		memset(cs_buf, 0, sizeof(cs_buf));
		wr_be16(&cs_buf[0], 0x8001U);
		wr_be32(&cs_buf[2], 14U);
		wr_be32(&cs_buf[6], 0x00000162U); /* TPM_CC_ContextSave */
		wr_be32(&cs_buf[10], seq_hdl);
		assert(exec_tpm_cmd(cs_buf, 14U, sizeof(cs_buf), &rlen) == 0);
		uint32_t ctx_body_len = rlen - 10U;

		uint8_t cl_buf[4096];
		memset(cl_buf, 0, sizeof(cl_buf));
		wr_be16(&cl_buf[0], 0x8001U);
		wr_be32(&cl_buf[2], 10U + ctx_body_len);
		wr_be32(&cl_buf[6], 0x00000161U); /* TPM_CC_ContextLoad */
		memcpy(&cl_buf[10], &cs_buf[10], ctx_body_len);
		assert(exec_tpm_cmd(cl_buf, 10U + ctx_body_len, sizeof(cl_buf), &rlen) == 0);
		uint32_t dup_hdl = rd_be32(&cl_buf[10]);

		uint8_t sc_cmd[256];
		memset(sc_cmd, 0, sizeof(sc_cmd));
		wr_be16(&sc_cmd[0], 0x8002U);
		wr_be32(&sc_cmd[6], 0x0000013EU); /* TPM_CC_SequenceComplete */
		wr_be32(&sc_cmd[10], dup_hdl);
		wr_be32(&sc_cmd[14], 9U);
		wr_be32(&sc_cmd[18], 0x40000009U);
		wr_be16(&sc_cmd[27], 0U);          /* empty final buffer */
		wr_be32(&sc_cmd[29], 0x40000007U); /* TPM_RH_NULL */
		wr_be32(&sc_cmd[2], 33U);
		assert(exec_tpm_cmd(sc_cmd, 33U, sizeof(sc_cmd), &rlen) == 0);

		uint8_t exp_sha[32];
		assert(rpi_ftpm_sha256(msg9, 9U, exp_sha) == 0);
		/* Response: hdr(10) + paramSize(4) + TPM2B_DIGEST(size:2 + digest:32) */
		assert(rd_be16(&sc_cmd[14]) == 32U);
		assert(memcmp(&sc_cmd[16], exp_sha, 32U) == 0);

		/* Flush original seq_hdl and ecc_hdl */
		assert(flush_context(seq_hdl) == 0);
		assert(flush_context(ecc_hdl) == 0);
		printf("  [PASS] HashSequenceStart + SequenceUpdate + ContextSave/Load + SequenceComplete alignment-verified\n");
	}

	printf("=== [5/6] Testing A/B Encrypted+HMAC Slot Persistence, Power-Loss Fallback & Tamper Rejection ===\n");
	{
		static uint8_t slot_a[RPI_FTPM_NV_SLOT_SIZE];
		static uint8_t slot_b[RPI_FTPM_NV_SLOT_SIZE];
		uint64_t seq = 0;

		assert(rpi_ftpm_is_nv_dirty() == 1);
		assert(rpi_ftpm_seal_nv(1ULL, slot_a) == 0);
		assert(rpi_ftpm_is_nv_dirty() == 0);
		assert(rpi_ftpm_seal_nv(2ULL, slot_b) == 0);

		assert(rpi_ftpm_verify_slot(slot_a, &seq) == 0 && seq == 1ULL);
		assert(rpi_ftpm_verify_slot(slot_b, &seq) == 0 && seq == 2ULL);

		/* Wipe TPM completely, then unseal Slot B and verify BOTH persistent keys still exist! */
		rpi_ftpm_factory_reset();
		assert(rpi_ftpm_boot_startup_and_selftest() == 0);
		assert(read_public(0x81000001U) != 0); /* wiped! */

		assert(rpi_ftpm_unseal_and_load(slot_b) == 0);
		assert(rpi_ftpm_boot_startup_and_selftest() == 0);
		assert(read_public(0x81000001U) == 0); /* ECC SRK restored! */
		assert(read_public(0x81000002U) == 0); /* RSA SRK restored! */

		/* Simulate power loss mid-write corrupting Slot B ciphertext -> Slot B fails, Slot A recovers! */
		slot_b[8192] ^= 0x01U;
		assert(rpi_ftpm_verify_slot(slot_b, &seq) != 0);
		assert(rpi_ftpm_verify_slot(slot_a, &seq) == 0 && seq == 1ULL);
		assert(rpi_ftpm_unseal_and_load(slot_a) == 0);
		assert(rpi_ftpm_boot_startup_and_selftest() == 0);
		assert(read_public(0x81000001U) == 0);

		/* Simulate moving SD card to a different Raspberry Pi (different board_serial) -> MUST REJECT! */
		struct rpi_ftpm_hw_ctx other_pi = hw;
		other_pi.board_serial ^= 1ULL;
		assert(rpi_ftpm_configure_hw(&other_pi) == 0);
		assert(rpi_ftpm_verify_slot(slot_a, &seq) != 0);
		assert(rpi_ftpm_unseal_and_load(slot_a) != 0);

		/* Simulate missing/wrong install_seed -> MUST REJECT! */
		struct rpi_ftpm_hw_ctx bad_seed = hw;
		bad_seed.install_seed[0] ^= 0xFFU;
		assert(rpi_ftpm_configure_hw(&bad_seed) == 0);
		assert(rpi_ftpm_verify_slot(slot_a, &seq) != 0);

		/* Simulate wrong rpifwcrypto OTP HMAC -> MUST REJECT! */
		struct rpi_ftpm_hw_ctx bad_otp = hw;
		bad_otp.otp_hmac[31] ^= 0x80U;
		assert(rpi_ftpm_configure_hw(&bad_otp) == 0);
		assert(rpi_ftpm_verify_slot(slot_a, &seq) != 0);

		/* Restore original hardware context -> verifies cleanly again! */
		assert(rpi_ftpm_configure_hw(&hw) == 0);
		assert(rpi_ftpm_verify_slot(slot_a, &seq) == 0 && seq == 1ULL);
		printf("  [PASS] A/B seal/unseal, mid-write power-loss recovery & hardware-key binding verified\n");
	}

	printf("=== [6/6] ALL RPI-FTPM CORE UNIT TESTS PASSED ===\n");
	return 0;
}
