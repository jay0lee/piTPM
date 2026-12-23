/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * rpi_ftpm_measured_boot.c - Deterministic Pre-OS Measured Boot & TCG2 Event Log
 *
 * Implements:
 *   1. Deterministic FDT SHA-256 canonicalizer (strips volatile per-boot
 *      /chosen properties like kaslr-seed, rng-seed, initrd-start/end, and
 *      /chosen/bootloader/* so PCR[1] stays stable across reboots).
 *   2. ARM64 Linux PE/COFF Image file-size parser (excludes uninitialized .bss
 *      tail in DRAM so PCR[4] is 100% deterministic across cold/warm boots).
 *   3. TPM2_PCR_Extend marshaling into live EL3 TPM PCR bank (SHA-256).
 *   4. TCG EFI Protocol v2 Crypto Agile Event Log ("Spec ID Event03") writer
 *      compatible with Linux drivers/char/tpm/eventlog/tpm2.c and tpm2_eventlog.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef WOLFSSL_USER_SETTINGS
#define WOLFSSL_USER_SETTINGS
#endif
#include <wolfssl/wolfcrypt/sha256.h>

#include "rpi_ftpm_el3.h"

/* Standard FDT constants */
#define FDT_MAGIC       0xD00DFEEDU
#define FDT_BEGIN_NODE  0x00000001U
#define FDT_END_NODE    0x00000002U
#define FDT_PROP        0x00000003U
#define FDT_NOP         0x00000004U
#define FDT_END         0x00000009U

/* ARM64 Linux Image & PE/COFF constants */
#define ARM64_IMAGE_MAGIC       0x644D5241U /* "ARM\x64" at +0x38 */
#define MZ_MAGIC                0x5A4DU     /* "MZ" at +0x00 */
#define PE_SIGNATURE            0x00004550U /* "PE\0\0" */

/* TCG2 Event Log constants */
#define TPM2_ALG_SHA256         0x000BU
#define EV_NO_ACTION            0x00000003U

static inline uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_le64(const uint8_t *p)
{
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFU);
	p[1] = (uint8_t)((v >> 16) & 0xFFU);
	p[2] = (uint8_t)((v >> 8) & 0xFFU);
	p[3] = (uint8_t)(v & 0xFFU);
}

int rpi_ftpm_sha256(const void *data, size_t len, uint8_t out_digest[32])
{
	wc_Sha256 sha;
	const uint8_t *p = (const uint8_t *)data;

	if (!out_digest || (len > 0 && !data)) {
		return -1;
	}
	if (wc_InitSha256(&sha) != 0) {
		return -1;
	}
	while (len > 0) {
		size_t chunk = (len > 0x40000000UL) ? 0x40000000UL : len;

		if (wc_Sha256Update(&sha, p, (word32)chunk) != 0) {
			wc_Sha256Free(&sha);
			return -1;
		}
		p   += chunk;
		len -= chunk;
	}
	if (wc_Sha256Final(&sha, out_digest) != 0) {
		wc_Sha256Free(&sha);
		return -1;
	}
	wc_Sha256Free(&sha);
	return 0;
}

size_t rpi_ftpm_pe_image_file_size(const void *image_base, size_t max_map_bytes)
{
	const uint8_t *img = (const uint8_t *)image_base;
	uint64_t arm64_img_sz;
	uint32_t pe_off;
	uint16_t num_sections;
	uint16_t opt_hdr_sz;
	size_t   sec_table_off;
	size_t   max_raw_end = 0;

	if (!img || max_map_bytes < 64U) {
		return 0;
	}
	if (rd_le32(img + 0x38U) != ARM64_IMAGE_MAGIC) {
		return 0;
	}

	arm64_img_sz = rd_le64(img + 0x10U);
	if (arm64_img_sz == 0ULL || arm64_img_sz > max_map_bytes) {
		arm64_img_sz = max_map_bytes;
	}

	/* If EFI stub MZ/PE header is present, compute exact initialized file length */
	if (rd_le16(img) == MZ_MAGIC) {
		pe_off = rd_le32(img + 0x3CU);
		if (pe_off >= 0x40U && (size_t)pe_off + 24U <= max_map_bytes &&
		    rd_le32(img + pe_off) == PE_SIGNATURE) {
			num_sections  = rd_le16(img + pe_off + 6U);
			opt_hdr_sz    = rd_le16(img + pe_off + 20U);
			sec_table_off = (size_t)pe_off + 24U + (size_t)opt_hdr_sz;

			if (num_sections > 0U && num_sections <= 64U &&
			    sec_table_off + ((size_t)num_sections * 40U) <= max_map_bytes) {
				for (uint16_t i = 0; i < num_sections; i++) {
					const uint8_t *sh = img + sec_table_off + ((size_t)i * 40U);
					uint32_t raw_sz  = rd_le32(sh + 16U);
					uint32_t raw_ptr = rd_le32(sh + 20U);

					if (raw_sz > 0U) {
						size_t end = (size_t)raw_ptr + (size_t)raw_sz;

						if (end > max_raw_end && end <= max_map_bytes) {
							max_raw_end = end;
						}
					}
				}
				if (max_raw_end >= 4096U) {
					return max_raw_end;
				}
			}
		}
	}

	return (size_t)arm64_img_sz;
}

static int str_eq(const char *a, const char *b)
{
	while (*a && *b) {
		if (*a != *b)
			return 0;
		a++;
		b++;
	}
	return (*a == '\0' && *b == '\0');
}

static size_t safe_strnlen(const char *s, size_t max_len)
{
	size_t n = 0;

	while (n < max_len && s[n] != '\0') {
		n++;
	}
	return n;
}

static int is_volatile_chosen_prop(int in_chosen_root, const char *prop_name)
{
	if (!in_chosen_root)
		return 0;
	return str_eq(prop_name, "kaslr-seed") ||
	       str_eq(prop_name, "rng-seed") ||
	       str_eq(prop_name, "linux,initrd-start") ||
	       str_eq(prop_name, "linux,initrd-end");
}

int rpi_ftpm_hash_canonical_fdt(const void *fdt, size_t max_fdt_bytes, uint8_t out_digest[32])
{
	const uint8_t *base = (const uint8_t *)fdt;
	uint32_t totalsize, off_struct, size_struct, off_strings, size_strings;
	size_t pos;
	int depth = 0;
	int chosen_depth = -1;
	int bootloader_sub_depth = -1;
	wc_Sha256 sha;

	if (!base || !out_digest || max_fdt_bytes < 40U) {
		return -1;
	}
	if (rd_be32(base + 0U) != FDT_MAGIC) {
		return -1;
	}

	totalsize    = rd_be32(base + 4U);
	off_struct   = rd_be32(base + 8U);
	off_strings  = rd_be32(base + 12U);
	size_strings = rd_be32(base + 32U);
	size_struct  = rd_be32(base + 36U);

	if (totalsize < 40U || totalsize > max_fdt_bytes ||
	    (uint64_t)off_struct + (uint64_t)size_struct > totalsize ||
	    (uint64_t)off_strings + (uint64_t)size_strings > totalsize ||
	    (off_struct & 3U) != 0U) {
		return -1;
	}

	if (wc_InitSha256(&sha) != 0) {
		return -1;
	}

	/* Domain separator */
	static const uint8_t tag_hdr[] = "RPI-FTPM-CANON-FDT-V1";

	if (wc_Sha256Update(&sha, tag_hdr, sizeof(tag_hdr) - 1U) != 0) {
		wc_Sha256Free(&sha);
		return -1;
	}

	pos = off_struct;
	while (pos + 4U <= (size_t)off_struct + (size_t)size_struct) {
		uint32_t token = rd_be32(base + pos);

		pos += 4U;

		if (token == FDT_BEGIN_NODE) {
			size_t rem = ((size_t)off_struct + (size_t)size_struct) - pos;
			const char *name = (const char *)(base + pos);
			size_t nlen = safe_strnlen(name, rem);

			if (nlen == rem) {
				wc_Sha256Free(&sha);
				return -1;
			}
			depth++;
			if (depth == 2 && str_eq(name, "chosen")) {
				chosen_depth = depth;
			} else if (chosen_depth == 2 && depth == 3 && str_eq(name, "bootloader")) {
				bootloader_sub_depth = depth;
			}

			if (bootloader_sub_depth < 0) {
				uint8_t tok_be[4];

				wr_be32(tok_be, token);
				if (wc_Sha256Update(&sha, tok_be, 4U) != 0 ||
				    wc_Sha256Update(&sha, (const uint8_t *)name, (word32)(nlen + 1U)) != 0) {
					wc_Sha256Free(&sha);
					return -1;
				}
			}
			pos += (nlen + 1U + 3U) & ~3UL;
		} else if (token == FDT_END_NODE) {
			int was_ignored = (bootloader_sub_depth > 0);

			if (depth == bootloader_sub_depth) {
				bootloader_sub_depth = -1;
			}
			if (depth == chosen_depth) {
				chosen_depth = -1;
			}
			depth--;
			if (depth < 0) {
				wc_Sha256Free(&sha);
				return -1;
			}
			if (!was_ignored) {
				uint8_t tok_be[4];

				wr_be32(tok_be, token);
				if (wc_Sha256Update(&sha, tok_be, 4U) != 0) {
					wc_Sha256Free(&sha);
					return -1;
				}
			}
		} else if (token == FDT_PROP) {
			if (pos + 8U > (size_t)off_struct + (size_t)size_struct) {
				wc_Sha256Free(&sha);
				return -1;
			}
			uint32_t plen    = rd_be32(base + pos);
			uint32_t nameoff = rd_be32(base + pos + 4U);

			pos += 8U;
			size_t aligned_plen = ((size_t)plen + 3U) & ~3UL;

			if (pos + aligned_plen > (size_t)off_struct + (size_t)size_struct ||
			    nameoff >= size_strings) {
				wc_Sha256Free(&sha);
				return -1;
			}
			const char *pname = (const char *)(base + off_strings + nameoff);
			size_t pnlen = safe_strnlen(pname, size_strings - nameoff);

			if (pnlen == size_strings - nameoff) {
				wc_Sha256Free(&sha);
				return -1;
			}

			if (bootloader_sub_depth < 0 &&
			    !is_volatile_chosen_prop(depth == chosen_depth, pname)) {
				uint8_t prop_hdr[8];

				wr_be32(prop_hdr, token);
				wr_be32(prop_hdr + 4U, plen);
				if (wc_Sha256Update(&sha, prop_hdr, 8U) != 0 ||
				    wc_Sha256Update(&sha, (const uint8_t *)pname, (word32)(pnlen + 1U)) != 0 ||
				    (plen > 0U && wc_Sha256Update(&sha, base + pos, plen) != 0)) {
					wc_Sha256Free(&sha);
					return -1;
				}
			}
			pos += aligned_plen;
		} else if (token == FDT_NOP) {
			continue;
		} else if (token == FDT_END) {
			break;
		} else {
			wc_Sha256Free(&sha);
			return -1;
		}
	}

	if (wc_Sha256Final(&sha, out_digest) != 0) {
		wc_Sha256Free(&sha);
		return -1;
	}
	wc_Sha256Free(&sha);
	return 0;
}

int rpi_ftpm_pcr_extend_sha256(uint32_t pcr_index, const uint8_t digest[32])
{
	uint8_t cmd[128];
	uint32_t resp_len = 0;
	uint32_t rc;

	if (!digest || pcr_index >= 24U) {
		return -1;
	}

	/*
	 * TPM2_PCR_Extend (command size = 53 bytes):
	 *   [0..1]   tag        = 0x8002 (TPM_ST_SESSIONS)
	 *   [2..5]   paramSize  = 53 (0x00000035)
	 *   [6..9]   commandCode= 0x00000182 (TPM_CC_PCR_Extend)
	 *   [10..13] pcrHandle  = pcr_index
	 *   [14..17] authSize   = 9
	 *   [18..21] sessionHdl = 0x40000009 (TPM_RS_PW)
	 *   [22..23] nonceSize  = 0
	 *   [24]     sessionAttr= 0
	 *   [25..26] hmacSize   = 0
	 *   [27..30] digests.cnt= 1
	 *   [31..32] hashAlg    = 0x000B (TPM_ALG_SHA256)
	 *   [33..64] digest[32]
	 */
	memset(cmd, 0, sizeof(cmd));
	cmd[0] = 0x80; cmd[1] = 0x02;
	wr_be32(&cmd[2], 65U);
	wr_be32(&cmd[6], 0x00000182U);
	wr_be32(&cmd[10], pcr_index);
	wr_be32(&cmd[14], 9U);
	wr_be32(&cmd[18], 0x40000009U);
	/* [22..26] = 0 */
	wr_be32(&cmd[27], 1U);
	cmd[31] = 0x00; cmd[32] = 0x0B;
	memcpy(&cmd[33], digest, 32U);
	/* Total = 33 + 32 = 65 bytes */

	rpi_ftpm_exec(0, cmd, 65U, sizeof(cmd), &resp_len);
	if (resp_len < 10U) {
		return -1;
	}
	rc = rd_be32(&cmd[6]);
	return (rc == 0U) ? 0 : -1;
}

/*
 * Initialize TCG EFI Protocol v2 Crypto Agile Event Log:
 *   tcg_pcr_event (32 bytes header) + Spec ID Event03 payload (33 bytes) = 65 bytes
 */
int rpi_ftpm_eventlog_init(void *log_buf, size_t log_capacity)
{
	uint8_t *p = (uint8_t *)log_buf;
	const uint32_t spec_event_size = 24U + 4U + 4U + 1U; /* 33 bytes */
	const size_t   total_hdr_size  = 32U + spec_event_size; /* 65 bytes */

	if (!p || log_capacity < 256U) {
		return -1;
	}

	memset(p, 0, log_capacity);

	/* Legacy tcg_pcr_event header */
	wr_le32(&p[0], 0U);             /* pcr_idx = 0 */
	wr_le32(&p[4], EV_NO_ACTION);   /* event_type = EV_NO_ACTION (0x3) */
	/* p[8..27] = 20 zero bytes SHA1 digest */
	wr_le32(&p[28], spec_event_size);

	/* TCG_EfiSpecIDEventStruct at p[32] */
	memcpy(&p[32], "Spec ID Event03", 16U); /* includes NUL terminator */
	wr_le32(&p[48], 0U);            /* platformClass = 0 (Client) */
	p[52] = 0U;                     /* specVersionMinor = 0 */
	p[53] = 2U;                     /* specVersionMajor = 2 */
	p[54] = 0U;                     /* specErrata = 0 */
	p[55] = 2U;                     /* uintnSize = 2 (64-bit) */
	wr_le32(&p[56], 1U);            /* numberOfAlgorithms = 1 */
	wr_le16(&p[60], TPM2_ALG_SHA256);
	wr_le16(&p[62], 32U);           /* digestSize = 32 */
	p[64] = 0U;                     /* vendorInfoSize = 0 */

	return (int)total_hdr_size;
}

int rpi_ftpm_eventlog_append(void *log_buf, size_t log_capacity, size_t *io_offset,
			     uint32_t pcr_index, uint32_t event_type,
			     const uint8_t sha256_digest[32],
			     const void *event_data, uint32_t event_data_len)
{
	uint8_t *base = (uint8_t *)log_buf;
	size_t off;
	/*
	 * tcg_pcr_event2:
	 *   pcr_idx(4) + event_type(4) + count(4) + alg_id(2) + digest(32) +
	 *   event_size(4) + event[event_data_len]
	 * Always leave >= 16 trailing zero bytes so Linux's seq_file parser sees
	 * a clean zero terminator entry.
	 */
	size_t entry_sz = 50U + (size_t)event_data_len;

	if (!base || !io_offset || !sha256_digest || (event_data_len > 0U && !event_data)) {
		return -1;
	}
	off = *io_offset;
	if (off < 65U || off + entry_sz + 16U > log_capacity) {
		return -1;
	}

	uint8_t *e = base + off;

	wr_le32(&e[0], pcr_index);
	wr_le32(&e[4], event_type);
	wr_le32(&e[8], 1U); /* count = 1 bank (SHA-256) */
	wr_le16(&e[12], TPM2_ALG_SHA256);
	memcpy(&e[14], sha256_digest, 32U);
	wr_le32(&e[46], event_data_len);
	if (event_data_len > 0U) {
		memcpy(&e[50], event_data, event_data_len);
	}

	*io_offset = off + entry_sz;
	return 0;
}

int rpi_ftpm_measure_and_log(void *log_buf, size_t log_capacity, size_t *io_offset,
			     uint32_t pcr_index, uint32_t event_type,
			     const uint8_t sha256_digest[32],
			     const char *desc_str)
{
	uint32_t dlen = 0U;

	if (desc_str) {
		while (desc_str[dlen] != '\0' && dlen < 256U) {
			dlen++;
		}
	}
	if (rpi_ftpm_pcr_extend_sha256(pcr_index, sha256_digest) != 0) {
		return -1;
	}
	return rpi_ftpm_eventlog_append(log_buf, log_capacity, io_offset,
					pcr_index, event_type, sha256_digest,
					desc_str, dlen);
}
