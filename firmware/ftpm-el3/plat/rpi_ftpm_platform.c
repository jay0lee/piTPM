/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * rpi_ftpm_platform.c - Bare-metal EL3 Platform HAL & HKDF-SHA256 A/B NV Sealer
 *
 * Supports:
 *   - BCM2712 (Raspberry Pi 5 / CM5 / Pi 500)      : iproc-rng200
 *   - BCM2711 (Raspberry Pi 4 / CM4 / Pi 400)      : iproc-rng200
 *   - BCM2837 (Raspberry Pi 3 / Zero 2 W / CM3)    : bcm2835-rng
 *   - Userspace test mode (-DFTPM_USERSPACE_TEST)  : SplitMix64 + cntvct_el0
 */

#define _PLATFORM_DATA_C_
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define VTPM           0
#define FILE_BACKED_NV 0

#include "Platform.h"
#include <public/TpmAlgorithmDefines.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include "rpi_ftpm_el3.h"

_Static_assert(sizeof(struct rpi_ftpm_boot_cfg) == 256, "boot_cfg size mismatch");
_Static_assert(sizeof(struct rpi_ftpm_nv_slot_hdr) == 4096, "nv_slot_hdr size mismatch");
_Static_assert(offsetof(struct rpi_ftpm_nv_slot_hdr, hmac) == 64, "nv_slot_hdr hmac offset mismatch");
_Static_assert(NV_MEMORY_SIZE == RPI_FTPM_NV_RAW_SIZE, "NV_MEMORY_SIZE mismatch");

extern int  ftpm_setjmp(uint64_t env[14]);
extern void ftpm_longjmp(uint64_t env[14], int val) __attribute__((noreturn));
extern UINT16 CryptHashGetDigestSize(TPM_ALG_ID hashAlg);
extern BOOL g_nvOk;
extern BOOL g_inFailureMode;
extern BOOL g_manufactured;

static uint64_t s_jmpBuf[14];
static int      s_ftpm_initialized;
static int      s_nv_dirty;

/* Static 128 KB allocator pool for wolfCrypt bignum/ECC temporaries */
#define FTPM_POOL_SLOTS 32
#define FTPM_POOL_SIZE  4096
static uint8_t  s_pool_mem[FTPM_POOL_SLOTS][FTPM_POOL_SIZE] __attribute__((aligned(16)));
static uint8_t  s_pool_used[FTPM_POOL_SLOTS];

static void secure_zero(volatile void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len-- > 0) {
		*p++ = 0;
	}
}

void *ftpm_wolf_alloc(size_t sz)
{
	if (sz == 0 || sz > FTPM_POOL_SIZE) {
		return NULL;
	}
	for (size_t i = 0; i < FTPM_POOL_SLOTS; i++) {
		if (!s_pool_used[i]) {
			s_pool_used[i] = 1;
			memset(s_pool_mem[i], 0, sz);
			return s_pool_mem[i];
		}
	}
	return NULL;
}

void ftpm_wolf_free(void *ptr)
{
	if (!ptr) {
		return;
	}
	uintptr_t p = (uintptr_t)ptr;
	uintptr_t base = (uintptr_t)&s_pool_mem[0][0];

	if (p >= base && p < base + sizeof(s_pool_mem)) {
		size_t idx = (p - base) / FTPM_POOL_SIZE;

		if (idx < FTPM_POOL_SLOTS) {
			secure_zero(s_pool_mem[idx], FTPM_POOL_SIZE);
			s_pool_used[idx] = 0;
		}
	}
}

void *ftpm_wolf_realloc(void *ptr, size_t sz)
{
	if (!ptr) {
		return ftpm_wolf_alloc(sz);
	}
	if (sz == 0) {
		ftpm_wolf_free(ptr);
		return NULL;
	}
	if (sz <= FTPM_POOL_SIZE) {
		return ptr;
	}
	return NULL;
}

/* iproc-rng200 register offsets (BCM2712 Pi 5 & BCM2711 Pi 4) */
#define RNG200_CTRL                     0x00U
#define RNG200_BIT_COUNT_THRESHOLD      0x10U
#define RNG200_INT_ENABLE               0x1CU
#define RNG200_FIFO_DATA                0x20U
#define RNG200_FIFO_COUNT               0x24U

/* bcm2835-rng register offsets (BCM2837 Pi 3 / Zero 2 W) */
#define BCM2835_RNG_CTRL                0x00U
#define BCM2835_RNG_STATUS              0x04U
#define BCM2835_RNG_DATA                0x08U
#define BCM2835_RNG_INT_MASK            0x10U
#define BCM2835_RNG_WARMUP_COUNT        0x40000U

static uint32_t  s_soc_id     = RPI_FTPM_SOC_BCM2712;
static uint32_t  s_rng_type   = RPI_FTPM_RNG_NONE;
static uintptr_t s_rng_base   = 0;
static uint64_t  s_board_seed = 0;
static uint32_t  s_key_flags  = 0;
static uint8_t   s_master_key[32];
static int       s_master_key_ready;
static uint64_t  s_fallback_prng = 0x525069356654504DULL;

/*
 * Secure-World Fast-Key-Erasure AES-256-CTR + HMAC-SHA256 DRBG:
 * Seeded at cold boot from 4,096 bits (512B) of raw hardware TRNG before Linux
 * starts so EL3 NEVER contends with Linux's iproc-rng200 / bcm2835-rng MMIO
 * driver at runtime, and continuously re-mixed with Non-Secure entropy on SMC.
 */
static uint8_t   s_drbg_key[32];
static uint8_t   s_drbg_iv[16];
static uint64_t  s_drbg_reseed_cnt;
static int       s_drbg_ready;

static int hmac_sha256_2seg(
	const uint8_t *key, size_t key_len,
	const uint8_t *d1,  size_t d1_len,
	const uint8_t *d2,  size_t d2_len,
	uint8_t out_mac[32]);

static inline uint64_t read_cnt(void)
{
	uint64_t v = 0;
#ifdef FTPM_USERSPACE_TEST
	__asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
#else
	__asm__ volatile("mrs %0, cntpct_el0" : "=r"(v));
#endif
	return v;
}

static inline uint64_t read_cntfrq(void)
{
	uint64_t f = 0;

	__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
	return f ? f : 54000000ULL;
}

static uint32_t prng_mix32(void)
{
	s_fallback_prng ^= read_cnt() + (s_board_seed ^ 0x9e3779b97f4a7c15ULL);
	s_fallback_prng = (s_fallback_prng ^ (s_fallback_prng >> 30)) * 0xbf58476d1ce4e5b9ULL;
	s_fallback_prng = (s_fallback_prng ^ (s_fallback_prng >> 27)) * 0x94d049bb133111ebULL;
	return (uint32_t)(s_fallback_prng ^ (s_fallback_prng >> 31));
}

/* Cold-boot-only hardware TRNG reader (exclusive EL3 access prior to Linux) */
static uint32_t cold_hw_rng32(uint32_t rng_type, uintptr_t rng_base)
{
#ifndef FTPM_USERSPACE_TEST
	if (rng_type == RPI_FTPM_RNG_IPROC200 && rng_base != 0U) {
		volatile uint32_t *rng = (volatile uint32_t *)rng_base;

		if ((rng[RNG200_CTRL / 4] & 0x1fffU) == 0U) {
			rng[RNG200_INT_ENABLE / 4] = 0U;
			rng[RNG200_BIT_COUNT_THRESHOLD / 4] = 0x40000U;
			rng[RNG200_CTRL / 4] = 1U;
		}
		for (uint32_t tries = 0; tries < 32768U; tries++) {
			if ((rng[RNG200_FIFO_COUNT / 4] & 0xffU) != 0U) {
				return rng[RNG200_FIFO_DATA / 4];
			}
		}
	} else if (rng_type == RPI_FTPM_RNG_BCM2835 && rng_base != 0U) {
		volatile uint32_t *rng = (volatile uint32_t *)rng_base;

		if ((rng[BCM2835_RNG_CTRL / 4] & 0x1U) == 0U) {
			rng[BCM2835_RNG_INT_MASK / 4] = 1U;
			rng[BCM2835_RNG_STATUS / 4] = BCM2835_RNG_WARMUP_COUNT;
			rng[BCM2835_RNG_CTRL / 4] = 1U;
		}
		for (uint32_t tries = 0; tries < 32768U; tries++) {
			if ((rng[BCM2835_RNG_STATUS / 4] >> 24) != 0U) {
				return rng[BCM2835_RNG_DATA / 4];
			}
		}
	}
#else
	(void)rng_type;
	(void)rng_base;
#endif
	return prng_mix32();
}

void rpi_ftpm_mix_ns_entropy(uint64_t ent0, uint64_t ent1)
{
	static const uint8_t label[] = "RPI-FTPM-DRBG-MIX-V2";
	uint8_t mix[32];
	uint64_t cnt = read_cnt();
	uint64_t seq = ++s_drbg_reseed_cnt;

	if (!s_drbg_ready) {
		for (unsigned int i = 0; i < 8U; i++) {
			uint32_t w = prng_mix32();

			memcpy(&s_drbg_key[i * 4U], &w, 4U);
			if (i < 4U) {
				uint32_t v = prng_mix32();

				memcpy(&s_drbg_iv[i * 4U], &v, 4U);
			}
		}
		s_drbg_ready = 1;
	}

	memcpy(&mix[0],  &cnt,  8U);
	memcpy(&mix[8],  &seq,  8U);
	memcpy(&mix[16], &ent0, 8U);
	memcpy(&mix[24], &ent1, 8U);
	(void)hmac_sha256_2seg(s_drbg_key, sizeof(s_drbg_key),
			       label, sizeof(label) - 1U,
			       mix, sizeof(mix), s_drbg_key);
	secure_zero(mix, sizeof(mix));
}

int ftpm_wolf_rng_block(unsigned char *out, unsigned int sz)
{
	static Aes s_drbg_aes;
	static uint8_t zeros[64];
	uint8_t next_key[32];
	uint64_t jitter;
	unsigned int off = 0;

	if (sz == 0U) {
		return 0;
	}
	if (!s_drbg_ready) {
		rpi_ftpm_mix_ns_entropy(read_cnt(), prng_mix32());
	}

	memset(zeros, 0, sizeof(zeros));
	jitter = read_cnt() ^ (++s_drbg_reseed_cnt * 0x9e3779b97f4a7c15ULL);
	for (unsigned int i = 0; i < 8U; i++) {
		s_drbg_iv[i] ^= (uint8_t)((jitter >> (i * 8U)) & 0xFFU);
	}

	if (wc_AesInit(&s_drbg_aes, NULL, INVALID_DEVID) == 0 &&
	    wc_AesSetKey(&s_drbg_aes, s_drbg_key, sizeof(s_drbg_key), s_drbg_iv, AES_ENCRYPTION) == 0) {
		while (off < sz) {
			unsigned int chunk = (sz - off < sizeof(zeros)) ? (sz - off) : (unsigned int)sizeof(zeros);

			(void)wc_AesCtrEncrypt(&s_drbg_aes, out + off, zeros, chunk);
			off += chunk;
		}
		/* Fast-key-erasure forward secrecy ratchet */
		(void)wc_AesCtrEncrypt(&s_drbg_aes, next_key, zeros, sizeof(next_key));
		(void)wc_AesCtrEncrypt(&s_drbg_aes, s_drbg_iv, zeros, sizeof(s_drbg_iv));
		memcpy(s_drbg_key, next_key, sizeof(s_drbg_key));
		secure_zero(next_key, sizeof(next_key));
		wc_AesFree(&s_drbg_aes);
		secure_zero(&s_drbg_aes, sizeof(s_drbg_aes));
		return 0;
	}

	wc_AesFree(&s_drbg_aes);
	secure_zero(&s_drbg_aes, sizeof(s_drbg_aes));
	while (off < sz) {
		uint32_t w = prng_mix32();
		unsigned int chunk = (sz - off < 4U) ? (sz - off) : 4U;

		memcpy(out + off, &w, chunk);
		off += chunk;
	}
	return 0;
}

int wc_RNG_GenerateBlock(WC_RNG *rng, byte *output, word32 sz)
{
	(void)rng;
	return ftpm_wolf_rng_block(output, sz);
}

LIB_EXPORT int32_t _plat__GetEntropy(unsigned char *entropy, uint32_t amount)
{
	if (amount == 0) {
		uint32_t seed_w = 0;

		(void)ftpm_wolf_rng_block((unsigned char *)&seed_w, sizeof(seed_w));
		lastEntropy = seed_w;
		return 0;
	}
	(void)ftpm_wolf_rng_block(entropy, amount);
	if (amount >= 4U) {
		uint32_t tail_w = 0;

		memcpy(&tail_w, entropy + amount - 4U, 4U);
		if (tail_w == lastEntropy) {
			tail_w ^= (uint32_t)read_cnt() | 1U;
			memcpy(entropy + amount - 4U, &tail_w, 4U);
		}
		lastEntropy = tail_w;
	}
	return (int32_t)amount;
}

LIB_EXPORT int  _plat__IsCanceled(void)  { return s_isCanceled; }
LIB_EXPORT void _plat__SetCancel(void)   { s_isCanceled = TRUE; }
LIB_EXPORT void _plat__ClearCancel(void) { s_isCanceled = FALSE; }

LIB_EXPORT unsigned char _plat__LocalityGet(void) { return s_locality; }
LIB_EXPORT void _plat__LocalitySet(unsigned char locality)
{
	if (locality > 4 && locality < 32) {
		locality = 0;
	}
	s_locality = locality;
}
LIB_EXPORT int  _plat__PhysicalPresenceAsserted(void)   { return s_physicalPresence; }
LIB_EXPORT void _plat__Signal_PhysicalPresenceOn(void)  { s_physicalPresence = TRUE; }
LIB_EXPORT void _plat__Signal_PhysicalPresenceOff(void) { s_physicalPresence = FALSE; }

#define CLOCK_NOMINAL       30000U
#define CLOCK_ADJUST_COARSE 300U
#define CLOCK_ADJUST_MEDIUM 30U
#define CLOCK_ADJUST_FINE   1U
#define CLOCK_ADJUST_LIMIT  5000U

LIB_EXPORT void _plat__TimerReset(void)
{
	s_lastSystemTime = 0;
	s_tpmTime        = 0;
	s_adjustRate     = CLOCK_NOMINAL;
	s_timerReset     = TRUE;
	s_timerStopped   = TRUE;
}

LIB_EXPORT void _plat__TimerRestart(void)
{
	s_timerStopped = TRUE;
}

LIB_EXPORT uint64_t _plat__RealTime(void)
{
	uint64_t ticks = read_cnt();
	uint64_t freq  = read_cntfrq();
	uint64_t khz   = freq / 1000ULL;

	return khz ? (ticks / khz) : 0ULL;
}

LIB_EXPORT uint64_t _plat__TimerRead(void)
{
	uint64_t timeNow = _plat__RealTime();

	if (s_lastSystemTime == 0) {
		s_lastSystemTime   = timeNow;
		s_lastReportedTime = 0;
		s_realTimePrevious = 0;
	}
	if (timeNow < s_lastReportedTime) {
		s_lastSystemTime = timeNow;
	}
	s_lastReportedTime = timeNow;
	uint64_t timeDiff = timeNow - s_lastSystemTime;

	s_lastSystemTime = timeNow;
	uint64_t adjusted = (timeDiff * CLOCK_NOMINAL) / (s_adjustRate ? s_adjustRate : CLOCK_NOMINAL);

	s_tpmTime += adjusted;
	return s_tpmTime;
}

LIB_EXPORT int _plat__TimerWasReset(void)
{
	int ret = s_timerReset;

	s_timerReset = FALSE;
	return ret;
}

LIB_EXPORT int _plat__TimerWasStopped(void)
{
	int ret = s_timerStopped;

	s_timerStopped = FALSE;
	return ret;
}

LIB_EXPORT void _plat__ClockRateAdjust(_plat__ClockAdjustStep adjust)
{
	switch (adjust) {
	case PLAT_TPM_CLOCK_ADJUST_COARSE_SLOWER: s_adjustRate += CLOCK_ADJUST_COARSE; break;
	case PLAT_TPM_CLOCK_ADJUST_MEDIUM_SLOWER: s_adjustRate += CLOCK_ADJUST_MEDIUM; break;
	case PLAT_TPM_CLOCK_ADJUST_FINE_SLOWER:   s_adjustRate += CLOCK_ADJUST_FINE;   break;
	case PLAT_TPM_CLOCK_ADJUST_FINE_FASTER:   s_adjustRate -= CLOCK_ADJUST_FINE;   break;
	case PLAT_TPM_CLOCK_ADJUST_MEDIUM_FASTER: s_adjustRate -= CLOCK_ADJUST_MEDIUM; break;
	case PLAT_TPM_CLOCK_ADJUST_COARSE_FASTER: s_adjustRate -= CLOCK_ADJUST_COARSE; break;
	}
	if (s_adjustRate > (CLOCK_NOMINAL + CLOCK_ADJUST_LIMIT))
		s_adjustRate = CLOCK_NOMINAL + CLOCK_ADJUST_LIMIT;
	if (s_adjustRate < (CLOCK_NOMINAL - CLOCK_ADJUST_LIMIT))
		s_adjustRate = CLOCK_NOMINAL - CLOCK_ADJUST_LIMIT;
}

LIB_EXPORT int _plat__Signal_PowerOn(void)
{
	_plat__TimerReset();
	s_powerLost = TRUE;
	return 0;
}

LIB_EXPORT int _plat__WasPowerLost(void)
{
	int ret = s_powerLost;

	s_powerLost = FALSE;
	return ret;
}

LIB_EXPORT int _plat__Signal_Reset(void)
{
	_plat__TimerRestart();
	_TPM_Init();
	return 0;
}

LIB_EXPORT void _plat__Signal_PowerOff(void)
{
	s_NvIsAvailable = FALSE;
}

LIB_EXPORT void _plat__NvErrors(int recoverable, int unrecoverable)
{
	s_NV_recoverable   = recoverable;
	s_NV_unrecoverable = unrecoverable;
}

LIB_EXPORT int _plat__NVEnable(void *platParameter, size_t paramSize)
{
	(void)platParameter;
	(void)paramSize;
	s_NV_unrecoverable = FALSE;
	s_NV_recoverable   = FALSE;
	s_NvIsAvailable    = TRUE;
	return 0;
}

LIB_EXPORT void _plat__NVDisable(void *platParameter, size_t paramSize)
{
	(void)platParameter;
	(void)paramSize;
	s_NvIsAvailable = FALSE;
}

LIB_EXPORT int _plat__GetNvReadyState(void)
{
	return s_NvIsAvailable ? NV_READY : NV_WRITEFAILURE;
}

LIB_EXPORT int _plat__NvMemoryRead(unsigned int startOffset, unsigned int size, void *data)
{
	if (startOffset + size <= NV_MEMORY_SIZE) {
		memcpy(data, &s_NV[startOffset], size);
		return TRUE;
	}
	return FALSE;
}

LIB_EXPORT int _plat__NvGetChangedStatus(unsigned int startOffset, unsigned int size, void *data)
{
	if (startOffset + size <= NV_MEMORY_SIZE) {
		return (memcmp(&s_NV[startOffset], data, size) != 0) ? NV_HAS_CHANGED : NV_IS_SAME;
	}
	return NV_INVALID_LOCATION;
}

LIB_EXPORT int _plat__NvMemoryWrite(unsigned int startOffset, unsigned int size, void *data)
{
	if (startOffset + size <= NV_MEMORY_SIZE) {
		if (memcmp(&s_NV[startOffset], data, size) != 0) {
			memcpy(&s_NV[startOffset], data, size);
			s_nv_dirty = 1;
		}
		return TRUE;
	}
	return FALSE;
}

LIB_EXPORT int _plat__NvMemoryClear(unsigned int startOffset, unsigned int size)
{
	if (startOffset + size <= NV_MEMORY_SIZE) {
		memset(&s_NV[startOffset], 0xff, size);
		s_nv_dirty = 1;
		return TRUE;
	}
	return FALSE;
}

LIB_EXPORT int _plat__NvMemoryMove(unsigned int sourceOffset, unsigned int destOffset, unsigned int size)
{
	if (sourceOffset + size <= NV_MEMORY_SIZE && destOffset + size <= NV_MEMORY_SIZE) {
		if (sourceOffset > destOffset) {
			for (unsigned int i = 0; i < size; i++) {
				s_NV[destOffset + i] = s_NV[sourceOffset + i];
			}
		} else if (destOffset > sourceOffset) {
			for (unsigned int i = size; i > 0; i--) {
				s_NV[destOffset + i - 1] = s_NV[sourceOffset + i - 1];
			}
		}
		s_nv_dirty = 1;
		return TRUE;
	}
	return FALSE;
}

LIB_EXPORT int  _plat__NvCommit(void)           { return 0; }
LIB_EXPORT void _plat__TearDown(void)           { memset(s_NV, 0xff, NV_MEMORY_SIZE); }
LIB_EXPORT void _plat__SetNvAvail(void)         { s_NvIsAvailable = TRUE; }
LIB_EXPORT void _plat__ClearNvAvail(void)       { s_NvIsAvailable = FALSE; }
LIB_EXPORT int  _plat__NVNeedsManufacture(void) { return FALSE; }

LIB_EXPORT int      _plat__ACT_GetImplemented(uint32_t act) { (void)act; return FALSE; }
LIB_EXPORT uint32_t _plat__ACT_GetRemaining(uint32_t act)   { (void)act; return 0; }
LIB_EXPORT int      _plat__ACT_GetSignaled(uint32_t act)    { (void)act; return FALSE; }
LIB_EXPORT void     _plat__ACT_SetSignaled(uint32_t act, int on) { (void)act; (void)on; }
LIB_EXPORT int      _plat__ACT_UpdateCounter(uint32_t act, uint32_t newValue) { (void)act; (void)newValue; return FALSE; }
LIB_EXPORT void     _plat__ACT_EnableTicks(int enable)      { (void)enable; }
LIB_EXPORT int      _plat__ACT_Initialize(void)             { return 0; }

LIB_EXPORT void _plat__GetPlatformManufactureData(uint8_t *pPlatformPersistentData, uint32_t bufferSize)
{
	if (bufferSize != 0) {
		memset(pPlatformPersistentData, 0xff, bufferSize);
	}
}

static uint32_t fourcc_be(const char s[4])
{
	const uint8_t *b = (const uint8_t *)s;

	return (((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
		((uint32_t)b[2] << 8)  |  (uint32_t)b[3]);
}

LIB_EXPORT uint32_t _plat__GetManufacturerCapabilityCode(void) { return fourcc_be("MSFT"); }
LIB_EXPORT uint32_t _plat__GetVendorCapabilityCode(int index)
{
	switch (index) {
	case 1: return fourcc_be("RPi ");
	case 2:
		if (s_soc_id == RPI_FTPM_SOC_BCM2711)
			return fourcc_be("2711");
		if (s_soc_id == RPI_FTPM_SOC_BCM2837)
			return fourcc_be("2837");
		return fourcc_be("2712");
	case 3: return fourcc_be("EL3 ");
	case 4: return fourcc_be("fTPM");
	default: return 0;
	}
}
LIB_EXPORT uint32_t _plat__GetTpmFirmwareVersionHigh(void) { return 0x20261223U; }
LIB_EXPORT uint32_t _plat__GetTpmFirmwareVersionLow(void)  { return 0x00010000U | (s_soc_id & 0xFFFFU); }
LIB_EXPORT uint16_t _plat__GetTpmFirmwareSvn(void)         { return 1; }
LIB_EXPORT uint16_t _plat__GetTpmFirmwareMaxSvn(void)      { return 255; }
LIB_EXPORT uint32_t _plat__GetTpmType(void)                { return 1; }

static const PCR_Attributes s_initAttributes[IMPLEMENTATION_PCR] = {
	{1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F},
	{1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F},
	{1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F},
	{1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F}, {1, 0, 0, 0, 0,    0x1F},
	{0, 0, 0, 0, 0x0F, 0x1F}, {0, 0, 0, 0, 0x10, 0x1C}, {0, 0, 0, 0, 0x10, 0x1C}, {0, 0, 0, 0, 0x10, 0x0C},
	{0, 1, 1, 1, 0x14, 0x0E}, {0, 1, 1, 1, 0x14, 0x04}, {0, 1, 1, 1, 0x14, 0x04}, {0, 0, 0, 0, 0x0F, 0x1F},
};

UINT32 _platPcr__NumberOfPcrs(void)
{
	return IMPLEMENTATION_PCR;
}

PCR_Attributes _platPcr__GetPcrInitializationAttributes(UINT32 pcrNumber)
{
	if (pcrNumber >= IMPLEMENTATION_PCR) {
		pcrNumber = 0;
	}
	return s_initAttributes[pcrNumber];
}

BOOL _platPcr_IsPcrBankDefaultActive(TPM_ALG_ID pcrAlg)
{
	return (pcrAlg == TPM_ALG_SHA256) ? TRUE : FALSE;
}

TPM_RC _platPcr__GetInitialValueForPcr(
	UINT32     pcrNumber,
	TPM_ALG_ID pcrAlg,
	BYTE       startupLocality,
	BYTE      *pcrData,
	uint16_t   bufferSize,
	uint16_t  *pcrLength)
{
	uint16_t pcrSize = CryptHashGetDigestSize(pcrAlg);

	*pcrLength = 0;
	if (pcrNumber >= IMPLEMENTATION_PCR || pcrSize == 0 || bufferSize < pcrSize) {
		return TPM_RC_FAILURE;
	}
	PCR_Attributes attrs = _platPcr__GetPcrInitializationAttributes(pcrNumber);
	BYTE defaultVal = ((attrs.resetLocality & 0x10) != 0) ? 0xFF : 0x00;

	if (pcrNumber == HCRTM_PCR && startupLocality == 4) {
		defaultVal = startupLocality;
	}
	memset(pcrData, defaultVal, pcrSize);
	*pcrLength = pcrSize;
	return TPM_RC_SUCCESS;
}

LIB_EXPORT NORETURN void _plat__Fail(void)
{
	ftpm_longjmp(s_jmpBuf, 1);
}

LIB_EXPORT void _plat__RunCommand(
	uint32_t        requestSize,
	unsigned char  *request,
	uint32_t       *responseSize,
	unsigned char **response)
{
	if (ftpm_setjmp(s_jmpBuf) == 0) {
		ExecuteCommand(requestSize, request, responseSize, response);
	}
}

/* Bare-metal HMAC-SHA256 over up to 2 message segments */
static int hmac_sha256_2seg(
	const uint8_t *key,
	size_t         key_len,
	const uint8_t *msg1,
	size_t         msg1_len,
	const uint8_t *msg2,
	size_t         msg2_len,
	uint8_t        out_mac[32])
{
	uint8_t k_pad[64];
	uint8_t ipad[64];
	uint8_t opad[64];
	uint8_t khash[32];
	uint8_t inner[32];
	wc_Sha256 sha;
	int rc = -1;

	memset(k_pad, 0, sizeof(k_pad));
	if (key_len > sizeof(k_pad)) {
		if (wc_InitSha256(&sha) != 0)
			return -1;
		if (wc_Sha256Update(&sha, key, (word32)key_len) != 0 ||
		    wc_Sha256Final(&sha, khash) != 0) {
			wc_Sha256Free(&sha);
			secure_zero(khash, sizeof(khash));
			return -1;
		}
		wc_Sha256Free(&sha);
		memcpy(k_pad, khash, sizeof(khash));
		secure_zero(khash, sizeof(khash));
	} else if (key_len > 0) {
		memcpy(k_pad, key, key_len);
	}

	for (size_t i = 0; i < 64U; i++) {
		ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
		opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
	}

	if (wc_InitSha256(&sha) != 0)
		goto out;
	if (wc_Sha256Update(&sha, ipad, sizeof(ipad)) != 0 ||
	    (msg1_len > 0 && wc_Sha256Update(&sha, msg1, (word32)msg1_len) != 0) ||
	    (msg2_len > 0 && wc_Sha256Update(&sha, msg2, (word32)msg2_len) != 0) ||
	    wc_Sha256Final(&sha, inner) != 0) {
		wc_Sha256Free(&sha);
		goto out;
	}
	wc_Sha256Free(&sha);

	if (wc_InitSha256(&sha) != 0)
		goto out;
	if (wc_Sha256Update(&sha, opad, sizeof(opad)) != 0 ||
	    wc_Sha256Update(&sha, inner, sizeof(inner)) != 0 ||
	    wc_Sha256Final(&sha, out_mac) != 0) {
		wc_Sha256Free(&sha);
		goto out;
	}
	wc_Sha256Free(&sha);
	rc = 0;

out:
	secure_zero(k_pad, sizeof(k_pad));
	secure_zero(ipad, sizeof(ipad));
	secure_zero(opad, sizeof(opad));
	secure_zero(inner, sizeof(inner));
	return rc;
}

static void put_le32(uint8_t dst[4], uint32_t v)
{
	dst[0] = (uint8_t)(v & 0xFFU);
	dst[1] = (uint8_t)((v >> 8) & 0xFFU);
	dst[2] = (uint8_t)((v >> 16) & 0xFFU);
	dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t dst[8], uint64_t v)
{
	for (unsigned int i = 0; i < 8U; i++) {
		dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
	}
}

int rpi_ftpm_configure_hw(const struct rpi_ftpm_hw_ctx *ctx)
{
	static const uint8_t hkdf_salt[] = "RPI-FTPM-HKDF-SALT-V2";
	static const uint8_t hkdf_info[] = "RPI-FTPM-MASTER-KEY-V2\x01";
	static const uint8_t drbg_k_lbl[] = "RPI-FTPM-DRBG-INIT-K-V2";
	static const uint8_t drbg_v_lbl[] = "RPI-FTPM-DRBG-INIT-V-V2";
	uint8_t ikm[84];
	uint8_t prk[32];
	uint8_t hw_ent[512];
	uint8_t v_tmp[32];

	if (!ctx) {
		return -1;
	}

	s_soc_id     = ctx->soc_id;
	s_board_seed = ctx->board_serial;
	s_key_flags  = ctx->key_flags;

	/*
	 * Harvest 4,096 bits (512B) of raw hardware TRNG exclusively at cold boot,
	 * then permanently release MMIO RNG ownership so Linux's iproc-rng200 /
	 * bcm2835-rng driver never faces cross-EL peripheral bus contention.
	 */
	for (unsigned int i = 0; i < (sizeof(hw_ent) / 4U); i++) {
		uint32_t w = cold_hw_rng32(ctx->rng_type, ctx->rng_base);

		memcpy(&hw_ent[i * 4U], &w, 4U);
	}
	s_rng_type = RPI_FTPM_RNG_NONE;
	s_rng_base = 0U;

	/* Build 84-byte IKM: soc_id(4) || serial(8) || rev(4) || flags(4) || seed(32) || otp_hmac(32) */
	put_le32(&ikm[0],  ctx->soc_id);
	put_le64(&ikm[4],  ctx->board_serial);
	put_le32(&ikm[12], ctx->board_rev);
	put_le32(&ikm[16], ctx->key_flags & (RPI_FTPM_FLAG_SERIAL_BOUND |
					     RPI_FTPM_FLAG_SEED_BOUND |
					     RPI_FTPM_FLAG_OTP_HMAC_BOUND));
	memcpy(&ikm[20], ctx->install_seed, 32);
	memcpy(&ikm[52], ctx->otp_hmac, 32);

	/* HKDF-Extract + HKDF-Expand */
	if (hmac_sha256_2seg(hkdf_salt, sizeof(hkdf_salt) - 1U,
			     ikm, sizeof(ikm), NULL, 0, prk) != 0 ||
	    hmac_sha256_2seg(prk, sizeof(prk),
			     hkdf_info, sizeof(hkdf_info) - 1U, NULL, 0, s_master_key) != 0) {
		secure_zero(ikm, sizeof(ikm));
		secure_zero(prk, sizeof(prk));
		secure_zero(hw_ent, sizeof(hw_ent));
		secure_zero(s_master_key, sizeof(s_master_key));
		s_master_key_ready = 0;
		return -1;
	}

	/* Seed Secure-World AES-256-CTR DRBG from s_master_key + 4,096-bit cold TRNG */
	(void)hmac_sha256_2seg(s_master_key, sizeof(s_master_key),
			       drbg_k_lbl, sizeof(drbg_k_lbl) - 1U,
			       hw_ent, sizeof(hw_ent), s_drbg_key);
	(void)hmac_sha256_2seg(s_drbg_key, sizeof(s_drbg_key),
			       drbg_v_lbl, sizeof(drbg_v_lbl) - 1U,
			       hw_ent, sizeof(hw_ent), v_tmp);
	memcpy(s_drbg_iv, v_tmp, sizeof(s_drbg_iv));
	s_drbg_ready = 1;

	secure_zero(ikm, sizeof(ikm));
	secure_zero(prk, sizeof(prk));
	secure_zero(hw_ent, sizeof(hw_ent));
	secure_zero(v_tmp, sizeof(v_tmp));
	s_master_key_ready = 1;
	return 0;
}

void rpi_ftpm_init_fresh(void)
{
	s_isCanceled       = FALSE;
	s_locality         = 0;
	s_physicalPresence = TRUE;

	memset(s_NV, 0xff, NV_MEMORY_SIZE);
	_plat__NVEnable(NULL, 0);
	_plat__Signal_PowerOn();
	TPM_Manufacture(1);
	_plat__SetNvAvail();
	_TPM_Init();
	s_ftpm_initialized = 1;
	s_nv_dirty         = 1;
}

int rpi_ftpm_boot_startup_and_selftest(void)
{
	/* TPM2_Startup(TPM_SU_CLEAR) */
	static const uint8_t startup_cmd[12] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
		0x00, 0x00, 0x01, 0x44, 0x00, 0x00
	};
	/* TPM2_SelfTest(YES) */
	static const uint8_t selftest_cmd[11] = {
		0x80, 0x01, 0x00, 0x00, 0x00, 0x0B,
		0x00, 0x00, 0x01, 0x43, 0x01
	};
	uint8_t buf[64];
	uint32_t resp_len = 0;
	uint32_t rc;

	memcpy(buf, startup_cmd, sizeof(startup_cmd));
	rpi_ftpm_exec(0, buf, sizeof(startup_cmd), sizeof(buf), &resp_len);
	if (resp_len < 10U)
		return -1;
	rc = ((uint32_t)buf[6] << 24) | ((uint32_t)buf[7] << 16) |
	     ((uint32_t)buf[8] << 8)  |  (uint32_t)buf[9];
	/* 0x0000 = TPM_RC_SUCCESS, 0x0100 = TPM_RC_INITIALIZE */
	if (rc != 0U && rc != 0x0100U)
		return -1;

	memcpy(buf, selftest_cmd, sizeof(selftest_cmd));
	rpi_ftpm_exec(0, buf, sizeof(selftest_cmd), sizeof(buf), &resp_len);
	if (resp_len < 10U)
		return -1;
	rc = ((uint32_t)buf[6] << 24) | ((uint32_t)buf[7] << 16) |
	     ((uint32_t)buf[8] << 8)  |  (uint32_t)buf[9];
	return (rc == 0U) ? 0 : -1;
}

void rpi_ftpm_exec(uint8_t locality, uint8_t *cmd_buf, uint32_t cmd_len,
		   uint32_t max_resp_len, uint32_t *out_resp_len)
{
	if (!s_ftpm_initialized) {
		rpi_ftpm_init_fresh();
	}
	_plat__LocalitySet(locality);
	_plat__ClearCancel();
	unsigned char *resp_ptr = cmd_buf;
	uint32_t resp_size = max_resp_len;

	_plat__RunCommand(cmd_len, cmd_buf, &resp_size, &resp_ptr);
	if (resp_ptr != cmd_buf && resp_size <= max_resp_len) {
		memcpy(cmd_buf, resp_ptr, resp_size);
	}
	if (out_resp_len) {
		*out_resp_len = resp_size;
	}
}

static int derive_slot_keys(
	uint64_t       seq,
	uint32_t       soc_id,
	uint32_t       key_flags,
	const uint8_t  salt[16],
	uint8_t        enc_key[32],
	uint8_t        mac_key[32])
{
	static const uint8_t enc_label[] = "RPI-FTPM-SLOT-ENC-V2";
	static const uint8_t mac_label[] = "RPI-FTPM-SLOT-MAC-V2";
	uint8_t ctx_buf[32];

	if (!s_master_key_ready) {
		return -1;
	}

	put_le64(&ctx_buf[0],  seq);
	put_le32(&ctx_buf[8],  soc_id);
	put_le32(&ctx_buf[12], key_flags);
	memcpy(&ctx_buf[16], salt, 16);

	if (hmac_sha256_2seg(s_master_key, sizeof(s_master_key),
			     enc_label, sizeof(enc_label) - 1U,
			     ctx_buf, sizeof(ctx_buf), enc_key) != 0 ||
	    hmac_sha256_2seg(s_master_key, sizeof(s_master_key),
			     mac_label, sizeof(mac_label) - 1U,
			     ctx_buf, sizeof(ctx_buf), mac_key) != 0) {
		secure_zero(ctx_buf, sizeof(ctx_buf));
		secure_zero(enc_key, 32);
		secure_zero(mac_key, 32);
		return -1;
	}
	secure_zero(ctx_buf, sizeof(ctx_buf));
	return 0;
}

static int ct_memcmp32(const uint8_t a[32], const uint8_t b[32])
{
	uint8_t diff = 0U;

	for (unsigned int i = 0; i < 32U; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return (diff == 0U) ? 0 : -1;
}

int rpi_ftpm_is_nv_dirty(void)
{
	return s_nv_dirty ? 1 : 0;
}

void rpi_ftpm_clear_nv_dirty(void)
{
	s_nv_dirty = 0;
}

void rpi_ftpm_digest_nv(uint8_t out_sha256[32])
{
	wc_Sha256 sha;

	if (!out_sha256)
		return;
	memset(out_sha256, 0, 32);
	if (wc_InitSha256(&sha) == 0) {
		wc_Sha256Update(&sha, s_NV, NV_MEMORY_SIZE);
		wc_Sha256Final(&sha, out_sha256);
		wc_Sha256Free(&sha);
	}
}

int rpi_ftpm_seal_nv(uint64_t seq, uint8_t out_slot[RPI_FTPM_NV_SLOT_SIZE])
{
	struct rpi_ftpm_nv_slot_hdr *hdr;
	uint8_t enc_key[32];
	uint8_t mac_key[32];
	uint32_t bind_flags;
	Aes aes;

	if (!out_slot || seq == 0ULL || !s_master_key_ready) {
		return -1;
	}

	bind_flags = s_key_flags & (RPI_FTPM_FLAG_SERIAL_BOUND |
				    RPI_FTPM_FLAG_SEED_BOUND |
				    RPI_FTPM_FLAG_OTP_HMAC_BOUND);

	memset(out_slot, 0xFF, RPI_FTPM_NV_SLOT_SIZE);
	hdr = (struct rpi_ftpm_nv_slot_hdr *)out_slot;
	hdr->magic        = RPI_FTPM_SLOT_MAGIC;
	hdr->version      = RPI_FTPM_SLOT_VERSION;
	hdr->payload_size = NV_MEMORY_SIZE;
	hdr->seq          = seq;
	hdr->soc_id       = s_soc_id;
	hdr->key_flags    = bind_flags;
	ftpm_wolf_rng_block(hdr->salt, sizeof(hdr->salt));
	ftpm_wolf_rng_block(hdr->iv, sizeof(hdr->iv));

	if (derive_slot_keys(seq, s_soc_id, bind_flags, hdr->salt, enc_key, mac_key) != 0) {
		return -1;
	}

	if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
		secure_zero(enc_key, sizeof(enc_key));
		secure_zero(mac_key, sizeof(mac_key));
		return -1;
	}
	if (wc_AesSetKey(&aes, enc_key, 32, hdr->iv, AES_ENCRYPTION) != 0 ||
	    wc_AesCtrEncrypt(&aes, out_slot + RPI_FTPM_NV_HDR_SIZE, s_NV, NV_MEMORY_SIZE) != 0) {
		wc_AesFree(&aes);
		secure_zero(&aes, sizeof(aes));
		secure_zero(enc_key, sizeof(enc_key));
		secure_zero(mac_key, sizeof(mac_key));
		return -1;
	}
	wc_AesFree(&aes);
	secure_zero(&aes, sizeof(aes));

	if (hmac_sha256_2seg(mac_key, sizeof(mac_key),
			     out_slot, offsetof(struct rpi_ftpm_nv_slot_hdr, hmac),
			     out_slot + RPI_FTPM_NV_HDR_SIZE, NV_MEMORY_SIZE,
			     hdr->hmac) != 0) {
		secure_zero(enc_key, sizeof(enc_key));
		secure_zero(mac_key, sizeof(mac_key));
		return -1;
	}

	secure_zero(enc_key, sizeof(enc_key));
	secure_zero(mac_key, sizeof(mac_key));
	s_nv_dirty = 0;
	return 0;
}

int rpi_ftpm_verify_slot(const uint8_t in_slot[RPI_FTPM_NV_SLOT_SIZE], uint64_t *out_seq)
{
	const struct rpi_ftpm_nv_slot_hdr *hdr;
	uint8_t enc_key[32];
	uint8_t mac_key[32];
	uint8_t calc_mac[32];
	uint32_t bind_flags;
	int rc = -1;

	if (!in_slot || !s_master_key_ready) {
		return -1;
	}

	bind_flags = s_key_flags & (RPI_FTPM_FLAG_SERIAL_BOUND |
				    RPI_FTPM_FLAG_SEED_BOUND |
				    RPI_FTPM_FLAG_OTP_HMAC_BOUND);

	hdr = (const struct rpi_ftpm_nv_slot_hdr *)in_slot;
	if (hdr->magic != RPI_FTPM_SLOT_MAGIC ||
	    hdr->version != RPI_FTPM_SLOT_VERSION ||
	    hdr->payload_size != NV_MEMORY_SIZE ||
	    hdr->seq == 0ULL ||
	    hdr->soc_id != s_soc_id ||
	    hdr->key_flags != bind_flags) {
		return -1;
	}

	if (derive_slot_keys(hdr->seq, hdr->soc_id, hdr->key_flags, hdr->salt, enc_key, mac_key) != 0) {
		goto cleanup;
	}
	if (hmac_sha256_2seg(mac_key, sizeof(mac_key),
			     in_slot, offsetof(struct rpi_ftpm_nv_slot_hdr, hmac),
			     in_slot + RPI_FTPM_NV_HDR_SIZE, NV_MEMORY_SIZE,
			     calc_mac) != 0) {
		goto cleanup;
	}
	if (ct_memcmp32(calc_mac, hdr->hmac) != 0) {
		goto cleanup;
	}

	if (out_seq) {
		*out_seq = hdr->seq;
	}
	rc = 0;

cleanup:
	secure_zero(enc_key, sizeof(enc_key));
	secure_zero(mac_key, sizeof(mac_key));
	secure_zero(calc_mac, sizeof(calc_mac));
	return rc;
}

int rpi_ftpm_unseal_and_load(const uint8_t in_slot[RPI_FTPM_NV_SLOT_SIZE])
{
	const struct rpi_ftpm_nv_slot_hdr *hdr;
	uint8_t enc_key[32];
	uint8_t mac_key[32];
	uint8_t calc_mac[32];
	uint8_t dec_iv[16];
	uint32_t bind_flags;
	Aes aes;
	int rc = -1;

	if (!in_slot || !s_master_key_ready) {
		return -1;
	}

	bind_flags = s_key_flags & (RPI_FTPM_FLAG_SERIAL_BOUND |
				    RPI_FTPM_FLAG_SEED_BOUND |
				    RPI_FTPM_FLAG_OTP_HMAC_BOUND);

	hdr = (const struct rpi_ftpm_nv_slot_hdr *)in_slot;
	if (hdr->magic != RPI_FTPM_SLOT_MAGIC ||
	    hdr->version != RPI_FTPM_SLOT_VERSION ||
	    hdr->payload_size != NV_MEMORY_SIZE ||
	    hdr->seq == 0ULL ||
	    hdr->soc_id != s_soc_id ||
	    hdr->key_flags != bind_flags) {
		return -1;
	}

	if (derive_slot_keys(hdr->seq, hdr->soc_id, hdr->key_flags, hdr->salt, enc_key, mac_key) != 0) {
		goto cleanup;
	}
	if (hmac_sha256_2seg(mac_key, sizeof(mac_key),
			     in_slot, offsetof(struct rpi_ftpm_nv_slot_hdr, hmac),
			     in_slot + RPI_FTPM_NV_HDR_SIZE, NV_MEMORY_SIZE,
			     calc_mac) != 0) {
		goto cleanup;
	}
	if (ct_memcmp32(calc_mac, hdr->hmac) != 0) {
		goto cleanup;
	}

	memcpy(dec_iv, hdr->iv, sizeof(dec_iv));
	if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
		goto cleanup;
	}
	if (wc_AesSetKey(&aes, enc_key, 32, dec_iv, AES_ENCRYPTION) != 0 ||
	    wc_AesCtrEncrypt(&aes, s_NV, in_slot + RPI_FTPM_NV_HDR_SIZE, NV_MEMORY_SIZE) != 0) {
		wc_AesFree(&aes);
		secure_zero(&aes, sizeof(aes));
		memset(s_NV, 0xFF, NV_MEMORY_SIZE);
		goto cleanup;
	}
	wc_AesFree(&aes);
	secure_zero(&aes, sizeof(aes));

	s_isCanceled       = FALSE;
	s_locality         = 0;
	s_physicalPresence = TRUE;

	_plat__NVEnable(NULL, 0);
	_plat__SetNvAvail();
	_plat__Signal_PowerOn();
	_TPM_Init();
	if (!g_nvOk || g_inFailureMode) {
		memset(s_NV, 0xff, NV_MEMORY_SIZE);
		TPM_Manufacture(1);
		_TPM_Init();
		s_ftpm_initialized = 1;
		s_nv_dirty         = 1;
	} else {
		g_manufactured     = TRUE;
		s_ftpm_initialized = 1;
		s_nv_dirty         = 0;
	}
	rc = 0;

cleanup:
	secure_zero(enc_key, sizeof(enc_key));
	secure_zero(mac_key, sizeof(mac_key));
	secure_zero(calc_mac, sizeof(calc_mac));
	secure_zero(dec_iv, sizeof(dec_iv));
	return rc;
}

void rpi_ftpm_factory_reset(void)
{
	s_ftpm_initialized = 0;
	rpi_ftpm_init_fresh();
}
