/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef WOLF_CRYPT_USER_SETTINGS_H
#define WOLF_CRYPT_USER_SETTINGS_H

#include <stddef.h>
#include <stdint.h>

void *ftpm_wolf_alloc(size_t sz);
void  ftpm_wolf_free(void *ptr);
void *ftpm_wolf_realloc(void *ptr, size_t sz);
int   ftpm_wolf_rng_block(unsigned char *out, unsigned int sz);

#define WOLFSSL_USER_IO
#define WOLFSSL_USE_ALIGN
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_DEV_RANDOM
#define NO_MAIN_DRIVER
#define NO_ERROR_STRINGS
#define NO_OLD_WC_NAMES
#define WOLFSSL_NO_MALLOC_CHECK

#define XMALLOC_USER
#define XMALLOC(s, h, t)     ftpm_wolf_alloc(s)
#define XFREE(p, h, t)       ftpm_wolf_free(p)
#define XREALLOC(p, n, h, t) ftpm_wolf_realloc(p, n)

#define CUSTOM_RAND_GENERATE_BLOCK ftpm_wolf_rng_block

/*
 * Fast stack-based bignum math without inline FP/SIMD assembly so
 * -mgeneral-regs-only is strictly honored inside EL3.
 */
#define USE_FAST_MATH
#define TFM_NO_ASM
#define FP_MAX_BITS          8192
#define TFM_TIMING_RESISTANT

#define WOLFSSL_AES_DIRECT
#define HAVE_AES_DECRYPT
#define HAVE_AES_ECB
#define WOLFSSL_AES_COUNTER
#define WOLFSSL_AES_CFB
#define WOLFSSL_AES_OFB

#define WOLFSSL_SHA224
#define WOLFSSL_SHA256
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_KEY_GEN

#define HAVE_ECC
#define ECC_USER_CURVES
#define HAVE_ECC192
#define HAVE_ECC224
#define HAVE_ECC256
#define HAVE_ECC384
#define HAVE_ECC521
#define WOLFSSL_PUBLIC_ECC_ADD_DBL
#define ECC_TIMING_RESISTANT
#define ECC_SHAMIR
#define NO_ECC_SIGN
#define NO_ECC_VERIFY
#define NO_ECC_SECP
#define NO_ECC_KEY_EXPORT

#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_DES3
#define NO_ASN
#define NO_CODING
#define NO_PWDBASED
#define NO_PKCS12
#define NO_PKCS8
#define NO_CERTS
#define NO_CRYPT_TEST
#define NO_CRYPT_BENCHMARK
#define WOLFCRYPT_ONLY

#define XSTRNCASECMP(s1, s2, n) strncmp((s1), (s2), (n))

#endif /* WOLF_CRYPT_USER_SETTINGS_H */
