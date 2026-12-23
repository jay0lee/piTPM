/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _TPM_PROFILE_COMMON_H_
#define _TPM_PROFILE_COMMON_H_

#if (YES != 1 || NO != 0)
#  error YES or NO incorrectly set
#endif
#if defined(ALG_YES) || defined(ALG_NO)
#  error ALG_YES and ALG_NO should only be defined by TpmProfile_Common.h
#endif

#define ALG_YES                     YES
#define ALG_NO                      NO

#define BIG_ENDIAN_TPM              NO
#define LITTLE_ENDIAN_TPM           !BIG_ENDIAN_TPM
#define MOST_SIGNIFICANT_BIT_0      NO
#define LEAST_SIGNIFICANT_BIT_0     !MOST_SIGNIFICANT_BIT_0
#define AUTO_ALIGN                  NO

/* Symmetric Algorithms */
#define ALG_AES                     ALG_YES
#define     AES_128                     (YES * ALG_AES)
#define     AES_192                     (YES * ALG_AES)
#define     AES_256                     (YES * ALG_AES)

#define ALG_SM4                     ALG_NO
#define     SM4_128                     (NO  * ALG_SM4)

#define ALG_CAMELLIA                ALG_NO
#define     CAMELLIA_128                (YES * ALG_CAMELLIA)
#define     CAMELLIA_192                (NO  * ALG_CAMELLIA)
#define     CAMELLIA_256                (YES * ALG_CAMELLIA)

#define ALG_SYMCIPHER               (ALG_AES || ALG_SM4 || ALG_CAMELLIA)
#define ALG_CMAC                    (YES * ALG_SYMCIPHER)

#define ALG_CTR                     ALG_YES
#define ALG_OFB                     ALG_YES
#define ALG_CBC                     ALG_YES
#define ALG_CFB                     ALG_YES
#define ALG_ECB                     ALG_YES

/*
 * RSA Asymmetric Algorithms:
 * On Cortex-A76 (Pi 5) and Cortex-A72 (Pi 4), enable up to RSA-4096.
 * On Cortex-A53 (Pi 3 / Zero 2 W), cap at RSA-2048 so IRQ-masked EL3 SMC
 * key generation never exceeds ~1.5s.
 */
#define ALG_RSA                     ALG_YES
#define     RSA_1024                    (YES * ALG_RSA)
#define     RSA_2048                    (YES * ALG_RSA)
#ifdef RPI_FTPM_CORTEX_A53
#define     RSA_3072                    (NO  * ALG_RSA)
#define     RSA_4096                    (NO  * ALG_RSA)
#else
#define     RSA_3072                    (YES * ALG_RSA)
#define     RSA_4096                    (YES * ALG_RSA)
#endif
#define     RSA_16384                   (NO  * ALG_RSA)

#define     ALG_RSASSA                  (YES * ALG_RSA)
#define     ALG_RSAES                   (YES * ALG_RSA)
#define     ALG_RSAPSS                  (YES * ALG_RSA)
#define     ALG_OAEP                    (YES * ALG_RSA)

#define CRT_FORMAT_RSA              YES
#define RSA_DEFAULT_PUBLIC_EXPONENT 0x00010001

/* ECC Asymmetric Algorithms */
#define ALG_ECC                     ALG_YES
#define     ALG_ECDH                    (YES * ALG_ECC)
#define     ALG_ECDSA                   (YES * ALG_ECC)
#define     ALG_ECDAA                   (YES * ALG_ECC)
#define     ALG_SM2                     (NO  * ALG_ECC)
#define     ALG_ECSCHNORR               (YES * ALG_ECC)
#define     ALG_ECMQV                   (YES * ALG_ECC)
#define     ALG_KDF1_SP800_56A          (YES * ALG_ECC)
#define     ALG_EDDSA                   (NO  * ALG_ECC)
#define     ALG_EDDSA_PH                (NO  * ALG_ECC)

#define     ECC_NIST_P192               (YES * ALG_ECC)
#define     ECC_NIST_P224               (YES * ALG_ECC)
#define     ECC_NIST_P256               (YES * ALG_ECC)
#define     ECC_NIST_P384               (YES * ALG_ECC)
#define     ECC_NIST_P521               (YES * ALG_ECC)
#define     ECC_BN_P256                 (YES * ALG_ECC)
#define     ECC_BN_P638                 (NO  * ALG_ECC)
#define     ECC_SM2_P256                (NO  * ALG_ECC)
#define     ECC_BP_P256_R1              (NO  * ALG_ECC)
#define     ECC_BP_P384_R1              (NO  * ALG_ECC)
#define     ECC_BP_P512_R1              (NO  * ALG_ECC)
#define     ECC_CURVE_25519             (NO  * ALG_ECC)
#define     ECC_CURVE_448               (NO  * ALG_ECC)

/* Hash / XOF Algorithms */
#define ALG_MGF1                    ALG_YES
#define ALG_SHA1                    ALG_YES
#define ALG_SHA256                  ALG_YES
#define ALG_SHA256_192              ALG_NO
#define ALG_SHA384                  ALG_YES
#define ALG_SHA512                  ALG_YES
#define ALG_SHA3_256                ALG_NO
#define ALG_SHA3_384                ALG_NO
#define ALG_SHA3_512                ALG_NO
#define ALG_SM3_256                 ALG_NO
#define ALG_SHAKE256_192            ALG_NO
#define ALG_SHAKE256_256            ALG_NO
#define ALG_SHAKE256_512            ALG_NO

#define ALG_LMS                     ALG_NO
#define ALG_XMSS                    ALG_NO

#define ALG_KEYEDHASH               ALG_YES
#define ALG_HMAC                    ALG_YES
#define ALG_KDF2                    ALG_YES
#define ALG_KDF1_SP800_108          ALG_YES
#define ALG_XOR                     ALG_YES

#define ACT_SUPPORT                 NO
#define RH_ACT_0                        (YES * ACT_SUPPORT)
#define RH_ACT_1                        (NO  * ACT_SUPPORT)
#define RH_ACT_2                        (NO  * ACT_SUPPORT)
#define RH_ACT_3                        (NO  * ACT_SUPPORT)
#define RH_ACT_4                        (NO  * ACT_SUPPORT)
#define RH_ACT_5                        (NO  * ACT_SUPPORT)
#define RH_ACT_6                        (NO  * ACT_SUPPORT)
#define RH_ACT_7                        (NO  * ACT_SUPPORT)
#define RH_ACT_8                        (NO  * ACT_SUPPORT)
#define RH_ACT_9                        (NO  * ACT_SUPPORT)
#define RH_ACT_A                        (YES * ACT_SUPPORT)
#define RH_ACT_B                        (NO  * ACT_SUPPORT)
#define RH_ACT_C                        (NO  * ACT_SUPPORT)
#define RH_ACT_D                        (NO  * ACT_SUPPORT)
#define RH_ACT_E                        (NO  * ACT_SUPPORT)
#define RH_ACT_F                        (NO  * ACT_SUPPORT)

#define VENDOR_PERMANENT_AUTH_ENABLED NO
#undef  VENDOR_PERMANENT_AUTH_HANDLE

#define FIELD_UPGRADE_IMPLEMENTED   NO

#define MAX_COMMAND_SIZE            (4096 - 0x80)
#define MAX_RESPONSE_SIZE           (4096 - 0x80)

#define VENDOR_COMMAND_COUNT        0
#define MAX_VENDOR_BUFFER_SIZE      (MAX_RESPONSE_SIZE - 2)
#define PRIVATE_VENDOR_SPECIFIC_BYTES RSA_PRIVATE_SIZE

#define FW_LIMITED_SUPPORT          NO
#define SVN_LIMITED_SUPPORT         NO
#define EXTERNAL_NV                 YES

#endif /* _TPM_PROFILE_COMMON_H_ */
