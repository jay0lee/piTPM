/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _TPM_BUILD_SWITCHES_H_
#define _TPM_BUILD_SWITCHES_H_

#if defined(YES) || defined(NO)
#  error YES and NO should be defined in TpmBuildSwitches.h
#endif
#if defined(SET) || defined(CLEAR)
#  error SET and CLEAR should be defined in TpmBuildSwitches.h
#endif

#define YES   1
#define SET   1
#define NO    0
#define CLEAR 0

#ifndef TRUE
#  define TRUE 1
#endif
#ifndef FALSE
#  define FALSE 0
#endif

#ifndef DEBUG
#  ifdef NDEBUG
#    define DEBUG NO
#  else
#    define DEBUG YES
#  endif
#elif (DEBUG != NO) && (DEBUG != YES)
#  error DEBUG should be 0 or 1
#endif

#define SIMULATION                  NO
#define CRYPTO_LIB_REPORTING        NO
#define DRBG_DEBUG_PRINT            (NO  * DEBUG)
#define CERTIFYX509_DEBUG           (YES * DEBUG)
#define USE_DEBUG_RNG               (NO  * DEBUG)
#define RSA_INSTRUMENT              (NO  * DEBUG)
#define USE_RSA_KEY_CACHE           (NO  * DEBUG)
#define USE_KEY_CACHE_FILE          (NO  * DEBUG)
#define ALLOW_FORCE_FAILURE_MODE    NO
#define LIBRARY_COMPATIBILITY_CHECK NO
#define COMPILER_CHECKS             YES
#define RUNTIME_SIZE_CHECKS         YES
#define FIPS_COMPLIANT              YES
#define USE_SPEC_COMPLIANT_PROOFS   YES
#define SKIP_PROOF_ERRORS           NO
#define TABLE_DRIVEN_DISPATCH       YES
#define TABLE_DRIVEN_MARSHAL        NO
#define USE_MARSHALING_DEFINES      YES
#define COMPRESSED_LISTS            YES
#define USE_BIT_FIELD_STRUCTURES    NO
#define RSA_KEY_SIEVE               YES
#define _DRBG_STATE_SAVE            YES
#define USE_DA_USED                 YES
#define ENABLE_SELF_TESTS           YES
#define CLOCK_STOPS                 NO
#define ACCUMULATE_SELF_HEAL_TIMER  YES
#define FAIL_TRACE                  YES

#include <public/CompilerDependencies.h>

#endif /* _TPM_BUILD_SWITCHES_H_ */
