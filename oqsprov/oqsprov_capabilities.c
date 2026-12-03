// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * OQS OpenSSL 3 provider
 *
 * Code strongly inspired by OpenSSL common provider capabilities.
 *
 * ToDo: Interop testing.
 */

#include <assert.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <string.h>

/* For TLS1_VERSION etc */
#include <openssl/params.h>
#include <openssl/ssl.h>

// internal, but useful OSSL define:
#define OSSL_NELEM(x) (sizeof(x) / sizeof((x)[0]))

// enables DTLS1.3 testing even before available in openssl master:
#if !defined(DTLS1_3_VERSION)
#define DTLS1_3_VERSION 0xFEFC
#endif

#include "oqs_prov.h"

typedef struct oqs_group_constants_st {
    unsigned int group_id; /* Group ID */
    unsigned int secbits;  /* Bits of security */
    int mintls;            /* Minimum TLS version, -1 unsupported */
    int maxtls;            /* Maximum TLS version (or 0 for undefined) */
    int mindtls;           /* Minimum DTLS version, -1 unsupported */
    int maxdtls;           /* Maximum DTLS version (or 0 for undefined) */
    int is_kem;            /* Always set */
} OQS_GROUP_CONSTANTS;

static OQS_GROUP_CONSTANTS oqs_group_list[] = {
    // ad-hoc assignments - take from OQS generate data structures
    ///// OQS_TEMPLATE_FRAGMENT_GROUP_ASSIGNMENTS_START
    {65024, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65025, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65026, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65027, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65028, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65029, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65030, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65031, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65032, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65033, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65034, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65035, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65036, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65037, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65038, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65039, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65059, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65060, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65061, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65062, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65063, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65064, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65065, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65066, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65067, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65068, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65069, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65070, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65071, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65072, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65073, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65074, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {512, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {0x11e9, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {0x11ea, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65056, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {513, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {0x2F4C, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {0x2FB7, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65057, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {0x11ec, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {0x11eb, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {514, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {0x2F4D, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {0x11ED, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65058, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65040, 128, -1, 0, -1, 0, 1},

    {65041, 128, -1, 0, -1, 0, 1},
    {65042, 128, -1, 0, -1, 0, 1},
    {65043, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65044, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65045, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65046, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65047, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65075, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65076, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65077, 128, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65078, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65079, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65080, 192, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    {65081, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},

    {65082, 256, TLS1_3_VERSION, 0, DTLS1_3_VERSION, 0, 1},
    ///// OQS_TEMPLATE_FRAGMENT_GROUP_ASSIGNMENTS_END
};

// Adds entries for tlsname, `ecx`_tlsname, `ecbp`_tlsname and `ecp`_tlsname
#define OQS_GROUP_ENTRY(tlsname, realname, algorithm, idx)                     \
    {OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME, #tlsname,          \
                            sizeof(#tlsname)),                                 \
     OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL,           \
                            #realname, sizeof(#realname)),                     \
     OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG, #algorithm,         \
                            sizeof(#algorithm)),                               \
     OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID,                             \
                     (unsigned int *)&oqs_group_list[idx].group_id),           \
     OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS,                  \
                     (unsigned int *)&oqs_group_list[idx].secbits),            \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS,                         \
                    (unsigned int *)&oqs_group_list[idx].mintls),              \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS,                         \
                    (unsigned int *)&oqs_group_list[idx].maxtls),              \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS,                        \
                    (unsigned int *)&oqs_group_list[idx].mindtls),             \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS,                        \
                    (unsigned int *)&oqs_group_list[idx].maxdtls),             \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_IS_KEM,                          \
                    (unsigned int *)&oqs_group_list[idx].is_kem),              \
     OSSL_PARAM_END}

static const OSSL_PARAM oqs_param_group_list[][11] = {
///// OQS_TEMPLATE_FRAGMENT_GROUP_NAMES_START

#ifdef OQS_ENABLE_KEM_efrodokem_640_aes
    OQS_GROUP_ENTRY(efrodo640aes, efrodo640aes, efrodo640aes, 0),

    OQS_GROUP_ENTRY(p256_efrodo640aes, p256_efrodo640aes, p256_efrodo640aes, 1),
    OQS_GROUP_ENTRY(x25519_efrodo640aes, x25519_efrodo640aes,
                    x25519_efrodo640aes, 2),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_640_shake
    OQS_GROUP_ENTRY(efrodo640shake, efrodo640shake, efrodo640shake, 3),

    OQS_GROUP_ENTRY(p256_efrodo640shake, p256_efrodo640shake,
                    p256_efrodo640shake, 4),
    OQS_GROUP_ENTRY(x25519_efrodo640shake, x25519_efrodo640shake,
                    x25519_efrodo640shake, 5),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_aes
    OQS_GROUP_ENTRY(efrodo976aes, efrodo976aes, efrodo976aes, 6),

    OQS_GROUP_ENTRY(p384_efrodo976aes, p384_efrodo976aes, p384_efrodo976aes, 7),
    OQS_GROUP_ENTRY(x448_efrodo976aes, x448_efrodo976aes, x448_efrodo976aes, 8),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_shake
    OQS_GROUP_ENTRY(efrodo976shake, efrodo976shake, efrodo976shake, 9),

    OQS_GROUP_ENTRY(p384_efrodo976shake, p384_efrodo976shake,
                    p384_efrodo976shake, 10),
    OQS_GROUP_ENTRY(x448_efrodo976shake, x448_efrodo976shake,
                    x448_efrodo976shake, 11),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_aes
    OQS_GROUP_ENTRY(efrodo1344aes, efrodo1344aes, efrodo1344aes, 12),

    OQS_GROUP_ENTRY(p521_efrodo1344aes, p521_efrodo1344aes, p521_efrodo1344aes,
                    13),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_shake
    OQS_GROUP_ENTRY(efrodo1344shake, efrodo1344shake, efrodo1344shake, 14),

    OQS_GROUP_ENTRY(p521_efrodo1344shake, p521_efrodo1344shake,
                    p521_efrodo1344shake, 15),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_aes
    OQS_GROUP_ENTRY(frodo640aes, frodo640aes, frodo640aes, 16),

    OQS_GROUP_ENTRY(p256_frodo640aes, p256_frodo640aes, p256_frodo640aes, 17),
    OQS_GROUP_ENTRY(x25519_frodo640aes, x25519_frodo640aes, x25519_frodo640aes,
                    18),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_shake
    OQS_GROUP_ENTRY(frodo640shake, frodo640shake, frodo640shake, 19),

    OQS_GROUP_ENTRY(p256_frodo640shake, p256_frodo640shake, p256_frodo640shake,
                    20),
    OQS_GROUP_ENTRY(x25519_frodo640shake, x25519_frodo640shake,
                    x25519_frodo640shake, 21),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_aes
    OQS_GROUP_ENTRY(frodo976aes, frodo976aes, frodo976aes, 22),

    OQS_GROUP_ENTRY(p384_frodo976aes, p384_frodo976aes, p384_frodo976aes, 23),
    OQS_GROUP_ENTRY(x448_frodo976aes, x448_frodo976aes, x448_frodo976aes, 24),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_shake
    OQS_GROUP_ENTRY(frodo976shake, frodo976shake, frodo976shake, 25),

    OQS_GROUP_ENTRY(p384_frodo976shake, p384_frodo976shake, p384_frodo976shake,
                    26),
    OQS_GROUP_ENTRY(x448_frodo976shake, x448_frodo976shake, x448_frodo976shake,
                    27),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_aes
    OQS_GROUP_ENTRY(frodo1344aes, frodo1344aes, frodo1344aes, 28),

    OQS_GROUP_ENTRY(p521_frodo1344aes, p521_frodo1344aes, p521_frodo1344aes,
                    29),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_shake
    OQS_GROUP_ENTRY(frodo1344shake, frodo1344shake, frodo1344shake, 30),

    OQS_GROUP_ENTRY(p521_frodo1344shake, p521_frodo1344shake,
                    p521_frodo1344shake, 31),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_512
    OQS_GROUP_ENTRY(mlkem512, mlkem512, mlkem512, 32),

    OQS_GROUP_ENTRY(SecP256r1MLKEM512, SecP256r1MLKEM512, SecP256r1MLKEM512,
                    33),
    OQS_GROUP_ENTRY(x25519_mlkem512, x25519_mlkem512, x25519_mlkem512, 34),
    OQS_GROUP_ENTRY(bp256_mlkem512, bp256_mlkem512, bp256_mlkem512, 35),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_768
    OQS_GROUP_ENTRY(mlkem768, mlkem768, mlkem768, 36),

    OQS_GROUP_ENTRY(p384_mlkem768, p384_mlkem768, p384_mlkem768, 37),
    OQS_GROUP_ENTRY(x448_mlkem768, x448_mlkem768, x448_mlkem768, 38),
    OQS_GROUP_ENTRY(bp384_mlkem768, bp384_mlkem768, bp384_mlkem768, 39),
    OQS_GROUP_ENTRY(X25519MLKEM768, X25519MLKEM768, X25519MLKEM768, 40),
    OQS_GROUP_ENTRY(SecP256r1MLKEM768, SecP256r1MLKEM768, SecP256r1MLKEM768,
                    41),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_1024
    OQS_GROUP_ENTRY(mlkem1024, mlkem1024, mlkem1024, 42),

    OQS_GROUP_ENTRY(p521_mlkem1024, p521_mlkem1024, p521_mlkem1024, 43),
    OQS_GROUP_ENTRY(SecP384r1MLKEM1024, SecP384r1MLKEM1024, SecP384r1MLKEM1024,
                    44),
    OQS_GROUP_ENTRY(bp512_mlkem1024, bp512_mlkem1024, bp512_mlkem1024, 45),
#endif
#ifdef OQS_ENABLE_KEM_bike_l1
    OQS_GROUP_ENTRY(bikel1, bikel1, bikel1, 46),

    OQS_GROUP_ENTRY(p256_bikel1, p256_bikel1, p256_bikel1, 47),
    OQS_GROUP_ENTRY(x25519_bikel1, x25519_bikel1, x25519_bikel1, 48),
#endif
#ifdef OQS_ENABLE_KEM_bike_l3
    OQS_GROUP_ENTRY(bikel3, bikel3, bikel3, 49),

    OQS_GROUP_ENTRY(p384_bikel3, p384_bikel3, p384_bikel3, 50),
    OQS_GROUP_ENTRY(x448_bikel3, x448_bikel3, x448_bikel3, 51),
#endif
#ifdef OQS_ENABLE_KEM_bike_l5
    OQS_GROUP_ENTRY(bikel5, bikel5, bikel5, 52),

    OQS_GROUP_ENTRY(p521_bikel5, p521_bikel5, p521_bikel5, 53),
#endif
#ifdef OQS_ENABLE_KEM_hqc_1
    OQS_GROUP_ENTRY(hqc1, hqc1, hqc1, 54),

    OQS_GROUP_ENTRY(p256_hqc1, p256_hqc1, p256_hqc1, 55),
    OQS_GROUP_ENTRY(x25519_hqc1, x25519_hqc1, x25519_hqc1, 56),
#endif
#ifdef OQS_ENABLE_KEM_hqc_3
    OQS_GROUP_ENTRY(hqc3, hqc3, hqc3, 57),

    OQS_GROUP_ENTRY(p384_hqc3, p384_hqc3, p384_hqc3, 58),
    OQS_GROUP_ENTRY(x448_hqc3, x448_hqc3, x448_hqc3, 59),
#endif
#ifdef OQS_ENABLE_KEM_hqc_5
    OQS_GROUP_ENTRY(hqc5, hqc5, hqc5, 60),

    OQS_GROUP_ENTRY(p521_hqc5, p521_hqc5, p521_hqc5, 61),
#endif
    ///// OQS_TEMPLATE_FRAGMENT_GROUP_NAMES_END
};

typedef struct oqs_sigalg_constants_st {
    unsigned int code_point; /* Code point */
    unsigned int secbits;    /* Bits of security */
    int mintls;              /* Minimum TLS version, -1 unsupported */
    int maxtls;              /* Maximum TLS version (or 0 for undefined) */
} OQS_SIGALG_CONSTANTS;

static OQS_SIGALG_CONSTANTS oqs_sigalg_list[] = {
    // ad-hoc assignments - take from OQS generate data structures
    ///// OQS_TEMPLATE_FRAGMENT_SIGALG_ASSIGNMENTS_START
    {0x0904, 128, TLS1_3_VERSION, 0},
    {0xff06, 128, TLS1_3_VERSION, 0},
    {0xff07, 128, TLS1_3_VERSION, 0},
    {0x0905, 192, TLS1_3_VERSION, 0},
    {0xff08, 192, TLS1_3_VERSION, 0},
    {0x0906, 256, TLS1_3_VERSION, 0},
    {0xff09, 256, TLS1_3_VERSION, 0},
    {0xfed7, 128, TLS1_3_VERSION, 0},
    {0xfed8, 128, TLS1_3_VERSION, 0},
    {0xfed9, 128, TLS1_3_VERSION, 0},
    {0xfedc, 128, TLS1_3_VERSION, 0},
    {0xfedd, 128, TLS1_3_VERSION, 0},
    {0xfede, 128, TLS1_3_VERSION, 0},
    {0xfeda, 256, TLS1_3_VERSION, 0},
    {0xfedb, 256, TLS1_3_VERSION, 0},
    {0xfedf, 256, TLS1_3_VERSION, 0},
    {0xfee0, 256, TLS1_3_VERSION, 0},
    {0xff7b, 128, TLS1_3_VERSION, 0},
    {0xff7c, 128, TLS1_3_VERSION, 0},
    {0xff7d, 128, TLS1_3_VERSION, 0},
    {0xff7e, 128, TLS1_3_VERSION, 0},
    {0xff7f, 192, TLS1_3_VERSION, 0},
    {0xff80, 192, TLS1_3_VERSION, 0},
    {0xff81, 256, TLS1_3_VERSION, 0},
    {0xff82, 256, TLS1_3_VERSION, 0},
    {0xff53, 128, TLS1_3_VERSION, 0},
    {0xff83, 128, -1, 0},
    {0xff84, 128, -1, 0},
    {0xff85, 128, -1, 0},
    {0xff86, 128, -1, 0},
    {0xff87, 192, -1, 0},
    {0xff88, 192, -1, 0},
    {0xff89, 256, -1, 0},
    {0xff8a, 256, -1, 0},
    {0xff8b, 128, -1, 0},
    {0xff8c, 128, -1, 0},
    {0xff8d, 128, TLS1_3_VERSION, 0},
    {0xff8e, 128, TLS1_3_VERSION, 0},
    {0xff8f, 192, -1, 0},
    {0xff90, 192, -1, 0},
    {0xff91, 256, -1, 0},
    {0xff92, 256, -1, 0},
    {0xff93, 128, -1, 0},
    {0xff94, 128, -1, 0},
    {0xff95, 128, TLS1_3_VERSION, 0},
    {0xff96, 128, TLS1_3_VERSION, 0},
    {0xff97, 192, -1, 0},
    {0xff98, 192, -1, 0},
    {0xff99, 256, -1, 0},
    {0xff9a, 256, -1, 0},
    {0xff9b, 128, -1, 0},
    {0xff9c, 128, -1, 0},
    {0xff9d, 128, -1, 0},
    {0xff9e, 128, -1, 0},
    {0xff9f, 128, TLS1_3_VERSION, 0},
    {0xffa0, 128, TLS1_3_VERSION, 0},
    {0xffa1, 128, -1, 0},
    {0xffa2, 128, -1, 0},
    {0xffa3, 128, -1, 0},
    {0xffa4, 128, -1, 0},
    {0xffa5, 128, -1, 0},
    {0xffa6, 128, -1, 0},
    {0xffa7, 192, -1, 0},
    {0xffa8, 192, -1, 0},
    {0xffa9, 192, -1, 0},
    {0xffaa, 192, -1, 0},
    {0xffab, 192, TLS1_3_VERSION, 0},
    {0xffac, 192, TLS1_3_VERSION, 0},
    {0xffad, 192, -1, 0},
    {0xffae, 192, -1, 0},
    {0xffaf, 192, -1, 0},
    {0xffb0, 192, -1, 0},
    {0xffb1, 192, -1, 0},
    {0xffb2, 192, -1, 0},
    {0xffb3, 256, -1, 0},
    {0xffb4, 256, -1, 0},
    {0xffb5, 256, -1, 0},
    {0xffb6, 256, -1, 0},
    {0xffb7, 256, TLS1_3_VERSION, 0},
    {0xffb8, 256, TLS1_3_VERSION, 0},
    {0xffb9, 256, -1, 0},
    {0xffba, 256, -1, 0},
    {0xffbb, 256, -1, 0},
    {0xffbc, 256, -1, 0},
    {0xffbd, 256, -1, 0},
    {0xffbe, 256, -1, 0},
    {0x0911, 128, TLS1_3_VERSION, 0},
    {0x0912, 128, TLS1_3_VERSION, 0},
    {0x0913, 192, TLS1_3_VERSION, 0},
    {0x0914, 192, TLS1_3_VERSION, 0},
    {0x0915, 256, TLS1_3_VERSION, 0},
    {0x0916, 256, TLS1_3_VERSION, 0},
    {0x0917, 128, TLS1_3_VERSION, 0},
    {0x0918, 128, TLS1_3_VERSION, 0},
    {0x0919, 192, TLS1_3_VERSION, 0},
    {0x091A, 192, TLS1_3_VERSION, 0},
    {0x091B, 256, TLS1_3_VERSION, 0},
    {0x091C, 256, TLS1_3_VERSION, 0},
    {0xffbf, 128, TLS1_3_VERSION, 0},
    {0xffc0, 128, TLS1_3_VERSION, 0},
    {0xffc1, 128, -1, 0},
    {0xffc2, 128, -1, 0},
    {0xffc3, 128, -1, 0},
    {0xffc4, 128, -1, 0},
    {0xffc5, 128, -1, 0},
    {0xffc6, 128, -1, 0},
    {0xffc7, 128, -1, 0},
    {0xffc8, 128, -1, 0},
    {0xffc9, 128, -1, 0},
    {0xffca, 128, -1, 0},
    {0xffcb, 192, TLS1_3_VERSION, 0},
    {0xffcc, 192, TLS1_3_VERSION, 0},
    {0xffcd, 192, -1, 0},
    {0xffce, 192, -1, 0},
    {0xffcf, 192, -1, 0},
    {0xffd0, 192, -1, 0},
    {0xffd1, 192, -1, 0},
    {0xffd2, 192, -1, 0},
    {0xffd3, 192, -1, 0},
    {0xffd4, 192, -1, 0},
    {0xffd5, 192, -1, 0},
    {0xffd6, 192, -1, 0},
    {0xffd7, 256, TLS1_3_VERSION, 0},
    {0xffd8, 256, TLS1_3_VERSION, 0},
    {0xffd9, 256, -1, 0},
    {0xffda, 256, -1, 0},
    {0xffdb, 256, -1, 0},
    {0xffdc, 256, -1, 0},
    {0xffdd, 256, -1, 0},
    {0xffde, 256, -1, 0},
    {0xffdf, 256, -1, 0},
    {0xffe0, 256, -1, 0},
    {0xffe1, 256, -1, 0},
    {0xffe2, 256, -1, 0},
    {0xffe3, 128, -1, 0},
    {0xffe4, 128, TLS1_3_VERSION, 0},
    {0xffe5, 192, -1, 0},
    {0xffe6, 192, -1, 0},
    {0xffe7, 256, -1, 0},
    {0xffe8, 256, -1, 0},
    {0xffe9, 128, -1, 0},
    {0xffea, 128, -1, 0},
    {0xffeb, 192, -1, 0},
    {0xffec, 192, -1, 0},
    {0xffed, 256, -1, 0},
    {0xffee, 256, -1, 0},
    {0xffef, 128, -1, 0},
    {0xfff0, 128, TLS1_3_VERSION, 0},
    {0xfff1, 192, -1, 0},
    {0xfff2, 192, -1, 0},
    {0xfff3, 256, -1, 0},
    {0xfff4, 256, -1, 0},
    {0xfff5, 128, -1, 0},
    {0xfff6, 128, -1, 0},
    {0xfff7, 192, -1, 0},
    {0xfff8, 192, -1, 0},
    {0xfff9, 256, -1, 0},
    {0xfffa, 256, -1, 0},
    {0xfffb, 128, -1, 0},
    {0xfffc, 128, -1, 0},
    {0xfffd, 128, -1, 0},
    {0xfffe, 128, TLS1_3_VERSION, 0},
    {0xffff, 128, -1, 0},
    {0xff50, 128, -1, 0},
    {0xfebf, 128, -1, 0},
    {0xfe9f, 128, -1, 0},
    {0xfe9e, 128, -1, 0},
    {0xfe9d, 128, -1, 0},
    {0xfe9c, 192, -1, 0},
    {0xfe9b, 192, -1, 0},
    {0xfe9a, 192, -1, 0},
    {0xfe99, 192, -1, 0},
    {0xfe2f, 192, -1, 0},
    {0xfe2e, 192, -1, 0},
    {0xfe2d, 192, -1, 0},
    {0xfe2c, 192, -1, 0},
    {0xfe2b, 192, -1, 0},
    {0xfe2a, 192, -1, 0},
    {0xfe26, 256, -1, 0},
    {0xfe25, 256, -1, 0},
    {0xfe24, 256, -1, 0},
    {0xfe23, 256, -1, 0},
    {0xfe22, 256, -1, 0},
    {0xfe14, 256, -1, 0},
    {0xfe13, 256, -1, 0},
    {0xfe12, 256, -1, 0},
    {0xfe11, 256, -1, 0},
    {0xfe10, 256, -1, 0},
    {0xfe0a, 128, TLS1_3_VERSION, 0},
    {0xfe09, 128, TLS1_3_VERSION, 0},
    {0xfe08, 192, -1, 0},
    {0xfe07, 192, -1, 0},
    {0xfe06, 256, -1, 0},
    {0xfe05, 256, -1, 0},
    ///// OQS_TEMPLATE_FRAGMENT_SIGALG_ASSIGNMENTS_END
};

int oqs_patch_codepoints() {
    ///// OQS_TEMPLATE_FRAGMENT_CODEPOINT_PATCHING_START
    if (getenv("OQS_CODEPOINT_EFRODO640AES"))
        oqs_group_list[0].group_id = atoi(getenv("OQS_CODEPOINT_EFRODO640AES"));
    if (getenv("OQS_CODEPOINT_P256_EFRODO640AES"))
        oqs_group_list[1].group_id =
            atoi(getenv("OQS_CODEPOINT_P256_EFRODO640AES"));
    if (getenv("OQS_CODEPOINT_X25519_EFRODO640AES"))
        oqs_group_list[2].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_EFRODO640AES"));
    if (getenv("OQS_CODEPOINT_EFRODO640SHAKE"))
        oqs_group_list[3].group_id =
            atoi(getenv("OQS_CODEPOINT_EFRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_P256_EFRODO640SHAKE"))
        oqs_group_list[4].group_id =
            atoi(getenv("OQS_CODEPOINT_P256_EFRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_X25519_EFRODO640SHAKE"))
        oqs_group_list[5].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_EFRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_EFRODO976AES"))
        oqs_group_list[6].group_id = atoi(getenv("OQS_CODEPOINT_EFRODO976AES"));
    if (getenv("OQS_CODEPOINT_P384_EFRODO976AES"))
        oqs_group_list[7].group_id =
            atoi(getenv("OQS_CODEPOINT_P384_EFRODO976AES"));
    if (getenv("OQS_CODEPOINT_X448_EFRODO976AES"))
        oqs_group_list[8].group_id =
            atoi(getenv("OQS_CODEPOINT_X448_EFRODO976AES"));
    if (getenv("OQS_CODEPOINT_EFRODO976SHAKE"))
        oqs_group_list[9].group_id =
            atoi(getenv("OQS_CODEPOINT_EFRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_EFRODO976SHAKE"))
        oqs_group_list[10].group_id =
            atoi(getenv("OQS_CODEPOINT_P384_EFRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_X448_EFRODO976SHAKE"))
        oqs_group_list[11].group_id =
            atoi(getenv("OQS_CODEPOINT_X448_EFRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_EFRODO1344AES"))
        oqs_group_list[12].group_id =
            atoi(getenv("OQS_CODEPOINT_EFRODO1344AES"));
    if (getenv("OQS_CODEPOINT_P521_EFRODO1344AES"))
        oqs_group_list[13].group_id =
            atoi(getenv("OQS_CODEPOINT_P521_EFRODO1344AES"));
    if (getenv("OQS_CODEPOINT_EFRODO1344SHAKE"))
        oqs_group_list[14].group_id =
            atoi(getenv("OQS_CODEPOINT_EFRODO1344SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_EFRODO1344SHAKE"))
        oqs_group_list[15].group_id =
            atoi(getenv("OQS_CODEPOINT_P521_EFRODO1344SHAKE"));
    if (getenv("OQS_CODEPOINT_FRODO640AES"))
        oqs_group_list[16].group_id = atoi(getenv("OQS_CODEPOINT_FRODO640AES"));
    if (getenv("OQS_CODEPOINT_P256_FRODO640AES"))
        oqs_group_list[17].group_id =
            atoi(getenv("OQS_CODEPOINT_P256_FRODO640AES"));
    if (getenv("OQS_CODEPOINT_X25519_FRODO640AES"))
        oqs_group_list[18].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_FRODO640AES"));
    if (getenv("OQS_CODEPOINT_FRODO640SHAKE"))
        oqs_group_list[19].group_id =
            atoi(getenv("OQS_CODEPOINT_FRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_P256_FRODO640SHAKE"))
        oqs_group_list[20].group_id =
            atoi(getenv("OQS_CODEPOINT_P256_FRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_X25519_FRODO640SHAKE"))
        oqs_group_list[21].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_FRODO640SHAKE"));
    if (getenv("OQS_CODEPOINT_FRODO976AES"))
        oqs_group_list[22].group_id = atoi(getenv("OQS_CODEPOINT_FRODO976AES"));
    if (getenv("OQS_CODEPOINT_P384_FRODO976AES"))
        oqs_group_list[23].group_id =
            atoi(getenv("OQS_CODEPOINT_P384_FRODO976AES"));
    if (getenv("OQS_CODEPOINT_X448_FRODO976AES"))
        oqs_group_list[24].group_id =
            atoi(getenv("OQS_CODEPOINT_X448_FRODO976AES"));
    if (getenv("OQS_CODEPOINT_FRODO976SHAKE"))
        oqs_group_list[25].group_id =
            atoi(getenv("OQS_CODEPOINT_FRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_FRODO976SHAKE"))
        oqs_group_list[26].group_id =
            atoi(getenv("OQS_CODEPOINT_P384_FRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_X448_FRODO976SHAKE"))
        oqs_group_list[27].group_id =
            atoi(getenv("OQS_CODEPOINT_X448_FRODO976SHAKE"));
    if (getenv("OQS_CODEPOINT_FRODO1344AES"))
        oqs_group_list[28].group_id =
            atoi(getenv("OQS_CODEPOINT_FRODO1344AES"));
    if (getenv("OQS_CODEPOINT_P521_FRODO1344AES"))
        oqs_group_list[29].group_id =
            atoi(getenv("OQS_CODEPOINT_P521_FRODO1344AES"));
    if (getenv("OQS_CODEPOINT_FRODO1344SHAKE"))
        oqs_group_list[30].group_id =
            atoi(getenv("OQS_CODEPOINT_FRODO1344SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_FRODO1344SHAKE"))
        oqs_group_list[31].group_id =
            atoi(getenv("OQS_CODEPOINT_P521_FRODO1344SHAKE"));
    if (getenv("OQS_CODEPOINT_MLKEM512"))
        oqs_group_list[32].group_id = atoi(getenv("OQS_CODEPOINT_MLKEM512"));
    if (getenv("OQS_CODEPOINT_SECP256R1MLKEM512"))
        oqs_group_list[33].group_id =
            atoi(getenv("OQS_CODEPOINT_SECP256R1MLKEM512"));
    if (getenv("OQS_CODEPOINT_X25519_MLKEM512"))
        oqs_group_list[34].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_MLKEM512"));
    if (getenv("OQS_CODEPOINT_BP256_MLKEM512"))
        oqs_group_list[35].group_id =
            atoi(getenv("OQS_CODEPOINT_BP256_MLKEM512"));
    if (getenv("OQS_CODEPOINT_MLKEM768"))
        oqs_group_list[36].group_id = atoi(getenv("OQS_CODEPOINT_MLKEM768"));
    if (getenv("OQS_CODEPOINT_P384_MLKEM768"))
        oqs_group_list[37].group_id =
            atoi(getenv("OQS_CODEPOINT_P384_MLKEM768"));
    if (getenv("OQS_CODEPOINT_X448_MLKEM768"))
        oqs_group_list[38].group_id =
            atoi(getenv("OQS_CODEPOINT_X448_MLKEM768"));
    if (getenv("OQS_CODEPOINT_BP384_MLKEM768"))
        oqs_group_list[39].group_id =
            atoi(getenv("OQS_CODEPOINT_BP384_MLKEM768"));
    if (getenv("OQS_CODEPOINT_X25519MLKEM768"))
        oqs_group_list[40].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519MLKEM768"));
    if (getenv("OQS_CODEPOINT_SECP256R1MLKEM768"))
        oqs_group_list[41].group_id =
            atoi(getenv("OQS_CODEPOINT_SECP256R1MLKEM768"));
    if (getenv("OQS_CODEPOINT_MLKEM1024"))
        oqs_group_list[42].group_id = atoi(getenv("OQS_CODEPOINT_MLKEM1024"));
    if (getenv("OQS_CODEPOINT_P521_MLKEM1024"))
        oqs_group_list[43].group_id =
            atoi(getenv("OQS_CODEPOINT_P521_MLKEM1024"));
    if (getenv("OQS_CODEPOINT_SECP384R1MLKEM1024"))
        oqs_group_list[44].group_id =
            atoi(getenv("OQS_CODEPOINT_SECP384R1MLKEM1024"));
    if (getenv("OQS_CODEPOINT_BP512_MLKEM1024"))
        oqs_group_list[45].group_id =
            atoi(getenv("OQS_CODEPOINT_BP512_MLKEM1024"));
    if (getenv("OQS_CODEPOINT_BIKEL1"))
        oqs_group_list[46].group_id = atoi(getenv("OQS_CODEPOINT_BIKEL1"));
    if (getenv("OQS_CODEPOINT_P256_BIKEL1"))
        oqs_group_list[47].group_id = atoi(getenv("OQS_CODEPOINT_P256_BIKEL1"));
    if (getenv("OQS_CODEPOINT_X25519_BIKEL1"))
        oqs_group_list[48].group_id =
            atoi(getenv("OQS_CODEPOINT_X25519_BIKEL1"));
    if (getenv("OQS_CODEPOINT_BIKEL3"))
        oqs_group_list[49].group_id = atoi(getenv("OQS_CODEPOINT_BIKEL3"));
    if (getenv("OQS_CODEPOINT_P384_BIKEL3"))
        oqs_group_list[50].group_id = atoi(getenv("OQS_CODEPOINT_P384_BIKEL3"));
    if (getenv("OQS_CODEPOINT_X448_BIKEL3"))
        oqs_group_list[51].group_id = atoi(getenv("OQS_CODEPOINT_X448_BIKEL3"));
    if (getenv("OQS_CODEPOINT_BIKEL5"))
        oqs_group_list[52].group_id = atoi(getenv("OQS_CODEPOINT_BIKEL5"));
    if (getenv("OQS_CODEPOINT_P521_BIKEL5"))
        oqs_group_list[53].group_id = atoi(getenv("OQS_CODEPOINT_P521_BIKEL5"));
    if (getenv("OQS_CODEPOINT_HQC1"))
        oqs_group_list[54].group_id = atoi(getenv("OQS_CODEPOINT_HQC1"));
    if (getenv("OQS_CODEPOINT_P256_HQC1"))
        oqs_group_list[55].group_id = atoi(getenv("OQS_CODEPOINT_P256_HQC1"));
    if (getenv("OQS_CODEPOINT_X25519_HQC1"))
        oqs_group_list[56].group_id = atoi(getenv("OQS_CODEPOINT_X25519_HQC1"));
    if (getenv("OQS_CODEPOINT_HQC3"))
        oqs_group_list[57].group_id = atoi(getenv("OQS_CODEPOINT_HQC3"));
    if (getenv("OQS_CODEPOINT_P384_HQC3"))
        oqs_group_list[58].group_id = atoi(getenv("OQS_CODEPOINT_P384_HQC3"));
    if (getenv("OQS_CODEPOINT_X448_HQC3"))
        oqs_group_list[59].group_id = atoi(getenv("OQS_CODEPOINT_X448_HQC3"));
    if (getenv("OQS_CODEPOINT_HQC5"))
        oqs_group_list[60].group_id = atoi(getenv("OQS_CODEPOINT_HQC5"));
    if (getenv("OQS_CODEPOINT_P521_HQC5"))
        oqs_group_list[61].group_id = atoi(getenv("OQS_CODEPOINT_P521_HQC5"));

    if (getenv("OQS_CODEPOINT_MLDSA44"))
        oqs_sigalg_list[0].code_point = atoi(getenv("OQS_CODEPOINT_MLDSA44"));
    if (getenv("OQS_CODEPOINT_P256_MLDSA44"))
        oqs_sigalg_list[1].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MLDSA44"));
    if (getenv("OQS_CODEPOINT_RSA3072_MLDSA44"))
        oqs_sigalg_list[2].code_point =
            atoi(getenv("OQS_CODEPOINT_RSA3072_MLDSA44"));
    if (getenv("OQS_CODEPOINT_MLDSA65"))
        oqs_sigalg_list[3].code_point = atoi(getenv("OQS_CODEPOINT_MLDSA65"));
    if (getenv("OQS_CODEPOINT_P384_MLDSA65"))
        oqs_sigalg_list[4].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MLDSA65"));
    if (getenv("OQS_CODEPOINT_MLDSA87"))
        oqs_sigalg_list[5].code_point = atoi(getenv("OQS_CODEPOINT_MLDSA87"));
    if (getenv("OQS_CODEPOINT_P521_MLDSA87"))
        oqs_sigalg_list[6].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MLDSA87"));
    if (getenv("OQS_CODEPOINT_FALCON512"))
        oqs_sigalg_list[7].code_point = atoi(getenv("OQS_CODEPOINT_FALCON512"));
    if (getenv("OQS_CODEPOINT_P256_FALCON512"))
        oqs_sigalg_list[8].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_FALCON512"));
    if (getenv("OQS_CODEPOINT_RSA3072_FALCON512"))
        oqs_sigalg_list[9].code_point =
            atoi(getenv("OQS_CODEPOINT_RSA3072_FALCON512"));
    if (getenv("OQS_CODEPOINT_FALCONPADDED512"))
        oqs_sigalg_list[10].code_point =
            atoi(getenv("OQS_CODEPOINT_FALCONPADDED512"));
    if (getenv("OQS_CODEPOINT_P256_FALCONPADDED512"))
        oqs_sigalg_list[11].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_FALCONPADDED512"));
    if (getenv("OQS_CODEPOINT_RSA3072_FALCONPADDED512"))
        oqs_sigalg_list[12].code_point =
            atoi(getenv("OQS_CODEPOINT_RSA3072_FALCONPADDED512"));
    if (getenv("OQS_CODEPOINT_FALCON1024"))
        oqs_sigalg_list[13].code_point =
            atoi(getenv("OQS_CODEPOINT_FALCON1024"));
    if (getenv("OQS_CODEPOINT_P521_FALCON1024"))
        oqs_sigalg_list[14].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_FALCON1024"));
    if (getenv("OQS_CODEPOINT_FALCONPADDED1024"))
        oqs_sigalg_list[15].code_point =
            atoi(getenv("OQS_CODEPOINT_FALCONPADDED1024"));
    if (getenv("OQS_CODEPOINT_P521_FALCONPADDED1024"))
        oqs_sigalg_list[16].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_FALCONPADDED1024"));
    if (getenv("OQS_CODEPOINT_MAYO1"))
        oqs_sigalg_list[17].code_point = atoi(getenv("OQS_CODEPOINT_MAYO1"));
    if (getenv("OQS_CODEPOINT_P256_MAYO1"))
        oqs_sigalg_list[18].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MAYO1"));
    if (getenv("OQS_CODEPOINT_MAYO2"))
        oqs_sigalg_list[19].code_point = atoi(getenv("OQS_CODEPOINT_MAYO2"));
    if (getenv("OQS_CODEPOINT_P256_MAYO2"))
        oqs_sigalg_list[20].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MAYO2"));
    if (getenv("OQS_CODEPOINT_MAYO3"))
        oqs_sigalg_list[21].code_point = atoi(getenv("OQS_CODEPOINT_MAYO3"));
    if (getenv("OQS_CODEPOINT_P384_MAYO3"))
        oqs_sigalg_list[22].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MAYO3"));
    if (getenv("OQS_CODEPOINT_MAYO5"))
        oqs_sigalg_list[23].code_point = atoi(getenv("OQS_CODEPOINT_MAYO5"));
    if (getenv("OQS_CODEPOINT_P521_MAYO5"))
        oqs_sigalg_list[24].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MAYO5"));
    if (getenv("OQS_CODEPOINT_CROSSRSDP128BALANCED"))
        oqs_sigalg_list[25].code_point =
            atoi(getenv("OQS_CODEPOINT_CROSSRSDP128BALANCED"));
    if (getenv("OQS_CODEPOINT_OV_IS"))
        oqs_sigalg_list[26].code_point = atoi(getenv("OQS_CODEPOINT_OV_IS"));
    if (getenv("OQS_CODEPOINT_P256_OV_IS"))
        oqs_sigalg_list[27].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IS"));
    if (getenv("OQS_CODEPOINT_OV_IP"))
        oqs_sigalg_list[28].code_point = atoi(getenv("OQS_CODEPOINT_OV_IP"));
    if (getenv("OQS_CODEPOINT_P256_OV_IP"))
        oqs_sigalg_list[29].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IP"));
    if (getenv("OQS_CODEPOINT_OV_III"))
        oqs_sigalg_list[30].code_point = atoi(getenv("OQS_CODEPOINT_OV_III"));
    if (getenv("OQS_CODEPOINT_P384_OV_III"))
        oqs_sigalg_list[31].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_OV_III"));
    if (getenv("OQS_CODEPOINT_OV_V"))
        oqs_sigalg_list[32].code_point = atoi(getenv("OQS_CODEPOINT_OV_V"));
    if (getenv("OQS_CODEPOINT_P521_OV_V"))
        oqs_sigalg_list[33].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_OV_V"));
    if (getenv("OQS_CODEPOINT_OV_IS_PKC"))
        oqs_sigalg_list[34].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_IS_PKC"));
    if (getenv("OQS_CODEPOINT_P256_OV_IS_PKC"))
        oqs_sigalg_list[35].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IS_PKC"));
    if (getenv("OQS_CODEPOINT_OV_IP_PKC"))
        oqs_sigalg_list[36].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_IP_PKC"));
    if (getenv("OQS_CODEPOINT_P256_OV_IP_PKC"))
        oqs_sigalg_list[37].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IP_PKC"));
    if (getenv("OQS_CODEPOINT_OV_III_PKC"))
        oqs_sigalg_list[38].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_III_PKC"));
    if (getenv("OQS_CODEPOINT_P384_OV_III_PKC"))
        oqs_sigalg_list[39].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_OV_III_PKC"));
    if (getenv("OQS_CODEPOINT_OV_V_PKC"))
        oqs_sigalg_list[40].code_point = atoi(getenv("OQS_CODEPOINT_OV_V_PKC"));
    if (getenv("OQS_CODEPOINT_P521_OV_V_PKC"))
        oqs_sigalg_list[41].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_OV_V_PKC"));
    if (getenv("OQS_CODEPOINT_OV_IS_PKC_SKC"))
        oqs_sigalg_list[42].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_IS_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_P256_OV_IS_PKC_SKC"))
        oqs_sigalg_list[43].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IS_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_OV_IP_PKC_SKC"))
        oqs_sigalg_list[44].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_IP_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_P256_OV_IP_PKC_SKC"))
        oqs_sigalg_list[45].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_OV_IP_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_OV_III_PKC_SKC"))
        oqs_sigalg_list[46].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_III_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_P384_OV_III_PKC_SKC"))
        oqs_sigalg_list[47].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_OV_III_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_OV_V_PKC_SKC"))
        oqs_sigalg_list[48].code_point =
            atoi(getenv("OQS_CODEPOINT_OV_V_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_P521_OV_V_PKC_SKC"))
        oqs_sigalg_list[49].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_OV_V_PKC_SKC"));
    if (getenv("OQS_CODEPOINT_SNOVA1K"))
        oqs_sigalg_list[50].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1K"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1K"))
        oqs_sigalg_list[51].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1K"));
    if (getenv("OQS_CODEPOINT_SNOVA1KA"))
        oqs_sigalg_list[52].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1KA"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1KA"))
        oqs_sigalg_list[53].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1KA"));
    if (getenv("OQS_CODEPOINT_SNOVA1B"))
        oqs_sigalg_list[54].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1B"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1B"))
        oqs_sigalg_list[55].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1B"));
    if (getenv("OQS_CODEPOINT_SNOVA1BA"))
        oqs_sigalg_list[56].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1BA"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1BA"))
        oqs_sigalg_list[57].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1BA"));
    if (getenv("OQS_CODEPOINT_SNOVA1S"))
        oqs_sigalg_list[58].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1S"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1S"))
        oqs_sigalg_list[59].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1S"));
    if (getenv("OQS_CODEPOINT_SNOVA1SA"))
        oqs_sigalg_list[60].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA1SA"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA1SA"))
        oqs_sigalg_list[61].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA1SA"));
    if (getenv("OQS_CODEPOINT_SNOVA3K"))
        oqs_sigalg_list[62].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3K"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3K"))
        oqs_sigalg_list[63].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3K"));
    if (getenv("OQS_CODEPOINT_SNOVA3KA"))
        oqs_sigalg_list[64].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3KA"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3KA"))
        oqs_sigalg_list[65].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3KA"));
    if (getenv("OQS_CODEPOINT_SNOVA3B"))
        oqs_sigalg_list[66].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3B"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3B"))
        oqs_sigalg_list[67].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3B"));
    if (getenv("OQS_CODEPOINT_SNOVA3BA"))
        oqs_sigalg_list[68].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3BA"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3BA"))
        oqs_sigalg_list[69].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3BA"));
    if (getenv("OQS_CODEPOINT_SNOVA3S"))
        oqs_sigalg_list[70].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3S"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3S"))
        oqs_sigalg_list[71].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3S"));
    if (getenv("OQS_CODEPOINT_SNOVA3SA"))
        oqs_sigalg_list[72].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA3SA"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3SA"))
        oqs_sigalg_list[73].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3SA"));
    if (getenv("OQS_CODEPOINT_SNOVA5K"))
        oqs_sigalg_list[74].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5K"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5K"))
        oqs_sigalg_list[75].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5K"));
    if (getenv("OQS_CODEPOINT_SNOVA5KA"))
        oqs_sigalg_list[76].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5KA"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5KA"))
        oqs_sigalg_list[77].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5KA"));
    if (getenv("OQS_CODEPOINT_SNOVA5B"))
        oqs_sigalg_list[78].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5B"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5B"))
        oqs_sigalg_list[79].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5B"));
    if (getenv("OQS_CODEPOINT_SNOVA5BA"))
        oqs_sigalg_list[80].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5BA"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5BA"))
        oqs_sigalg_list[81].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5BA"));
    if (getenv("OQS_CODEPOINT_SNOVA5S"))
        oqs_sigalg_list[82].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5S"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5S"))
        oqs_sigalg_list[83].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5S"));
    if (getenv("OQS_CODEPOINT_SNOVA5SA"))
        oqs_sigalg_list[84].code_point = atoi(getenv("OQS_CODEPOINT_SNOVA5SA"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA5SA"))
        oqs_sigalg_list[85].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA5SA"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2128S"))
        oqs_sigalg_list[86].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2128S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2128F"))
        oqs_sigalg_list[87].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2128F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2192S"))
        oqs_sigalg_list[88].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2192S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2192F"))
        oqs_sigalg_list[89].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2192F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2256S"))
        oqs_sigalg_list[90].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2256S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2256F"))
        oqs_sigalg_list[91].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2256F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE128S"))
        oqs_sigalg_list[92].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE128S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE128F"))
        oqs_sigalg_list[93].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE128F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE192S"))
        oqs_sigalg_list[94].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE192S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE192F"))
        oqs_sigalg_list[95].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE192F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE256S"))
        oqs_sigalg_list[96].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE256S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE256F"))
        oqs_sigalg_list[97].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE256F"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF16FASTCT"))
        oqs_sigalg_list[98].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16FASTCT"))
        oqs_sigalg_list[99].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF16FASTOT"))
        oqs_sigalg_list[100].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16FASTOT"))
        oqs_sigalg_list[101].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF16SHORTCT"))
        oqs_sigalg_list[102].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16SHORTCT"))
        oqs_sigalg_list[103].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF16SHORTOT"))
        oqs_sigalg_list[104].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16SHORTOT"))
        oqs_sigalg_list[105].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF2SHORTERCT"))
        oqs_sigalg_list[106].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF2SHORTERCT"))
        oqs_sigalg_list[107].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT1GF2SHORTEROT"))
        oqs_sigalg_list[108].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT1GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF2SHORTEROT"))
        oqs_sigalg_list[109].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM3CAT1GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF16FASTCT"))
        oqs_sigalg_list[110].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16FASTCT"))
        oqs_sigalg_list[111].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF16FASTOT"))
        oqs_sigalg_list[112].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16FASTOT"))
        oqs_sigalg_list[113].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF16SHORTCT"))
        oqs_sigalg_list[114].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16SHORTCT"))
        oqs_sigalg_list[115].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF16SHORTOT"))
        oqs_sigalg_list[116].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16SHORTOT"))
        oqs_sigalg_list[117].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF2SHORTERCT"))
        oqs_sigalg_list[118].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF2SHORTERCT"))
        oqs_sigalg_list[119].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT3GF2SHORTEROT"))
        oqs_sigalg_list[120].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT3GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF2SHORTEROT"))
        oqs_sigalg_list[121].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM3CAT3GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF16FASTCT"))
        oqs_sigalg_list[122].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16FASTCT"))
        oqs_sigalg_list[123].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16FASTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF16FASTOT"))
        oqs_sigalg_list[124].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16FASTOT"))
        oqs_sigalg_list[125].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16FASTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF16SHORTCT"))
        oqs_sigalg_list[126].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16SHORTCT"))
        oqs_sigalg_list[127].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16SHORTCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF16SHORTOT"))
        oqs_sigalg_list[128].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16SHORTOT"))
        oqs_sigalg_list[129].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF16SHORTOT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF2SHORTERCT"))
        oqs_sigalg_list[130].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF2SHORTERCT"))
        oqs_sigalg_list[131].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF2SHORTERCT"));
    if (getenv("OQS_CODEPOINT_MQOM3CAT5GF2SHORTEROT"))
        oqs_sigalg_list[132].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM3CAT5GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF2SHORTEROT"))
        oqs_sigalg_list[133].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM3CAT5GF2SHORTEROT"));
    if (getenv("OQS_CODEPOINT_FAEST128S"))
        oqs_sigalg_list[134].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST128S"));
    if (getenv("OQS_CODEPOINT_FAEST128F"))
        oqs_sigalg_list[135].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST128F"));
    if (getenv("OQS_CODEPOINT_FAEST192S"))
        oqs_sigalg_list[136].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST192S"));
    if (getenv("OQS_CODEPOINT_FAEST192F"))
        oqs_sigalg_list[137].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST192F"));
    if (getenv("OQS_CODEPOINT_FAEST256S"))
        oqs_sigalg_list[138].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST256S"));
    if (getenv("OQS_CODEPOINT_FAEST256F"))
        oqs_sigalg_list[139].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST256F"));
    if (getenv("OQS_CODEPOINT_FAESTEM128S"))
        oqs_sigalg_list[140].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM128S"));
    if (getenv("OQS_CODEPOINT_FAESTEM128F"))
        oqs_sigalg_list[141].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM128F"));
    if (getenv("OQS_CODEPOINT_FAESTEM192S"))
        oqs_sigalg_list[142].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM192S"));
    if (getenv("OQS_CODEPOINT_FAESTEM192F"))
        oqs_sigalg_list[143].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM192F"));
    if (getenv("OQS_CODEPOINT_FAESTEM256S"))
        oqs_sigalg_list[144].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM256S"));
    if (getenv("OQS_CODEPOINT_FAESTEM256F"))
        oqs_sigalg_list[145].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM256F"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1SHORT"))
        oqs_sigalg_list[146].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1FAST"))
        oqs_sigalg_list[147].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1FAST"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3SHORT"))
        oqs_sigalg_list[148].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3FAST"))
        oqs_sigalg_list[149].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3FAST"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5SHORT"))
        oqs_sigalg_list[150].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5FAST"))
        oqs_sigalg_list[151].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5FAST"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1SHORTCIPHERPOW"))
        oqs_sigalg_list[152].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1SHORTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1FASTCIPHERPOW"))
        oqs_sigalg_list[153].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1FASTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3SHORTCIPHERPOW"))
        oqs_sigalg_list[154].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3SHORTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3FASTCIPHERPOW"))
        oqs_sigalg_list[155].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3FASTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5SHORTCIPHERPOW"))
        oqs_sigalg_list[156].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5SHORTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5FASTCIPHERPOW"))
        oqs_sigalg_list[157].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5FASTCIPHERPOW"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54AES"))
        oqs_sigalg_list[158].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54SHAKE"))
        oqs_sigalg_list[159].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L10V540M60AES"))
        oqs_sigalg_list[160].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L10V540M60AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L10V540M60SHAKE"))
        oqs_sigalg_list[161].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L10V540M60SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60AES"))
        oqs_sigalg_list[162].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60SHAKE"))
        oqs_sigalg_list[163].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70AES"))
        oqs_sigalg_list[164].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70SHAKE"))
        oqs_sigalg_list[165].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100AES"))
        oqs_sigalg_list[166].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100SHAKE"))
        oqs_sigalg_list[167].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78AES"))
        oqs_sigalg_list[168].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78SHAKE"))
        oqs_sigalg_list[169].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L10V820M90AES"))
        oqs_sigalg_list[170].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L10V820M90AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L10V820M90SHAKE"))
        oqs_sigalg_list[171].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L10V820M90SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87AES"))
        oqs_sigalg_list[172].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87SHAKE"))
        oqs_sigalg_list[173].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100AES"))
        oqs_sigalg_list[174].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100SHAKE"))
        oqs_sigalg_list[175].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140AES"))
        oqs_sigalg_list[176].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140SHAKE"))
        oqs_sigalg_list[177].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105AES"))
        oqs_sigalg_list[178].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105SHAKE"))
        oqs_sigalg_list[179].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L10V1040M110AES"))
        oqs_sigalg_list[180].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L10V1040M110AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L10V1040M110SHAKE"))
        oqs_sigalg_list[181].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L10V1040M110SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114AES"))
        oqs_sigalg_list[182].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114SHAKE"))
        oqs_sigalg_list[183].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120AES"))
        oqs_sigalg_list[184].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120SHAKE"))
        oqs_sigalg_list[185].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190AES"))
        oqs_sigalg_list[186].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190SHAKE"))
        oqs_sigalg_list[187].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190SHAKE"));
    if (getenv("OQS_CODEPOINT_SQISIGNP3243"))
        oqs_sigalg_list[188].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNP3243"));
    if (getenv("OQS_CODEPOINT_P256_SQISIGNP3243"))
        oqs_sigalg_list[189].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SQISIGNP3243"));
    if (getenv("OQS_CODEPOINT_SQISIGNP50027"))
        oqs_sigalg_list[190].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNP50027"));
    if (getenv("OQS_CODEPOINT_P384_SQISIGNP50027"))
        oqs_sigalg_list[191].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SQISIGNP50027"));
    if (getenv("OQS_CODEPOINT_SQISIGNP66417"))
        oqs_sigalg_list[192].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNP66417"));
    if (getenv("OQS_CODEPOINT_P521_SQISIGNP66417"))
        oqs_sigalg_list[193].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SQISIGNP66417"));
    ///// OQS_TEMPLATE_FRAGMENT_CODEPOINT_PATCHING_END
    return 1;
}

static int oqs_group_capability(OSSL_CALLBACK *cb, void *arg) {
    size_t i;

    for (i = 0; i < OSSL_NELEM(oqs_param_group_list); i++) {
        // do not register algorithms disabled at runtime
        if (sk_OPENSSL_STRING_find(oqsprov_get_rt_disabled_algs(),
                                   (char *)oqs_param_group_list[i][2].data) <
            0) {
            if (!cb(oqs_param_group_list[i], arg))
                return 0;
        }
    }

    return 1;
}

#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
#define OQS_SIGALG_ENTRY(tlsname, realname, algorithm, oid, idx)               \
    {OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME, #tlsname,    \
                            sizeof(#tlsname)),                                 \
     OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME, #tlsname,         \
                            sizeof(#tlsname)),                                 \
     OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID, #oid,              \
                            sizeof(#oid)),                                     \
     OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT,                    \
                     (unsigned int *)&oqs_sigalg_list[idx].code_point),        \
     OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS,                 \
                     (unsigned int *)&oqs_sigalg_list[idx].secbits),           \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS,                        \
                    (unsigned int *)&oqs_sigalg_list[idx].mintls),             \
     OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS,                        \
                    (unsigned int *)&oqs_sigalg_list[idx].maxtls),             \
     OSSL_PARAM_END}

static const OSSL_PARAM oqs_param_sigalg_list[][12] = {
///// OQS_TEMPLATE_FRAGMENT_SIGALG_NAMES_START
#ifdef OQS_ENABLE_SIG_ml_dsa_44
    OQS_SIGALG_ENTRY(mldsa44, mldsa44, mldsa44, "2.16.840.1.101.3.4.3.17", 0),
    OQS_SIGALG_ENTRY(p256_mldsa44, p256_mldsa44, p256_mldsa44, "1.3.9999.7.5",
                     1),
    OQS_SIGALG_ENTRY(rsa3072_mldsa44, rsa3072_mldsa44, rsa3072_mldsa44,
                     "1.3.9999.7.6", 2),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_65
    OQS_SIGALG_ENTRY(mldsa65, mldsa65, mldsa65, "2.16.840.1.101.3.4.3.18", 3),
    OQS_SIGALG_ENTRY(p384_mldsa65, p384_mldsa65, p384_mldsa65, "1.3.9999.7.7",
                     4),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_87
    OQS_SIGALG_ENTRY(mldsa87, mldsa87, mldsa87, "2.16.840.1.101.3.4.3.19", 5),
    OQS_SIGALG_ENTRY(p521_mldsa87, p521_mldsa87, p521_mldsa87, "1.3.9999.7.8",
                     6),
#endif
#ifdef OQS_ENABLE_SIG_falcon_512
    OQS_SIGALG_ENTRY(falcon512, falcon512, falcon512, "1.3.9999.3.11", 7),
    OQS_SIGALG_ENTRY(p256_falcon512, p256_falcon512, p256_falcon512,
                     "1.3.9999.3.12", 8),
    OQS_SIGALG_ENTRY(rsa3072_falcon512, rsa3072_falcon512, rsa3072_falcon512,
                     "1.3.9999.3.13", 9),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_512
    OQS_SIGALG_ENTRY(falconpadded512, falconpadded512, falconpadded512,
                     "1.3.9999.3.16", 10),
    OQS_SIGALG_ENTRY(p256_falconpadded512, p256_falconpadded512,
                     p256_falconpadded512, "1.3.9999.3.17", 11),
    OQS_SIGALG_ENTRY(rsa3072_falconpadded512, rsa3072_falconpadded512,
                     rsa3072_falconpadded512, "1.3.9999.3.18", 12),
#endif
#ifdef OQS_ENABLE_SIG_falcon_1024
    OQS_SIGALG_ENTRY(falcon1024, falcon1024, falcon1024, "1.3.9999.3.14", 13),
    OQS_SIGALG_ENTRY(p521_falcon1024, p521_falcon1024, p521_falcon1024,
                     "1.3.9999.3.15", 14),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_1024
    OQS_SIGALG_ENTRY(falconpadded1024, falconpadded1024, falconpadded1024,
                     "1.3.9999.3.19", 15),
    OQS_SIGALG_ENTRY(p521_falconpadded1024, p521_falconpadded1024,
                     p521_falconpadded1024, "1.3.9999.3.20", 16),
#endif
#ifdef OQS_ENABLE_SIG_mayo_1
    OQS_SIGALG_ENTRY(mayo1, mayo1, mayo1, "1.3.9999.8.1.5", 17),
    OQS_SIGALG_ENTRY(p256_mayo1, p256_mayo1, p256_mayo1, "1.3.9999.8.1.6", 18),
#endif
#ifdef OQS_ENABLE_SIG_mayo_2
    OQS_SIGALG_ENTRY(mayo2, mayo2, mayo2, "1.3.9999.8.2.5", 19),
    OQS_SIGALG_ENTRY(p256_mayo2, p256_mayo2, p256_mayo2, "1.3.9999.8.2.6", 20),
#endif
#ifdef OQS_ENABLE_SIG_mayo_3
    OQS_SIGALG_ENTRY(mayo3, mayo3, mayo3, "1.3.9999.8.3.5", 21),
    OQS_SIGALG_ENTRY(p384_mayo3, p384_mayo3, p384_mayo3, "1.3.9999.8.3.6", 22),
#endif
#ifdef OQS_ENABLE_SIG_mayo_5
    OQS_SIGALG_ENTRY(mayo5, mayo5, mayo5, "1.3.9999.8.5.5", 23),
    OQS_SIGALG_ENTRY(p521_mayo5, p521_mayo5, p521_mayo5, "1.3.9999.8.5.6", 24),
#endif
#ifdef OQS_ENABLE_SIG_cross_rsdp_128_balanced
    OQS_SIGALG_ENTRY(CROSSrsdp128balanced, CROSSrsdp128balanced,
                     CROSSrsdp128balanced, "1.3.6.1.4.1.62245.2.1.1.2.2", 25),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is
    OQS_SIGALG_ENTRY(OV_Is, OV_Is, OV_Is, "1.3.9999.9.1.3", 26),
    OQS_SIGALG_ENTRY(p256_OV_Is, p256_OV_Is, p256_OV_Is, "1.3.9999.9.1.4", 27),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip
    OQS_SIGALG_ENTRY(OV_Ip, OV_Ip, OV_Ip, "1.3.9999.9.2.3", 28),
    OQS_SIGALG_ENTRY(p256_OV_Ip, p256_OV_Ip, p256_OV_Ip, "1.3.9999.9.2.4", 29),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III
    OQS_SIGALG_ENTRY(OV_III, OV_III, OV_III, "1.3.9999.9.3.3", 30),
    OQS_SIGALG_ENTRY(p384_OV_III, p384_OV_III, p384_OV_III, "1.3.9999.9.3.4",
                     31),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V
    OQS_SIGALG_ENTRY(OV_V, OV_V, OV_V, "1.3.9999.9.4.3", 32),
    OQS_SIGALG_ENTRY(p521_OV_V, p521_OV_V, p521_OV_V, "1.3.9999.9.4.4", 33),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc
    OQS_SIGALG_ENTRY(OV_Is_pkc, OV_Is_pkc, OV_Is_pkc, "1.3.9999.9.5.3", 34),
    OQS_SIGALG_ENTRY(p256_OV_Is_pkc, p256_OV_Is_pkc, p256_OV_Is_pkc,
                     "1.3.9999.9.5.4", 35),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc
    OQS_SIGALG_ENTRY(OV_Ip_pkc, OV_Ip_pkc, OV_Ip_pkc, "1.3.9999.9.6.3", 36),
    OQS_SIGALG_ENTRY(p256_OV_Ip_pkc, p256_OV_Ip_pkc, p256_OV_Ip_pkc,
                     "1.3.9999.9.6.4", 37),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc
    OQS_SIGALG_ENTRY(OV_III_pkc, OV_III_pkc, OV_III_pkc, "1.3.9999.9.7.3", 38),
    OQS_SIGALG_ENTRY(p384_OV_III_pkc, p384_OV_III_pkc, p384_OV_III_pkc,
                     "1.3.9999.9.7.4", 39),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc
    OQS_SIGALG_ENTRY(OV_V_pkc, OV_V_pkc, OV_V_pkc, "1.3.9999.9.8.3", 40),
    OQS_SIGALG_ENTRY(p521_OV_V_pkc, p521_OV_V_pkc, p521_OV_V_pkc,
                     "1.3.9999.9.8.4", 41),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc_skc
    OQS_SIGALG_ENTRY(OV_Is_pkc_skc, OV_Is_pkc_skc, OV_Is_pkc_skc,
                     "1.3.9999.9.9.3", 42),
    OQS_SIGALG_ENTRY(p256_OV_Is_pkc_skc, p256_OV_Is_pkc_skc, p256_OV_Is_pkc_skc,
                     "1.3.9999.9.9.4", 43),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc_skc
    OQS_SIGALG_ENTRY(OV_Ip_pkc_skc, OV_Ip_pkc_skc, OV_Ip_pkc_skc,
                     "1.3.9999.9.10.3", 44),
    OQS_SIGALG_ENTRY(p256_OV_Ip_pkc_skc, p256_OV_Ip_pkc_skc, p256_OV_Ip_pkc_skc,
                     "1.3.9999.9.10.4", 45),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc_skc
    OQS_SIGALG_ENTRY(OV_III_pkc_skc, OV_III_pkc_skc, OV_III_pkc_skc,
                     "1.3.9999.9.11.3", 46),
    OQS_SIGALG_ENTRY(p384_OV_III_pkc_skc, p384_OV_III_pkc_skc,
                     p384_OV_III_pkc_skc, "1.3.9999.9.11.4", 47),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc_skc
    OQS_SIGALG_ENTRY(OV_V_pkc_skc, OV_V_pkc_skc, OV_V_pkc_skc,
                     "1.3.9999.9.12.3", 48),
    OQS_SIGALG_ENTRY(p521_OV_V_pkc_skc, p521_OV_V_pkc_skc, p521_OV_V_pkc_skc,
                     "1.3.9999.9.12.4", 49),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_K
    OQS_SIGALG_ENTRY(snova1k, snova1k, snova1k, "1.3.9999.10.13.1", 50),
    OQS_SIGALG_ENTRY(p256_snova1k, p256_snova1k, p256_snova1k,
                     "1.3.9999.10.13.2", 51),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_K_AES
    OQS_SIGALG_ENTRY(snova1ka, snova1ka, snova1ka, "1.3.9999.10.14.1", 52),
    OQS_SIGALG_ENTRY(p256_snova1ka, p256_snova1ka, p256_snova1ka,
                     "1.3.9999.10.14.2", 53),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_B
    OQS_SIGALG_ENTRY(snova1b, snova1b, snova1b, "1.3.9999.10.15.1", 54),
    OQS_SIGALG_ENTRY(p256_snova1b, p256_snova1b, p256_snova1b,
                     "1.3.9999.10.15.2", 55),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_B_AES
    OQS_SIGALG_ENTRY(snova1ba, snova1ba, snova1ba, "1.3.9999.10.16.1", 56),
    OQS_SIGALG_ENTRY(p256_snova1ba, p256_snova1ba, p256_snova1ba,
                     "1.3.9999.10.16.2", 57),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_S
    OQS_SIGALG_ENTRY(snova1s, snova1s, snova1s, "1.3.9999.10.17.1", 58),
    OQS_SIGALG_ENTRY(p256_snova1s, p256_snova1s, p256_snova1s,
                     "1.3.9999.10.17.2", 59),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_I_S_AES
    OQS_SIGALG_ENTRY(snova1sa, snova1sa, snova1sa, "1.3.9999.10.18.1", 60),
    OQS_SIGALG_ENTRY(p256_snova1sa, p256_snova1sa, p256_snova1sa,
                     "1.3.9999.10.18.2", 61),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_K
    OQS_SIGALG_ENTRY(snova3k, snova3k, snova3k, "1.3.9999.10.19.1", 62),
    OQS_SIGALG_ENTRY(p384_snova3k, p384_snova3k, p384_snova3k,
                     "1.3.9999.10.19.2", 63),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_K_AES
    OQS_SIGALG_ENTRY(snova3ka, snova3ka, snova3ka, "1.3.9999.10.20.1", 64),
    OQS_SIGALG_ENTRY(p384_snova3ka, p384_snova3ka, p384_snova3ka,
                     "1.3.9999.10.20.2", 65),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_B
    OQS_SIGALG_ENTRY(snova3b, snova3b, snova3b, "1.3.9999.10.21.1", 66),
    OQS_SIGALG_ENTRY(p384_snova3b, p384_snova3b, p384_snova3b,
                     "1.3.9999.10.21.2", 67),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_B_AES
    OQS_SIGALG_ENTRY(snova3ba, snova3ba, snova3ba, "1.3.9999.10.22.1", 68),
    OQS_SIGALG_ENTRY(p384_snova3ba, p384_snova3ba, p384_snova3ba,
                     "1.3.9999.10.22.2", 69),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_S
    OQS_SIGALG_ENTRY(snova3s, snova3s, snova3s, "1.3.9999.10.23.1", 70),
    OQS_SIGALG_ENTRY(p384_snova3s, p384_snova3s, p384_snova3s,
                     "1.3.9999.10.23.2", 71),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_III_S_AES
    OQS_SIGALG_ENTRY(snova3sa, snova3sa, snova3sa, "1.3.9999.10.24.1", 72),
    OQS_SIGALG_ENTRY(p384_snova3sa, p384_snova3sa, p384_snova3sa,
                     "1.3.9999.10.24.2", 73),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_K
    OQS_SIGALG_ENTRY(snova5k, snova5k, snova5k, "1.3.9999.10.25.1", 74),
    OQS_SIGALG_ENTRY(p521_snova5k, p521_snova5k, p521_snova5k,
                     "1.3.9999.10.25.2", 75),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_K_AES
    OQS_SIGALG_ENTRY(snova5ka, snova5ka, snova5ka, "1.3.9999.10.26.1", 76),
    OQS_SIGALG_ENTRY(p521_snova5ka, p521_snova5ka, p521_snova5ka,
                     "1.3.9999.10.26.2", 77),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_B
    OQS_SIGALG_ENTRY(snova5b, snova5b, snova5b, "1.3.9999.10.27.1", 78),
    OQS_SIGALG_ENTRY(p521_snova5b, p521_snova5b, p521_snova5b,
                     "1.3.9999.10.27.2", 79),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_B_AES
    OQS_SIGALG_ENTRY(snova5ba, snova5ba, snova5ba, "1.3.9999.10.28.1", 80),
    OQS_SIGALG_ENTRY(p521_snova5ba, p521_snova5ba, p521_snova5ba,
                     "1.3.9999.10.28.2", 81),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_S
    OQS_SIGALG_ENTRY(snova5s, snova5s, snova5s, "1.3.9999.10.29.1", 82),
    OQS_SIGALG_ENTRY(p521_snova5s, p521_snova5s, p521_snova5s,
                     "1.3.9999.10.29.2", 83),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_V_S_AES
    OQS_SIGALG_ENTRY(snova5sa, snova5sa, snova5sa, "1.3.9999.10.30.1", 84),
    OQS_SIGALG_ENTRY(p521_snova5sa, p521_snova5sa, p521_snova5sa,
                     "1.3.9999.10.30.2", 85),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s
    OQS_SIGALG_ENTRY(slhdsasha2128s, slhdsasha2128s, slhdsasha2128s,
                     "2.16.840.1.101.3.4.3.20", 86),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f
    OQS_SIGALG_ENTRY(slhdsasha2128f, slhdsasha2128f, slhdsasha2128f,
                     "2.16.840.1.101.3.4.3.21", 87),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s
    OQS_SIGALG_ENTRY(slhdsasha2192s, slhdsasha2192s, slhdsasha2192s,
                     "2.16.840.1.101.3.4.3.22", 88),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f
    OQS_SIGALG_ENTRY(slhdsasha2192f, slhdsasha2192f, slhdsasha2192f,
                     "2.16.840.1.101.3.4.3.23", 89),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s
    OQS_SIGALG_ENTRY(slhdsasha2256s, slhdsasha2256s, slhdsasha2256s,
                     "2.16.840.1.101.3.4.3.24", 90),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f
    OQS_SIGALG_ENTRY(slhdsasha2256f, slhdsasha2256f, slhdsasha2256f,
                     "2.16.840.1.101.3.4.3.25", 91),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128s
    OQS_SIGALG_ENTRY(slhdsashake128s, slhdsashake128s, slhdsashake128s,
                     "2.16.840.1.101.3.4.3.26", 92),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128f
    OQS_SIGALG_ENTRY(slhdsashake128f, slhdsashake128f, slhdsashake128f,
                     "2.16.840.1.101.3.4.3.27", 93),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192s
    OQS_SIGALG_ENTRY(slhdsashake192s, slhdsashake192s, slhdsashake192s,
                     "2.16.840.1.101.3.4.3.28", 94),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192f
    OQS_SIGALG_ENTRY(slhdsashake192f, slhdsashake192f, slhdsashake192f,
                     "2.16.840.1.101.3.4.3.29", 95),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256s
    OQS_SIGALG_ENTRY(slhdsashake256s, slhdsashake256s, slhdsashake256s,
                     "2.16.840.1.101.3.4.3.30", 96),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256f
    OQS_SIGALG_ENTRY(slhdsashake256f, slhdsashake256f, slhdsashake256f,
                     "2.16.840.1.101.3.4.3.31", 97),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_fast_ct
    OQS_SIGALG_ENTRY(mqom3cat1gf16fastct, mqom3cat1gf16fastct,
                     mqom3cat1gf16fastct, "1.3.9999.11.1.9", 98),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf16fastct, p256_mqom3cat1gf16fastct,
                     p256_mqom3cat1gf16fastct, "1.3.9999.11.1.10", 99),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_fast_ot
    OQS_SIGALG_ENTRY(mqom3cat1gf16fastot, mqom3cat1gf16fastot,
                     mqom3cat1gf16fastot, "1.3.9999.11.1.11", 100),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf16fastot, p256_mqom3cat1gf16fastot,
                     p256_mqom3cat1gf16fastot, "1.3.9999.11.1.12", 101),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_short_ct
    OQS_SIGALG_ENTRY(mqom3cat1gf16shortct, mqom3cat1gf16shortct,
                     mqom3cat1gf16shortct, "1.3.9999.11.1.13", 102),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf16shortct, p256_mqom3cat1gf16shortct,
                     p256_mqom3cat1gf16shortct, "1.3.9999.11.1.14", 103),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf16_short_ot
    OQS_SIGALG_ENTRY(mqom3cat1gf16shortot, mqom3cat1gf16shortot,
                     mqom3cat1gf16shortot, "1.3.9999.11.1.15", 104),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf16shortot, p256_mqom3cat1gf16shortot,
                     p256_mqom3cat1gf16shortot, "1.3.9999.11.1.16", 105),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf2_shorter_ct
    OQS_SIGALG_ENTRY(mqom3cat1gf2shorterct, mqom3cat1gf2shorterct,
                     mqom3cat1gf2shorterct, "1.3.9999.11.1.17", 106),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf2shorterct, p256_mqom3cat1gf2shorterct,
                     p256_mqom3cat1gf2shorterct, "1.3.9999.11.1.18", 107),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat1_gf2_shorter_ot
    OQS_SIGALG_ENTRY(mqom3cat1gf2shorterot, mqom3cat1gf2shorterot,
                     mqom3cat1gf2shorterot, "1.3.9999.11.1.19", 108),
    OQS_SIGALG_ENTRY(p256_mqom3cat1gf2shorterot, p256_mqom3cat1gf2shorterot,
                     p256_mqom3cat1gf2shorterot, "1.3.9999.11.1.20", 109),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_fast_ct
    OQS_SIGALG_ENTRY(mqom3cat3gf16fastct, mqom3cat3gf16fastct,
                     mqom3cat3gf16fastct, "1.3.9999.11.3.9", 110),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf16fastct, p384_mqom3cat3gf16fastct,
                     p384_mqom3cat3gf16fastct, "1.3.9999.11.3.10", 111),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_fast_ot
    OQS_SIGALG_ENTRY(mqom3cat3gf16fastot, mqom3cat3gf16fastot,
                     mqom3cat3gf16fastot, "1.3.9999.11.3.11", 112),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf16fastot, p384_mqom3cat3gf16fastot,
                     p384_mqom3cat3gf16fastot, "1.3.9999.11.3.12", 113),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_short_ct
    OQS_SIGALG_ENTRY(mqom3cat3gf16shortct, mqom3cat3gf16shortct,
                     mqom3cat3gf16shortct, "1.3.9999.11.3.13", 114),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf16shortct, p384_mqom3cat3gf16shortct,
                     p384_mqom3cat3gf16shortct, "1.3.9999.11.3.14", 115),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf16_short_ot
    OQS_SIGALG_ENTRY(mqom3cat3gf16shortot, mqom3cat3gf16shortot,
                     mqom3cat3gf16shortot, "1.3.9999.11.3.15", 116),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf16shortot, p384_mqom3cat3gf16shortot,
                     p384_mqom3cat3gf16shortot, "1.3.9999.11.3.16", 117),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf2_shorter_ct
    OQS_SIGALG_ENTRY(mqom3cat3gf2shorterct, mqom3cat3gf2shorterct,
                     mqom3cat3gf2shorterct, "1.3.9999.11.3.17", 118),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf2shorterct, p384_mqom3cat3gf2shorterct,
                     p384_mqom3cat3gf2shorterct, "1.3.9999.11.3.18", 119),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat3_gf2_shorter_ot
    OQS_SIGALG_ENTRY(mqom3cat3gf2shorterot, mqom3cat3gf2shorterot,
                     mqom3cat3gf2shorterot, "1.3.9999.11.3.19", 120),
    OQS_SIGALG_ENTRY(p384_mqom3cat3gf2shorterot, p384_mqom3cat3gf2shorterot,
                     p384_mqom3cat3gf2shorterot, "1.3.9999.11.3.20", 121),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_fast_ct
    OQS_SIGALG_ENTRY(mqom3cat5gf16fastct, mqom3cat5gf16fastct,
                     mqom3cat5gf16fastct, "1.3.9999.11.5.9", 122),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf16fastct, p521_mqom3cat5gf16fastct,
                     p521_mqom3cat5gf16fastct, "1.3.9999.11.5.10", 123),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_fast_ot
    OQS_SIGALG_ENTRY(mqom3cat5gf16fastot, mqom3cat5gf16fastot,
                     mqom3cat5gf16fastot, "1.3.9999.11.5.11", 124),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf16fastot, p521_mqom3cat5gf16fastot,
                     p521_mqom3cat5gf16fastot, "1.3.9999.11.5.12", 125),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_short_ct
    OQS_SIGALG_ENTRY(mqom3cat5gf16shortct, mqom3cat5gf16shortct,
                     mqom3cat5gf16shortct, "1.3.9999.11.5.13", 126),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf16shortct, p521_mqom3cat5gf16shortct,
                     p521_mqom3cat5gf16shortct, "1.3.9999.11.5.14", 127),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf16_short_ot
    OQS_SIGALG_ENTRY(mqom3cat5gf16shortot, mqom3cat5gf16shortot,
                     mqom3cat5gf16shortot, "1.3.9999.11.5.15", 128),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf16shortot, p521_mqom3cat5gf16shortot,
                     p521_mqom3cat5gf16shortot, "1.3.9999.11.5.16", 129),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf2_shorter_ct
    OQS_SIGALG_ENTRY(mqom3cat5gf2shorterct, mqom3cat5gf2shorterct,
                     mqom3cat5gf2shorterct, "1.3.9999.11.5.17", 130),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf2shorterct, p521_mqom3cat5gf2shorterct,
                     p521_mqom3cat5gf2shorterct, "1.3.9999.11.5.18", 131),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom3_cat5_gf2_shorter_ot
    OQS_SIGALG_ENTRY(mqom3cat5gf2shorterot, mqom3cat5gf2shorterot,
                     mqom3cat5gf2shorterot, "1.3.9999.11.5.19", 132),
    OQS_SIGALG_ENTRY(p521_mqom3cat5gf2shorterot, p521_mqom3cat5gf2shorterot,
                     p521_mqom3cat5gf2shorterot, "1.3.9999.11.5.20", 133),
#endif
#ifdef OQS_ENABLE_SIG_faest_128s
    OQS_SIGALG_ENTRY(faest128s, faest128s, faest128s, "1.3.9999.12.1.1", 134),
#endif
#ifdef OQS_ENABLE_SIG_faest_128f
    OQS_SIGALG_ENTRY(faest128f, faest128f, faest128f, "1.3.9999.12.2.1", 135),
#endif
#ifdef OQS_ENABLE_SIG_faest_192s
    OQS_SIGALG_ENTRY(faest192s, faest192s, faest192s, "1.3.9999.12.3.1", 136),
#endif
#ifdef OQS_ENABLE_SIG_faest_192f
    OQS_SIGALG_ENTRY(faest192f, faest192f, faest192f, "1.3.9999.12.4.1", 137),
#endif
#ifdef OQS_ENABLE_SIG_faest_256s
    OQS_SIGALG_ENTRY(faest256s, faest256s, faest256s, "1.3.9999.12.5.1", 138),
#endif
#ifdef OQS_ENABLE_SIG_faest_256f
    OQS_SIGALG_ENTRY(faest256f, faest256f, faest256f, "1.3.9999.12.6.1", 139),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128s
    OQS_SIGALG_ENTRY(faestem128s, faestem128s, faestem128s, "1.3.9999.12.7.1",
                     140),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128f
    OQS_SIGALG_ENTRY(faestem128f, faestem128f, faestem128f, "1.3.9999.12.8.1",
                     141),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192s
    OQS_SIGALG_ENTRY(faestem192s, faestem192s, faestem192s, "1.3.9999.12.9.1",
                     142),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192f
    OQS_SIGALG_ENTRY(faestem192f, faestem192f, faestem192f, "1.3.9999.12.10.1",
                     143),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256s
    OQS_SIGALG_ENTRY(faestem256s, faestem256s, faestem256s, "1.3.9999.12.11.1",
                     144),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256f
    OQS_SIGALG_ENTRY(faestem256f, faestem256f, faestem256f, "1.3.9999.12.12.1",
                     145),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_short
    OQS_SIGALG_ENTRY(sdithcat1short, sdithcat1short, sdithcat1short,
                     "1.3.9999.13.1.1", 146),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_fast
    OQS_SIGALG_ENTRY(sdithcat1fast, sdithcat1fast, sdithcat1fast,
                     "1.3.9999.13.2.1", 147),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_short
    OQS_SIGALG_ENTRY(sdithcat3short, sdithcat3short, sdithcat3short,
                     "1.3.9999.13.3.1", 148),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_fast
    OQS_SIGALG_ENTRY(sdithcat3fast, sdithcat3fast, sdithcat3fast,
                     "1.3.9999.13.4.1", 149),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_short
    OQS_SIGALG_ENTRY(sdithcat5short, sdithcat5short, sdithcat5short,
                     "1.3.9999.13.5.1", 150),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_fast
    OQS_SIGALG_ENTRY(sdithcat5fast, sdithcat5fast, sdithcat5fast,
                     "1.3.9999.13.6.1", 151),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_short_cipherpow
    OQS_SIGALG_ENTRY(sdithcat1shortcipherpow, sdithcat1shortcipherpow,
                     sdithcat1shortcipherpow, "1.3.9999.13.7.1", 152),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_fast_cipherpow
    OQS_SIGALG_ENTRY(sdithcat1fastcipherpow, sdithcat1fastcipherpow,
                     sdithcat1fastcipherpow, "1.3.9999.13.8.1", 153),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_short_cipherpow
    OQS_SIGALG_ENTRY(sdithcat3shortcipherpow, sdithcat3shortcipherpow,
                     sdithcat3shortcipherpow, "1.3.9999.13.9.1", 154),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_fast_cipherpow
    OQS_SIGALG_ENTRY(sdithcat3fastcipherpow, sdithcat3fastcipherpow,
                     sdithcat3fastcipherpow, "1.3.9999.13.10.1", 155),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_short_cipherpow
    OQS_SIGALG_ENTRY(sdithcat5shortcipherpow, sdithcat5shortcipherpow,
                     sdithcat5shortcipherpow, "1.3.9999.13.11.1", 156),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_fast_cipherpow
    OQS_SIGALG_ENTRY(sdithcat5fastcipherpow, sdithcat5fastcipherpow,
                     sdithcat5fastcipherpow, "1.3.9999.13.12.1", 157),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_aes
    OQS_SIGALG_ENTRY(qruov1q127l3v156m54aes, qruov1q127l3v156m54aes,
                     qruov1q127l3v156m54aes, "1.3.9999.14.1.1", 158),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_shake
    OQS_SIGALG_ENTRY(qruov1q127l3v156m54shake, qruov1q127l3v156m54shake,
                     qruov1q127l3v156m54shake, "1.3.9999.14.2.1", 159),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l10_aes
    OQS_SIGALG_ENTRY(qruov1q127l10v540m60aes, qruov1q127l10v540m60aes,
                     qruov1q127l10v540m60aes, "1.3.9999.14.3.1", 160),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l10_shake
    OQS_SIGALG_ENTRY(qruov1q127l10v540m60shake, qruov1q127l10v540m60shake,
                     qruov1q127l10v540m60shake, "1.3.9999.14.4.1", 161),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_aes
    OQS_SIGALG_ENTRY(qruov1q31l3v165m60aes, qruov1q31l3v165m60aes,
                     qruov1q31l3v165m60aes, "1.3.9999.14.5.1", 162),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_shake
    OQS_SIGALG_ENTRY(qruov1q31l3v165m60shake, qruov1q31l3v165m60shake,
                     qruov1q31l3v165m60shake, "1.3.9999.14.6.1", 163),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_aes
    OQS_SIGALG_ENTRY(qruov1q31l10v600m70aes, qruov1q31l10v600m70aes,
                     qruov1q31l10v600m70aes, "1.3.9999.14.7.1", 164),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_shake
    OQS_SIGALG_ENTRY(qruov1q31l10v600m70shake, qruov1q31l10v600m70shake,
                     qruov1q31l10v600m70shake, "1.3.9999.14.8.1", 165),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_aes
    OQS_SIGALG_ENTRY(qruov1q7l10v740m100aes, qruov1q7l10v740m100aes,
                     qruov1q7l10v740m100aes, "1.3.9999.14.9.1", 166),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_shake
    OQS_SIGALG_ENTRY(qruov1q7l10v740m100shake, qruov1q7l10v740m100shake,
                     qruov1q7l10v740m100shake, "1.3.9999.14.10.1", 167),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_aes
    OQS_SIGALG_ENTRY(qruov3q127l3v228m78aes, qruov3q127l3v228m78aes,
                     qruov3q127l3v228m78aes, "1.3.9999.14.11.1", 168),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_shake
    OQS_SIGALG_ENTRY(qruov3q127l3v228m78shake, qruov3q127l3v228m78shake,
                     qruov3q127l3v228m78shake, "1.3.9999.14.12.1", 169),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l10_aes
    OQS_SIGALG_ENTRY(qruov3q127l10v820m90aes, qruov3q127l10v820m90aes,
                     qruov3q127l10v820m90aes, "1.3.9999.14.13.1", 170),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l10_shake
    OQS_SIGALG_ENTRY(qruov3q127l10v820m90shake, qruov3q127l10v820m90shake,
                     qruov3q127l10v820m90shake, "1.3.9999.14.14.1", 171),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_aes
    OQS_SIGALG_ENTRY(qruov3q31l3v246m87aes, qruov3q31l3v246m87aes,
                     qruov3q31l3v246m87aes, "1.3.9999.14.15.1", 172),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_shake
    OQS_SIGALG_ENTRY(qruov3q31l3v246m87shake, qruov3q31l3v246m87shake,
                     qruov3q31l3v246m87shake, "1.3.9999.14.16.1", 173),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_aes
    OQS_SIGALG_ENTRY(qruov3q31l10v890m100aes, qruov3q31l10v890m100aes,
                     qruov3q31l10v890m100aes, "1.3.9999.14.17.1", 174),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_shake
    OQS_SIGALG_ENTRY(qruov3q31l10v890m100shake, qruov3q31l10v890m100shake,
                     qruov3q31l10v890m100shake, "1.3.9999.14.18.1", 175),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_aes
    OQS_SIGALG_ENTRY(qruov3q7l10v1100m140aes, qruov3q7l10v1100m140aes,
                     qruov3q7l10v1100m140aes, "1.3.9999.14.19.1", 176),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_shake
    OQS_SIGALG_ENTRY(qruov3q7l10v1100m140shake, qruov3q7l10v1100m140shake,
                     qruov3q7l10v1100m140shake, "1.3.9999.14.20.1", 177),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_aes
    OQS_SIGALG_ENTRY(qruov5q127l3v306m105aes, qruov5q127l3v306m105aes,
                     qruov5q127l3v306m105aes, "1.3.9999.14.21.1", 178),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_shake
    OQS_SIGALG_ENTRY(qruov5q127l3v306m105shake, qruov5q127l3v306m105shake,
                     qruov5q127l3v306m105shake, "1.3.9999.14.22.1", 179),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l10_aes
    OQS_SIGALG_ENTRY(qruov5q127l10v1040m110aes, qruov5q127l10v1040m110aes,
                     qruov5q127l10v1040m110aes, "1.3.9999.14.23.1", 180),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l10_shake
    OQS_SIGALG_ENTRY(qruov5q127l10v1040m110shake, qruov5q127l10v1040m110shake,
                     qruov5q127l10v1040m110shake, "1.3.9999.14.24.1", 181),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_aes
    OQS_SIGALG_ENTRY(qruov5q31l3v324m114aes, qruov5q31l3v324m114aes,
                     qruov5q31l3v324m114aes, "1.3.9999.14.25.1", 182),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_shake
    OQS_SIGALG_ENTRY(qruov5q31l3v324m114shake, qruov5q31l3v324m114shake,
                     qruov5q31l3v324m114shake, "1.3.9999.14.26.1", 183),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_aes
    OQS_SIGALG_ENTRY(qruov5q31l10v1120m120aes, qruov5q31l10v1120m120aes,
                     qruov5q31l10v1120m120aes, "1.3.9999.14.27.1", 184),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_shake
    OQS_SIGALG_ENTRY(qruov5q31l10v1120m120shake, qruov5q31l10v1120m120shake,
                     qruov5q31l10v1120m120shake, "1.3.9999.14.28.1", 185),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_aes
    OQS_SIGALG_ENTRY(qruov5q7l10v1490m190aes, qruov5q7l10v1490m190aes,
                     qruov5q7l10v1490m190aes, "1.3.9999.14.29.1", 186),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_shake
    OQS_SIGALG_ENTRY(qruov5q7l10v1490m190shake, qruov5q7l10v1490m190shake,
                     qruov5q7l10v1490m190shake, "1.3.9999.14.30.1", 187),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p324_3
    OQS_SIGALG_ENTRY(sqisignp3243, sqisignp3243, sqisignp3243,
                     "1.3.9999.15.1.1", 188),
    OQS_SIGALG_ENTRY(p256_sqisignp3243, p256_sqisignp3243, p256_sqisignp3243,
                     "1.3.9999.15.1.2", 189),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p500_27
    OQS_SIGALG_ENTRY(sqisignp50027, sqisignp50027, sqisignp50027,
                     "1.3.9999.15.2.1", 190),
    OQS_SIGALG_ENTRY(p384_sqisignp50027, p384_sqisignp50027, p384_sqisignp50027,
                     "1.3.9999.15.2.2", 191),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_p664_17
    OQS_SIGALG_ENTRY(sqisignp66417, sqisignp66417, sqisignp66417,
                     "1.3.9999.15.3.1", 192),
    OQS_SIGALG_ENTRY(p521_sqisignp66417, p521_sqisignp66417, p521_sqisignp66417,
                     "1.3.9999.15.3.2", 193),
#endif
    ///// OQS_TEMPLATE_FRAGMENT_SIGALG_NAMES_END
};

static int oqs_sigalg_capability(OSSL_CALLBACK *cb, void *arg) {
    size_t i;

    // relaxed assertion for the case that not all algorithms are enabled in
    // liboqs:
    assert(OSSL_NELEM(oqs_param_sigalg_list) <= OSSL_NELEM(oqs_sigalg_list));
    for (i = 0; i < OSSL_NELEM(oqs_param_sigalg_list); i++) {
        // do not advertise algorithms that cannot be used in TLS handshakes
        // (mintls == -1), so they are not listed as TLS signature algorithms
        const int *mintls = (const int *)oqs_param_sigalg_list[i][5].data;
        if (mintls != NULL && *mintls < 0)
            continue;
        // do not register algorithms disabled at runtime
        if (sk_OPENSSL_STRING_find(oqsprov_get_rt_disabled_algs(),
                                   (char *)oqs_param_sigalg_list[i][1].data) <
            0) {
            if (!cb(oqs_param_sigalg_list[i], arg))
                return 0;
        }
    }

    return 1;
}
#endif /* OSSL_CAPABILITY_TLS_SIGALG_NAME */

int oqs_provider_get_capabilities(void *provctx, const char *capability,
                                  OSSL_CALLBACK *cb, void *arg) {
    if (strcasecmp(capability, "TLS-GROUP") == 0)
        return oqs_group_capability(cb, arg);

#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    if (strcasecmp(capability, "TLS-SIGALG") == 0)
        return oqs_sigalg_capability(cb, arg);
#else
#ifndef NDEBUG
    fprintf(stderr, "Warning: OSSL_CAPABILITY_TLS_SIGALG_NAME not defined: "
                    "OpenSSL version used that does not support pluggable "
                    "signature capabilities.\nUpgrading OpenSSL installation "
                    "recommended to enable QSC TLS signature support.\n\n");
#endif /* NDEBUG */
#endif /* OSSL_CAPABILITY_TLS_SIGALG_NAME */

    /* We don't support this capability */
    return 0;
}
