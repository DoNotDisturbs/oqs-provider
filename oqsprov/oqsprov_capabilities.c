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
    {0xff32, 128, TLS1_3_VERSION, 0},
    {0xff36, 128, TLS1_3_VERSION, 0},
    {0xff33, 128, TLS1_3_VERSION, 0},
    {0xff37, 128, TLS1_3_VERSION, 0},
    {0xff34, 192, TLS1_3_VERSION, 0},
    {0xff38, 192, TLS1_3_VERSION, 0},
    {0xff35, 256, TLS1_3_VERSION, 0},
    {0xff39, 256, TLS1_3_VERSION, 0},
    {0xff53, 128, TLS1_3_VERSION, 0},
    {0xff0a, 128, -1, 0},
    {0xff16, 128, -1, 0},
    {0xff0b, 128, -1, 0},
    {0xff17, 128, -1, 0},
    {0xff0c, 192, -1, 0},
    {0xff18, 192, -1, 0},
    {0xff0d, 256, -1, 0},
    {0xff19, 256, -1, 0},
    {0xff0e, 128, -1, 0},
    {0xff1a, 128, -1, 0},
    {0xff0f, 128, TLS1_3_VERSION, 0},
    {0xff1b, 128, TLS1_3_VERSION, 0},
    {0xff10, 192, -1, 0},
    {0xff1c, 192, -1, 0},
    {0xff11, 256, -1, 0},
    {0xff1d, 256, -1, 0},
    {0xff12, 128, -1, 0},
    {0xff1e, 128, -1, 0},
    {0xff13, 128, TLS1_3_VERSION, 0},
    {0xff1f, 128, TLS1_3_VERSION, 0},
    {0xff14, 192, -1, 0},
    {0xff20, 192, -1, 0},
    {0xff15, 256, -1, 0},
    {0xff21, 256, -1, 0},
    {0xff3a, 128, TLS1_3_VERSION, 0},
    {0xff3b, 128, TLS1_3_VERSION, 0},
    {0xff3c, 128, -1, 0},
    {0xff3d, 128, -1, 0},
    {0xff3e, 128, TLS1_3_VERSION, 0},
    {0xff3f, 128, TLS1_3_VERSION, 0},
    {0xff40, 128, -1, 0},
    {0xff41, 128, -1, 0},
    {0xff42, 128, TLS1_3_VERSION, 0},
    {0xff43, 128, TLS1_3_VERSION, 0},
    {0xff7b, 128, -1, 0},
    {0xff7c, 128, -1, 0},
    {0xff7d, 128, -1, 0},
    {0xff7e, 128, -1, 0},
    {0xff7f, 128, -1, 0},
    {0xff80, 128, -1, 0},
    {0xff44, 128, -1, 0},
    {0xff45, 128, -1, 0},
    {0xff81, 128, -1, 0},
    {0xff82, 128, -1, 0},
    {0xff83, 128, -1, 0},
    {0xff84, 128, -1, 0},
    {0xff85, 128, -1, 0},
    {0xff86, 128, -1, 0},
    {0xff46, 192, -1, 0},
    {0xff47, 192, -1, 0},
    {0xff87, 192, -1, 0},
    {0xff88, 192, -1, 0},
    {0xff89, 192, -1, 0},
    {0xff8a, 192, -1, 0},
    {0xff8b, 192, -1, 0},
    {0xff8c, 192, -1, 0},
    {0xff48, 192, -1, 0},
    {0xff49, 192, -1, 0},
    {0xff8d, 192, -1, 0},
    {0xff8e, 192, -1, 0},
    {0xff8f, 192, -1, 0},
    {0xff90, 192, -1, 0},
    {0xff91, 192, -1, 0},
    {0xff92, 192, -1, 0},
    {0xff4a, 192, -1, 0},
    {0xff4b, 192, -1, 0},
    {0xff93, 192, -1, 0},
    {0xff94, 192, -1, 0},
    {0xff95, 192, -1, 0},
    {0xff96, 192, -1, 0},
    {0xff97, 192, -1, 0},
    {0xff98, 192, -1, 0},
    {0xff4c, 192, TLS1_3_VERSION, 0},
    {0xff4d, 192, TLS1_3_VERSION, 0},
    {0xff99, 192, -1, 0},
    {0xff9a, 192, -1, 0},
    {0xff9b, 192, -1, 0},
    {0xff9c, 192, -1, 0},
    {0xff9d, 192, -1, 0},
    {0xff9e, 192, -1, 0},
    {0xff9f, 256, -1, 0},
    {0xffa0, 256, -1, 0},
    {0xffa1, 256, -1, 0},
    {0xffa2, 256, -1, 0},
    {0xffa3, 256, -1, 0},
    {0xffa4, 256, -1, 0},
    {0xffa5, 256, -1, 0},
    {0xffa6, 256, -1, 0},
    {0xffa7, 256, -1, 0},
    {0xffa8, 256, -1, 0},
    {0xffa9, 256, -1, 0},
    {0xffaa, 256, -1, 0},
    {0xffab, 256, -1, 0},
    {0xffac, 256, -1, 0},
    {0xffad, 256, -1, 0},
    {0xffae, 256, -1, 0},
    {0xff4e, 256, -1, 0},
    {0xff4f, 256, -1, 0},
    {0xffaf, 256, -1, 0},
    {0xffb0, 256, -1, 0},
    {0xffb1, 256, -1, 0},
    {0xffb2, 256, -1, 0},
    {0xffb3, 256, -1, 0},
    {0xffb4, 256, -1, 0},
    {0xff51, 256, TLS1_3_VERSION, 0},
    {0xff52, 256, TLS1_3_VERSION, 0},
    {0xffb5, 256, -1, 0},
    {0xffb6, 256, -1, 0},
    {0xffb7, 256, -1, 0},
    {0xffb8, 256, -1, 0},
    {0xffb9, 256, -1, 0},
    {0xffba, 256, -1, 0},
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
    {0xffbb, 128, -1, 0},
    {0xffbc, 128, -1, 0},
    {0xffbd, 128, -1, 0},
    {0xffbe, 128, -1, 0},
    {0xffbf, 128, -1, 0},
    {0xffc0, 128, -1, 0},
    {0xffc1, 128, -1, 0},
    {0xffc2, 128, -1, 0},
    {0xff63, 128, TLS1_3_VERSION, 0},
    {0xff64, 128, TLS1_3_VERSION, 0},
    {0xff65, 128, -1, 0},
    {0xff66, 128, -1, 0},
    {0xff67, 128, -1, 0},
    {0xff68, 128, -1, 0},
    {0xff69, 128, -1, 0},
    {0xff6a, 128, -1, 0},
    {0xffc3, 128, -1, 0},
    {0xffc4, 128, -1, 0},
    {0xffc5, 128, -1, 0},
    {0xffc6, 128, -1, 0},
    {0xffc7, 128, -1, 0},
    {0xffc8, 128, -1, 0},
    {0xffc9, 128, -1, 0},
    {0xffca, 128, -1, 0},
    {0xffcb, 192, -1, 0},
    {0xffcc, 192, -1, 0},
    {0xffcd, 192, -1, 0},
    {0xffce, 192, -1, 0},
    {0xffcf, 192, -1, 0},
    {0xffd0, 192, -1, 0},
    {0xffd1, 192, -1, 0},
    {0xffd2, 192, -1, 0},
    {0xff6b, 192, TLS1_3_VERSION, 0},
    {0xff6c, 192, TLS1_3_VERSION, 0},
    {0xff6d, 192, -1, 0},
    {0xff6e, 192, -1, 0},
    {0xff6f, 192, -1, 0},
    {0xff70, 192, -1, 0},
    {0xff71, 192, -1, 0},
    {0xff72, 192, -1, 0},
    {0xffd3, 192, -1, 0},
    {0xffd4, 192, -1, 0},
    {0xffd5, 192, -1, 0},
    {0xffd6, 192, -1, 0},
    {0xffd7, 192, -1, 0},
    {0xffd8, 192, -1, 0},
    {0xffd9, 192, -1, 0},
    {0xffda, 192, -1, 0},
    {0xffdb, 256, -1, 0},
    {0xffdc, 256, -1, 0},
    {0xffdd, 256, -1, 0},
    {0xffde, 256, -1, 0},
    {0xffdf, 256, -1, 0},
    {0xffe0, 256, -1, 0},
    {0xffe1, 256, -1, 0},
    {0xffe2, 256, -1, 0},
    {0xff73, 256, TLS1_3_VERSION, 0},
    {0xff74, 256, TLS1_3_VERSION, 0},
    {0xff75, 256, -1, 0},
    {0xff76, 256, -1, 0},
    {0xff77, 256, -1, 0},
    {0xff78, 256, -1, 0},
    {0xff79, 256, -1, 0},
    {0xff7a, 256, -1, 0},
    {0xffe3, 256, -1, 0},
    {0xffe4, 256, -1, 0},
    {0xffe5, 256, -1, 0},
    {0xffe6, 256, -1, 0},
    {0xffe7, 256, -1, 0},
    {0xffe8, 256, -1, 0},
    {0xffe9, 256, -1, 0},
    {0xffea, 256, -1, 0},
    {0xffeb, 128, -1, 0},
    {0xffec, 128, TLS1_3_VERSION, 0},
    {0xffed, 192, -1, 0},
    {0xffee, 192, -1, 0},
    {0xffef, 256, -1, 0},
    {0xfff0, 256, -1, 0},
    {0xfff1, 128, -1, 0},
    {0xfff2, 128, -1, 0},
    {0xfff3, 192, -1, 0},
    {0xfff4, 192, -1, 0},
    {0xfff5, 256, -1, 0},
    {0xfff6, 256, -1, 0},
    {0xfff7, 128, -1, 0},
    {0xfff8, 128, TLS1_3_VERSION, 0},
    {0xfff9, 192, -1, 0},
    {0xfffa, 192, -1, 0},
    {0xfffb, 256, -1, 0},
    {0xfffc, 256, -1, 0},
    {0xfffd, 128, -1, 0},
    {0xfffe, 128, -1, 0},
    {0xffff, 128, -1, 0},
    {0xfe03, 128, -1, 0},
    {0xfe04, 128, -1, 0},
    {0xfe05, 128, TLS1_3_VERSION, 0},
    {0xfe06, 128, -1, 0},
    {0xfe07, 128, -1, 0},
    {0xfe08, 192, -1, 0},
    {0xfe09, 192, -1, 0},
    {0xfe0a, 192, -1, 0},
    {0xfe10, 192, -1, 0},
    {0xfe11, 192, -1, 0},
    {0xfe12, 192, -1, 0},
    {0xfe13, 192, -1, 0},
    {0xfe14, 192, -1, 0},
    {0xfe22, 256, -1, 0},
    {0xfe23, 256, -1, 0},
    {0xfe24, 256, -1, 0},
    {0xfe25, 256, -1, 0},
    {0xfe26, 256, -1, 0},
    {0xfe2a, 256, -1, 0},
    {0xfe2b, 256, -1, 0},
    {0xfe2c, 256, -1, 0},
    {0xfe2d, 128, TLS1_3_VERSION, 0},
    {0xfe2e, 128, TLS1_3_VERSION, 0},
    {0xfe2f, 192, -1, 0},
    {0xfe99, 192, -1, 0},
    {0xfe9a, 256, -1, 0},
    {0xfe9b, 256, -1, 0},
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
    if (getenv("OQS_CODEPOINT_SNOVA2454"))
        oqs_sigalg_list[50].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2454"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2454"))
        oqs_sigalg_list[51].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2454"));
    if (getenv("OQS_CODEPOINT_SNOVA2454SHAKE"))
        oqs_sigalg_list[52].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2454SHAKE"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2454SHAKE"))
        oqs_sigalg_list[53].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2454SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA2454ESK"))
        oqs_sigalg_list[54].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2454ESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2454ESK"))
        oqs_sigalg_list[55].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2454ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2454SHAKEESK"))
        oqs_sigalg_list[56].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2454SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2454SHAKEESK"))
        oqs_sigalg_list[57].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2454SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA37172"))
        oqs_sigalg_list[58].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA37172"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA37172"))
        oqs_sigalg_list[59].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA37172"));
    if (getenv("OQS_CODEPOINT_SNOVA37172SHAKE"))
        oqs_sigalg_list[60].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA37172SHAKE"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA37172SHAKE"))
        oqs_sigalg_list[61].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA37172SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA37172ESK"))
        oqs_sigalg_list[62].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA37172ESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA37172ESK"))
        oqs_sigalg_list[63].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA37172ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA37172SHAKEESK"))
        oqs_sigalg_list[64].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA37172SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA37172SHAKEESK"))
        oqs_sigalg_list[65].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA37172SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2583"))
        oqs_sigalg_list[66].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2583"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2583"))
        oqs_sigalg_list[67].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2583"));
    if (getenv("OQS_CODEPOINT_SNOVA2583SHAKE"))
        oqs_sigalg_list[68].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2583SHAKE"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2583SHAKE"))
        oqs_sigalg_list[69].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2583SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA2583ESK"))
        oqs_sigalg_list[70].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2583ESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2583ESK"))
        oqs_sigalg_list[71].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2583ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2583SHAKEESK"))
        oqs_sigalg_list[72].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2583SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P256_SNOVA2583SHAKEESK"))
        oqs_sigalg_list[73].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SNOVA2583SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA56252"))
        oqs_sigalg_list[74].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA56252"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA56252"))
        oqs_sigalg_list[75].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA56252"));
    if (getenv("OQS_CODEPOINT_SNOVA56252SHAKE"))
        oqs_sigalg_list[76].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA56252SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA56252SHAKE"))
        oqs_sigalg_list[77].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA56252SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA56252ESK"))
        oqs_sigalg_list[78].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA56252ESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA56252ESK"))
        oqs_sigalg_list[79].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA56252ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA56252SHAKEESK"))
        oqs_sigalg_list[80].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA56252SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA56252SHAKEESK"))
        oqs_sigalg_list[81].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA56252SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA49113"))
        oqs_sigalg_list[82].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA49113"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA49113"))
        oqs_sigalg_list[83].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA49113"));
    if (getenv("OQS_CODEPOINT_SNOVA49113SHAKE"))
        oqs_sigalg_list[84].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA49113SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA49113SHAKE"))
        oqs_sigalg_list[85].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA49113SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA49113ESK"))
        oqs_sigalg_list[86].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA49113ESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA49113ESK"))
        oqs_sigalg_list[87].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA49113ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA49113SHAKEESK"))
        oqs_sigalg_list[88].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA49113SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA49113SHAKEESK"))
        oqs_sigalg_list[89].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA49113SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA3784"))
        oqs_sigalg_list[90].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA3784"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3784"))
        oqs_sigalg_list[91].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3784"));
    if (getenv("OQS_CODEPOINT_SNOVA3784SHAKE"))
        oqs_sigalg_list[92].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA3784SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3784SHAKE"))
        oqs_sigalg_list[93].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3784SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA3784ESK"))
        oqs_sigalg_list[94].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA3784ESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3784ESK"))
        oqs_sigalg_list[95].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3784ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA3784SHAKEESK"))
        oqs_sigalg_list[96].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA3784SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA3784SHAKEESK"))
        oqs_sigalg_list[97].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA3784SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2455"))
        oqs_sigalg_list[98].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2455"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA2455"))
        oqs_sigalg_list[99].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA2455"));
    if (getenv("OQS_CODEPOINT_SNOVA2455SHAKE"))
        oqs_sigalg_list[100].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2455SHAKE"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA2455SHAKE"))
        oqs_sigalg_list[101].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA2455SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA2455ESK"))
        oqs_sigalg_list[102].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2455ESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA2455ESK"))
        oqs_sigalg_list[103].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA2455ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2455SHAKEESK"))
        oqs_sigalg_list[104].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2455SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P384_SNOVA2455SHAKEESK"))
        oqs_sigalg_list[105].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SNOVA2455SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA75332"))
        oqs_sigalg_list[106].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA75332"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA75332"))
        oqs_sigalg_list[107].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA75332"));
    if (getenv("OQS_CODEPOINT_SNOVA75332SHAKE"))
        oqs_sigalg_list[108].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA75332SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA75332SHAKE"))
        oqs_sigalg_list[109].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA75332SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA75332ESK"))
        oqs_sigalg_list[110].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA75332ESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA75332ESK"))
        oqs_sigalg_list[111].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA75332ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA75332SHAKEESK"))
        oqs_sigalg_list[112].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA75332SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA75332SHAKEESK"))
        oqs_sigalg_list[113].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA75332SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA66153"))
        oqs_sigalg_list[114].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA66153"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA66153"))
        oqs_sigalg_list[115].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA66153"));
    if (getenv("OQS_CODEPOINT_SNOVA66153SHAKE"))
        oqs_sigalg_list[116].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA66153SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA66153SHAKE"))
        oqs_sigalg_list[117].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA66153SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA66153ESK"))
        oqs_sigalg_list[118].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA66153ESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA66153ESK"))
        oqs_sigalg_list[119].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA66153ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA66153SHAKEESK"))
        oqs_sigalg_list[120].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA66153SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA66153SHAKEESK"))
        oqs_sigalg_list[121].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA66153SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA60104"))
        oqs_sigalg_list[122].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA60104"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA60104"))
        oqs_sigalg_list[123].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA60104"));
    if (getenv("OQS_CODEPOINT_SNOVA60104SHAKE"))
        oqs_sigalg_list[124].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA60104SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA60104SHAKE"))
        oqs_sigalg_list[125].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA60104SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA60104ESK"))
        oqs_sigalg_list[126].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA60104ESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA60104ESK"))
        oqs_sigalg_list[127].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA60104ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA60104SHAKEESK"))
        oqs_sigalg_list[128].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA60104SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA60104SHAKEESK"))
        oqs_sigalg_list[129].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA60104SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2965"))
        oqs_sigalg_list[130].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2965"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA2965"))
        oqs_sigalg_list[131].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA2965"));
    if (getenv("OQS_CODEPOINT_SNOVA2965SHAKE"))
        oqs_sigalg_list[132].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2965SHAKE"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA2965SHAKE"))
        oqs_sigalg_list[133].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA2965SHAKE"));
    if (getenv("OQS_CODEPOINT_SNOVA2965ESK"))
        oqs_sigalg_list[134].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2965ESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA2965ESK"))
        oqs_sigalg_list[135].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA2965ESK"));
    if (getenv("OQS_CODEPOINT_SNOVA2965SHAKEESK"))
        oqs_sigalg_list[136].code_point =
            atoi(getenv("OQS_CODEPOINT_SNOVA2965SHAKEESK"));
    if (getenv("OQS_CODEPOINT_P521_SNOVA2965SHAKEESK"))
        oqs_sigalg_list[137].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SNOVA2965SHAKEESK"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2128S"))
        oqs_sigalg_list[138].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2128S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2128F"))
        oqs_sigalg_list[139].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2128F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2192S"))
        oqs_sigalg_list[140].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2192S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2192F"))
        oqs_sigalg_list[141].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2192F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2256S"))
        oqs_sigalg_list[142].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2256S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHA2256F"))
        oqs_sigalg_list[143].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHA2256F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE128S"))
        oqs_sigalg_list[144].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE128S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE128F"))
        oqs_sigalg_list[145].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE128F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE192S"))
        oqs_sigalg_list[146].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE192S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE192F"))
        oqs_sigalg_list[147].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE192F"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE256S"))
        oqs_sigalg_list[148].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE256S"));
    if (getenv("OQS_CODEPOINT_SLHDSASHAKE256F"))
        oqs_sigalg_list[149].code_point =
            atoi(getenv("OQS_CODEPOINT_SLHDSASHAKE256F"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF2FASTR5"))
        oqs_sigalg_list[150].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2FASTR5"))
        oqs_sigalg_list[151].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF2FASTR3"))
        oqs_sigalg_list[152].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2FASTR3"))
        oqs_sigalg_list[153].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF2SHORTR5"))
        oqs_sigalg_list[154].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2SHORTR5"))
        oqs_sigalg_list[155].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF2SHORTR3"))
        oqs_sigalg_list[156].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2SHORTR3"))
        oqs_sigalg_list[157].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF16FASTR5"))
        oqs_sigalg_list[158].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16FASTR5"))
        oqs_sigalg_list[159].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF16FASTR3"))
        oqs_sigalg_list[160].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16FASTR3"))
        oqs_sigalg_list[161].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF16SHORTR5"))
        oqs_sigalg_list[162].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16SHORTR5"))
        oqs_sigalg_list[163].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF16SHORTR3"))
        oqs_sigalg_list[164].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16SHORTR3"))
        oqs_sigalg_list[165].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF256FASTR5"))
        oqs_sigalg_list[166].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256FASTR5"))
        oqs_sigalg_list[167].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF256FASTR3"))
        oqs_sigalg_list[168].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256FASTR3"))
        oqs_sigalg_list[169].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF256SHORTR5"))
        oqs_sigalg_list[170].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256SHORTR5"))
        oqs_sigalg_list[171].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT1GF256SHORTR3"))
        oqs_sigalg_list[172].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT1GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256SHORTR3"))
        oqs_sigalg_list[173].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_MQOM2CAT1GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF2FASTR5"))
        oqs_sigalg_list[174].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2FASTR5"))
        oqs_sigalg_list[175].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF2FASTR3"))
        oqs_sigalg_list[176].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2FASTR3"))
        oqs_sigalg_list[177].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF2SHORTR5"))
        oqs_sigalg_list[178].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2SHORTR5"))
        oqs_sigalg_list[179].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF2SHORTR3"))
        oqs_sigalg_list[180].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2SHORTR3"))
        oqs_sigalg_list[181].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF16FASTR5"))
        oqs_sigalg_list[182].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16FASTR5"))
        oqs_sigalg_list[183].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF16FASTR3"))
        oqs_sigalg_list[184].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16FASTR3"))
        oqs_sigalg_list[185].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF16SHORTR5"))
        oqs_sigalg_list[186].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16SHORTR5"))
        oqs_sigalg_list[187].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF16SHORTR3"))
        oqs_sigalg_list[188].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16SHORTR3"))
        oqs_sigalg_list[189].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF256FASTR5"))
        oqs_sigalg_list[190].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256FASTR5"))
        oqs_sigalg_list[191].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF256FASTR3"))
        oqs_sigalg_list[192].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256FASTR3"))
        oqs_sigalg_list[193].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF256SHORTR5"))
        oqs_sigalg_list[194].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256SHORTR5"))
        oqs_sigalg_list[195].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT3GF256SHORTR3"))
        oqs_sigalg_list[196].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT3GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256SHORTR3"))
        oqs_sigalg_list[197].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_MQOM2CAT3GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF2FASTR5"))
        oqs_sigalg_list[198].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2FASTR5"))
        oqs_sigalg_list[199].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF2FASTR3"))
        oqs_sigalg_list[200].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2FASTR3"))
        oqs_sigalg_list[201].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF2SHORTR5"))
        oqs_sigalg_list[202].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2SHORTR5"))
        oqs_sigalg_list[203].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF2SHORTR3"))
        oqs_sigalg_list[204].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2SHORTR3"))
        oqs_sigalg_list[205].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF2SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF16FASTR5"))
        oqs_sigalg_list[206].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16FASTR5"))
        oqs_sigalg_list[207].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF16FASTR3"))
        oqs_sigalg_list[208].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16FASTR3"))
        oqs_sigalg_list[209].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF16SHORTR5"))
        oqs_sigalg_list[210].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16SHORTR5"))
        oqs_sigalg_list[211].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF16SHORTR3"))
        oqs_sigalg_list[212].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16SHORTR3"))
        oqs_sigalg_list[213].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF16SHORTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF256FASTR5"))
        oqs_sigalg_list[214].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256FASTR5"))
        oqs_sigalg_list[215].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256FASTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF256FASTR3"))
        oqs_sigalg_list[216].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256FASTR3"))
        oqs_sigalg_list[217].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256FASTR3"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF256SHORTR5"))
        oqs_sigalg_list[218].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256SHORTR5"))
        oqs_sigalg_list[219].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256SHORTR5"));
    if (getenv("OQS_CODEPOINT_MQOM2CAT5GF256SHORTR3"))
        oqs_sigalg_list[220].code_point =
            atoi(getenv("OQS_CODEPOINT_MQOM2CAT5GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256SHORTR3"))
        oqs_sigalg_list[221].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_MQOM2CAT5GF256SHORTR3"));
    if (getenv("OQS_CODEPOINT_FAEST128S"))
        oqs_sigalg_list[222].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST128S"));
    if (getenv("OQS_CODEPOINT_FAEST128F"))
        oqs_sigalg_list[223].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST128F"));
    if (getenv("OQS_CODEPOINT_FAEST192S"))
        oqs_sigalg_list[224].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST192S"));
    if (getenv("OQS_CODEPOINT_FAEST192F"))
        oqs_sigalg_list[225].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST192F"));
    if (getenv("OQS_CODEPOINT_FAEST256S"))
        oqs_sigalg_list[226].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST256S"));
    if (getenv("OQS_CODEPOINT_FAEST256F"))
        oqs_sigalg_list[227].code_point =
            atoi(getenv("OQS_CODEPOINT_FAEST256F"));
    if (getenv("OQS_CODEPOINT_FAESTEM128S"))
        oqs_sigalg_list[228].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM128S"));
    if (getenv("OQS_CODEPOINT_FAESTEM128F"))
        oqs_sigalg_list[229].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM128F"));
    if (getenv("OQS_CODEPOINT_FAESTEM192S"))
        oqs_sigalg_list[230].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM192S"));
    if (getenv("OQS_CODEPOINT_FAESTEM192F"))
        oqs_sigalg_list[231].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM192F"));
    if (getenv("OQS_CODEPOINT_FAESTEM256S"))
        oqs_sigalg_list[232].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM256S"));
    if (getenv("OQS_CODEPOINT_FAESTEM256F"))
        oqs_sigalg_list[233].code_point =
            atoi(getenv("OQS_CODEPOINT_FAESTEM256F"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1SHORT"))
        oqs_sigalg_list[234].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT1FAST"))
        oqs_sigalg_list[235].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT1FAST"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3SHORT"))
        oqs_sigalg_list[236].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT3FAST"))
        oqs_sigalg_list[237].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT3FAST"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5SHORT"))
        oqs_sigalg_list[238].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5SHORT"));
    if (getenv("OQS_CODEPOINT_SDITHCAT5FAST"))
        oqs_sigalg_list[239].code_point =
            atoi(getenv("OQS_CODEPOINT_SDITHCAT5FAST"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100AES"))
        oqs_sigalg_list[240].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100SHAKE"))
        oqs_sigalg_list[241].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q7L10V740M100SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60AES"))
        oqs_sigalg_list[242].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60SHAKE"))
        oqs_sigalg_list[243].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L3V165M60SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70AES"))
        oqs_sigalg_list[244].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70SHAKE"))
        oqs_sigalg_list[245].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q31L10V600M70SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54AES"))
        oqs_sigalg_list[246].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54AES"));
    if (getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54SHAKE"))
        oqs_sigalg_list[247].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV1Q127L3V156M54SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140AES"))
        oqs_sigalg_list[248].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140SHAKE"))
        oqs_sigalg_list[249].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q7L10V1100M140SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87AES"))
        oqs_sigalg_list[250].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87SHAKE"))
        oqs_sigalg_list[251].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L3V246M87SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100AES"))
        oqs_sigalg_list[252].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100SHAKE"))
        oqs_sigalg_list[253].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q31L10V890M100SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78AES"))
        oqs_sigalg_list[254].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78AES"));
    if (getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78SHAKE"))
        oqs_sigalg_list[255].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV3Q127L3V228M78SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190AES"))
        oqs_sigalg_list[256].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190SHAKE"))
        oqs_sigalg_list[257].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q7L10V1490M190SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114AES"))
        oqs_sigalg_list[258].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114SHAKE"))
        oqs_sigalg_list[259].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L3V324M114SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120AES"))
        oqs_sigalg_list[260].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120SHAKE"))
        oqs_sigalg_list[261].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q31L10V1120M120SHAKE"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105AES"))
        oqs_sigalg_list[262].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105AES"));
    if (getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105SHAKE"))
        oqs_sigalg_list[263].code_point =
            atoi(getenv("OQS_CODEPOINT_QRUOV5Q127L3V306M105SHAKE"));
    if (getenv("OQS_CODEPOINT_SQISIGNLVL1"))
        oqs_sigalg_list[264].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNLVL1"));
    if (getenv("OQS_CODEPOINT_P256_SQISIGNLVL1"))
        oqs_sigalg_list[265].code_point =
            atoi(getenv("OQS_CODEPOINT_P256_SQISIGNLVL1"));
    if (getenv("OQS_CODEPOINT_SQISIGNLVL3"))
        oqs_sigalg_list[266].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNLVL3"));
    if (getenv("OQS_CODEPOINT_P384_SQISIGNLVL3"))
        oqs_sigalg_list[267].code_point =
            atoi(getenv("OQS_CODEPOINT_P384_SQISIGNLVL3"));
    if (getenv("OQS_CODEPOINT_SQISIGNLVL5"))
        oqs_sigalg_list[268].code_point =
            atoi(getenv("OQS_CODEPOINT_SQISIGNLVL5"));
    if (getenv("OQS_CODEPOINT_P521_SQISIGNLVL5"))
        oqs_sigalg_list[269].code_point =
            atoi(getenv("OQS_CODEPOINT_P521_SQISIGNLVL5"));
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
    OQS_SIGALG_ENTRY(mayo1, mayo1, mayo1, "1.3.9999.8.1.3", 17),
    OQS_SIGALG_ENTRY(p256_mayo1, p256_mayo1, p256_mayo1, "1.3.9999.8.1.4", 18),
#endif
#ifdef OQS_ENABLE_SIG_mayo_2
    OQS_SIGALG_ENTRY(mayo2, mayo2, mayo2, "1.3.9999.8.2.3", 19),
    OQS_SIGALG_ENTRY(p256_mayo2, p256_mayo2, p256_mayo2, "1.3.9999.8.2.4", 20),
#endif
#ifdef OQS_ENABLE_SIG_mayo_3
    OQS_SIGALG_ENTRY(mayo3, mayo3, mayo3, "1.3.9999.8.3.3", 21),
    OQS_SIGALG_ENTRY(p384_mayo3, p384_mayo3, p384_mayo3, "1.3.9999.8.3.4", 22),
#endif
#ifdef OQS_ENABLE_SIG_mayo_5
    OQS_SIGALG_ENTRY(mayo5, mayo5, mayo5, "1.3.9999.8.5.3", 23),
    OQS_SIGALG_ENTRY(p521_mayo5, p521_mayo5, p521_mayo5, "1.3.9999.8.5.4", 24),
#endif
#ifdef OQS_ENABLE_SIG_cross_rsdp_128_balanced
    OQS_SIGALG_ENTRY(CROSSrsdp128balanced, CROSSrsdp128balanced,
                     CROSSrsdp128balanced, "1.3.6.1.4.1.62245.2.1.1.2.2", 25),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is
    OQS_SIGALG_ENTRY(OV_Is, OV_Is, OV_Is, "1.3.9999.9.1.1", 26),
    OQS_SIGALG_ENTRY(p256_OV_Is, p256_OV_Is, p256_OV_Is, "1.3.9999.9.1.2", 27),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip
    OQS_SIGALG_ENTRY(OV_Ip, OV_Ip, OV_Ip, "1.3.9999.9.2.1", 28),
    OQS_SIGALG_ENTRY(p256_OV_Ip, p256_OV_Ip, p256_OV_Ip, "1.3.9999.9.2.2", 29),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III
    OQS_SIGALG_ENTRY(OV_III, OV_III, OV_III, "1.3.9999.9.3.1", 30),
    OQS_SIGALG_ENTRY(p384_OV_III, p384_OV_III, p384_OV_III, "1.3.9999.9.3.2",
                     31),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V
    OQS_SIGALG_ENTRY(OV_V, OV_V, OV_V, "1.3.9999.9.4.1", 32),
    OQS_SIGALG_ENTRY(p521_OV_V, p521_OV_V, p521_OV_V, "1.3.9999.9.4.2", 33),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc
    OQS_SIGALG_ENTRY(OV_Is_pkc, OV_Is_pkc, OV_Is_pkc, "1.3.9999.9.5.1", 34),
    OQS_SIGALG_ENTRY(p256_OV_Is_pkc, p256_OV_Is_pkc, p256_OV_Is_pkc,
                     "1.3.9999.9.5.2", 35),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc
    OQS_SIGALG_ENTRY(OV_Ip_pkc, OV_Ip_pkc, OV_Ip_pkc, "1.3.9999.9.6.1", 36),
    OQS_SIGALG_ENTRY(p256_OV_Ip_pkc, p256_OV_Ip_pkc, p256_OV_Ip_pkc,
                     "1.3.9999.9.6.2", 37),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc
    OQS_SIGALG_ENTRY(OV_III_pkc, OV_III_pkc, OV_III_pkc, "1.3.9999.9.7.1", 38),
    OQS_SIGALG_ENTRY(p384_OV_III_pkc, p384_OV_III_pkc, p384_OV_III_pkc,
                     "1.3.9999.9.7.2", 39),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc
    OQS_SIGALG_ENTRY(OV_V_pkc, OV_V_pkc, OV_V_pkc, "1.3.9999.9.8.1", 40),
    OQS_SIGALG_ENTRY(p521_OV_V_pkc, p521_OV_V_pkc, p521_OV_V_pkc,
                     "1.3.9999.9.8.2", 41),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc_skc
    OQS_SIGALG_ENTRY(OV_Is_pkc_skc, OV_Is_pkc_skc, OV_Is_pkc_skc,
                     "1.3.9999.9.9.1", 42),
    OQS_SIGALG_ENTRY(p256_OV_Is_pkc_skc, p256_OV_Is_pkc_skc, p256_OV_Is_pkc_skc,
                     "1.3.9999.9.9.2", 43),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc_skc
    OQS_SIGALG_ENTRY(OV_Ip_pkc_skc, OV_Ip_pkc_skc, OV_Ip_pkc_skc,
                     "1.3.9999.9.10.1", 44),
    OQS_SIGALG_ENTRY(p256_OV_Ip_pkc_skc, p256_OV_Ip_pkc_skc, p256_OV_Ip_pkc_skc,
                     "1.3.9999.9.10.2", 45),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc_skc
    OQS_SIGALG_ENTRY(OV_III_pkc_skc, OV_III_pkc_skc, OV_III_pkc_skc,
                     "1.3.9999.9.11.1", 46),
    OQS_SIGALG_ENTRY(p384_OV_III_pkc_skc, p384_OV_III_pkc_skc,
                     p384_OV_III_pkc_skc, "1.3.9999.9.11.2", 47),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc_skc
    OQS_SIGALG_ENTRY(OV_V_pkc_skc, OV_V_pkc_skc, OV_V_pkc_skc,
                     "1.3.9999.9.12.1", 48),
    OQS_SIGALG_ENTRY(p521_OV_V_pkc_skc, p521_OV_V_pkc_skc, p521_OV_V_pkc_skc,
                     "1.3.9999.9.12.2", 49),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4
    OQS_SIGALG_ENTRY(snova2454, snova2454, snova2454, "1.3.9999.10.1.1", 50),
    OQS_SIGALG_ENTRY(p256_snova2454, p256_snova2454, p256_snova2454,
                     "1.3.9999.10.1.2", 51),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_SHAKE
    OQS_SIGALG_ENTRY(snova2454shake, snova2454shake, snova2454shake,
                     "1.3.9999.10.2.1", 52),
    OQS_SIGALG_ENTRY(p256_snova2454shake, p256_snova2454shake,
                     p256_snova2454shake, "1.3.9999.10.2.2", 53),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_esk
    OQS_SIGALG_ENTRY(snova2454esk, snova2454esk, snova2454esk,
                     "1.3.9999.10.3.1", 54),
    OQS_SIGALG_ENTRY(p256_snova2454esk, p256_snova2454esk, p256_snova2454esk,
                     "1.3.9999.10.3.2", 55),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_SHAKE_esk
    OQS_SIGALG_ENTRY(snova2454shakeesk, snova2454shakeesk, snova2454shakeesk,
                     "1.3.9999.10.4.1", 56),
    OQS_SIGALG_ENTRY(p256_snova2454shakeesk, p256_snova2454shakeesk,
                     p256_snova2454shakeesk, "1.3.9999.10.4.2", 57),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2
    OQS_SIGALG_ENTRY(snova37172, snova37172, snova37172, "1.3.9999.10.5.1", 58),
    OQS_SIGALG_ENTRY(p256_snova37172, p256_snova37172, p256_snova37172,
                     "1.3.9999.10.5.2", 59),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_SHAKE
    OQS_SIGALG_ENTRY(snova37172shake, snova37172shake, snova37172shake,
                     "1.3.9999.10.31.1", 60),
    OQS_SIGALG_ENTRY(p256_snova37172shake, p256_snova37172shake,
                     p256_snova37172shake, "1.3.9999.10.31.2", 61),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_esk
    OQS_SIGALG_ENTRY(snova37172esk, snova37172esk, snova37172esk,
                     "1.3.9999.10.32.1", 62),
    OQS_SIGALG_ENTRY(p256_snova37172esk, p256_snova37172esk, p256_snova37172esk,
                     "1.3.9999.10.32.2", 63),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_SHAKE_esk
    OQS_SIGALG_ENTRY(snova37172shakeesk, snova37172shakeesk, snova37172shakeesk,
                     "1.3.9999.10.33.1", 64),
    OQS_SIGALG_ENTRY(p256_snova37172shakeesk, p256_snova37172shakeesk,
                     p256_snova37172shakeesk, "1.3.9999.10.33.2", 65),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3
    OQS_SIGALG_ENTRY(snova2583, snova2583, snova2583, "1.3.9999.10.6.1", 66),
    OQS_SIGALG_ENTRY(p256_snova2583, p256_snova2583, p256_snova2583,
                     "1.3.9999.10.6.2", 67),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_SHAKE
    OQS_SIGALG_ENTRY(snova2583shake, snova2583shake, snova2583shake,
                     "1.3.9999.10.34.1", 68),
    OQS_SIGALG_ENTRY(p256_snova2583shake, p256_snova2583shake,
                     p256_snova2583shake, "1.3.9999.10.34.2", 69),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_esk
    OQS_SIGALG_ENTRY(snova2583esk, snova2583esk, snova2583esk,
                     "1.3.9999.10.35.1", 70),
    OQS_SIGALG_ENTRY(p256_snova2583esk, p256_snova2583esk, p256_snova2583esk,
                     "1.3.9999.10.35.2", 71),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_SHAKE_esk
    OQS_SIGALG_ENTRY(snova2583shakeesk, snova2583shakeesk, snova2583shakeesk,
                     "1.3.9999.10.36.1", 72),
    OQS_SIGALG_ENTRY(p256_snova2583shakeesk, p256_snova2583shakeesk,
                     p256_snova2583shakeesk, "1.3.9999.10.36.2", 73),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2
    OQS_SIGALG_ENTRY(snova56252, snova56252, snova56252, "1.3.9999.10.7.1", 74),
    OQS_SIGALG_ENTRY(p384_snova56252, p384_snova56252, p384_snova56252,
                     "1.3.9999.10.7.2", 75),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_SHAKE
    OQS_SIGALG_ENTRY(snova56252shake, snova56252shake, snova56252shake,
                     "1.3.9999.10.37.1", 76),
    OQS_SIGALG_ENTRY(p384_snova56252shake, p384_snova56252shake,
                     p384_snova56252shake, "1.3.9999.10.37.2", 77),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_esk
    OQS_SIGALG_ENTRY(snova56252esk, snova56252esk, snova56252esk,
                     "1.3.9999.10.38.1", 78),
    OQS_SIGALG_ENTRY(p384_snova56252esk, p384_snova56252esk, p384_snova56252esk,
                     "1.3.9999.10.38.2", 79),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_SHAKE_esk
    OQS_SIGALG_ENTRY(snova56252shakeesk, snova56252shakeesk, snova56252shakeesk,
                     "1.3.9999.10.39.1", 80),
    OQS_SIGALG_ENTRY(p384_snova56252shakeesk, p384_snova56252shakeesk,
                     p384_snova56252shakeesk, "1.3.9999.10.39.2", 81),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3
    OQS_SIGALG_ENTRY(snova49113, snova49113, snova49113, "1.3.9999.10.8.1", 82),
    OQS_SIGALG_ENTRY(p384_snova49113, p384_snova49113, p384_snova49113,
                     "1.3.9999.10.8.2", 83),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_SHAKE
    OQS_SIGALG_ENTRY(snova49113shake, snova49113shake, snova49113shake,
                     "1.3.9999.10.40.1", 84),
    OQS_SIGALG_ENTRY(p384_snova49113shake, p384_snova49113shake,
                     p384_snova49113shake, "1.3.9999.10.40.2", 85),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_esk
    OQS_SIGALG_ENTRY(snova49113esk, snova49113esk, snova49113esk,
                     "1.3.9999.10.41.1", 86),
    OQS_SIGALG_ENTRY(p384_snova49113esk, p384_snova49113esk, p384_snova49113esk,
                     "1.3.9999.10.41.2", 87),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_SHAKE_esk
    OQS_SIGALG_ENTRY(snova49113shakeesk, snova49113shakeesk, snova49113shakeesk,
                     "1.3.9999.10.42.1", 88),
    OQS_SIGALG_ENTRY(p384_snova49113shakeesk, p384_snova49113shakeesk,
                     p384_snova49113shakeesk, "1.3.9999.10.42.2", 89),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4
    OQS_SIGALG_ENTRY(snova3784, snova3784, snova3784, "1.3.9999.10.9.1", 90),
    OQS_SIGALG_ENTRY(p384_snova3784, p384_snova3784, p384_snova3784,
                     "1.3.9999.10.9.2", 91),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_SHAKE
    OQS_SIGALG_ENTRY(snova3784shake, snova3784shake, snova3784shake,
                     "1.3.9999.10.43.1", 92),
    OQS_SIGALG_ENTRY(p384_snova3784shake, p384_snova3784shake,
                     p384_snova3784shake, "1.3.9999.10.43.2", 93),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_esk
    OQS_SIGALG_ENTRY(snova3784esk, snova3784esk, snova3784esk,
                     "1.3.9999.10.44.1", 94),
    OQS_SIGALG_ENTRY(p384_snova3784esk, p384_snova3784esk, p384_snova3784esk,
                     "1.3.9999.10.44.2", 95),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_SHAKE_esk
    OQS_SIGALG_ENTRY(snova3784shakeesk, snova3784shakeesk, snova3784shakeesk,
                     "1.3.9999.10.45.1", 96),
    OQS_SIGALG_ENTRY(p384_snova3784shakeesk, p384_snova3784shakeesk,
                     p384_snova3784shakeesk, "1.3.9999.10.45.2", 97),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5
    OQS_SIGALG_ENTRY(snova2455, snova2455, snova2455, "1.3.9999.10.10.1", 98),
    OQS_SIGALG_ENTRY(p384_snova2455, p384_snova2455, p384_snova2455,
                     "1.3.9999.10.10.2", 99),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_SHAKE
    OQS_SIGALG_ENTRY(snova2455shake, snova2455shake, snova2455shake,
                     "1.3.9999.10.46.1", 100),
    OQS_SIGALG_ENTRY(p384_snova2455shake, p384_snova2455shake,
                     p384_snova2455shake, "1.3.9999.10.46.2", 101),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_esk
    OQS_SIGALG_ENTRY(snova2455esk, snova2455esk, snova2455esk,
                     "1.3.9999.10.47.1", 102),
    OQS_SIGALG_ENTRY(p384_snova2455esk, p384_snova2455esk, p384_snova2455esk,
                     "1.3.9999.10.47.2", 103),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_SHAKE_esk
    OQS_SIGALG_ENTRY(snova2455shakeesk, snova2455shakeesk, snova2455shakeesk,
                     "1.3.9999.10.48.1", 104),
    OQS_SIGALG_ENTRY(p384_snova2455shakeesk, p384_snova2455shakeesk,
                     p384_snova2455shakeesk, "1.3.9999.10.48.2", 105),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2
    OQS_SIGALG_ENTRY(snova75332, snova75332, snova75332, "1.3.9999.10.49.1",
                     106),
    OQS_SIGALG_ENTRY(p521_snova75332, p521_snova75332, p521_snova75332,
                     "1.3.9999.10.49.2", 107),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_SHAKE
    OQS_SIGALG_ENTRY(snova75332shake, snova75332shake, snova75332shake,
                     "1.3.9999.10.50.1", 108),
    OQS_SIGALG_ENTRY(p521_snova75332shake, p521_snova75332shake,
                     p521_snova75332shake, "1.3.9999.10.50.2", 109),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_esk
    OQS_SIGALG_ENTRY(snova75332esk, snova75332esk, snova75332esk,
                     "1.3.9999.10.51.1", 110),
    OQS_SIGALG_ENTRY(p521_snova75332esk, p521_snova75332esk, p521_snova75332esk,
                     "1.3.9999.10.51.2", 111),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_SHAKE_esk
    OQS_SIGALG_ENTRY(snova75332shakeesk, snova75332shakeesk, snova75332shakeesk,
                     "1.3.9999.10.52.1", 112),
    OQS_SIGALG_ENTRY(p521_snova75332shakeesk, p521_snova75332shakeesk,
                     p521_snova75332shakeesk, "1.3.9999.10.52.2", 113),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3
    OQS_SIGALG_ENTRY(snova66153, snova66153, snova66153, "1.3.9999.10.53.1",
                     114),
    OQS_SIGALG_ENTRY(p521_snova66153, p521_snova66153, p521_snova66153,
                     "1.3.9999.10.53.2", 115),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_SHAKE
    OQS_SIGALG_ENTRY(snova66153shake, snova66153shake, snova66153shake,
                     "1.3.9999.10.54.1", 116),
    OQS_SIGALG_ENTRY(p521_snova66153shake, p521_snova66153shake,
                     p521_snova66153shake, "1.3.9999.10.54.2", 117),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_esk
    OQS_SIGALG_ENTRY(snova66153esk, snova66153esk, snova66153esk,
                     "1.3.9999.10.55.1", 118),
    OQS_SIGALG_ENTRY(p521_snova66153esk, p521_snova66153esk, p521_snova66153esk,
                     "1.3.9999.10.55.2", 119),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_SHAKE_esk
    OQS_SIGALG_ENTRY(snova66153shakeesk, snova66153shakeesk, snova66153shakeesk,
                     "1.3.9999.10.56.1", 120),
    OQS_SIGALG_ENTRY(p521_snova66153shakeesk, p521_snova66153shakeesk,
                     p521_snova66153shakeesk, "1.3.9999.10.56.2", 121),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4
    OQS_SIGALG_ENTRY(snova60104, snova60104, snova60104, "1.3.9999.10.11.1",
                     122),
    OQS_SIGALG_ENTRY(p521_snova60104, p521_snova60104, p521_snova60104,
                     "1.3.9999.10.11.2", 123),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_SHAKE
    OQS_SIGALG_ENTRY(snova60104shake, snova60104shake, snova60104shake,
                     "1.3.9999.10.57.1", 124),
    OQS_SIGALG_ENTRY(p521_snova60104shake, p521_snova60104shake,
                     p521_snova60104shake, "1.3.9999.10.57.2", 125),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_esk
    OQS_SIGALG_ENTRY(snova60104esk, snova60104esk, snova60104esk,
                     "1.3.9999.10.58.1", 126),
    OQS_SIGALG_ENTRY(p521_snova60104esk, p521_snova60104esk, p521_snova60104esk,
                     "1.3.9999.10.58.2", 127),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_SHAKE_esk
    OQS_SIGALG_ENTRY(snova60104shakeesk, snova60104shakeesk, snova60104shakeesk,
                     "1.3.9999.10.59.1", 128),
    OQS_SIGALG_ENTRY(p521_snova60104shakeesk, p521_snova60104shakeesk,
                     p521_snova60104shakeesk, "1.3.9999.10.59.2", 129),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5
    OQS_SIGALG_ENTRY(snova2965, snova2965, snova2965, "1.3.9999.10.12.1", 130),
    OQS_SIGALG_ENTRY(p521_snova2965, p521_snova2965, p521_snova2965,
                     "1.3.9999.10.12.2", 131),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_SHAKE
    OQS_SIGALG_ENTRY(snova2965shake, snova2965shake, snova2965shake,
                     "1.3.9999.10.60.1", 132),
    OQS_SIGALG_ENTRY(p521_snova2965shake, p521_snova2965shake,
                     p521_snova2965shake, "1.3.9999.10.60.2", 133),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_esk
    OQS_SIGALG_ENTRY(snova2965esk, snova2965esk, snova2965esk,
                     "1.3.9999.10.61.1", 134),
    OQS_SIGALG_ENTRY(p521_snova2965esk, p521_snova2965esk, p521_snova2965esk,
                     "1.3.9999.10.61.2", 135),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_SHAKE_esk
    OQS_SIGALG_ENTRY(snova2965shakeesk, snova2965shakeesk, snova2965shakeesk,
                     "1.3.9999.10.62.1", 136),
    OQS_SIGALG_ENTRY(p521_snova2965shakeesk, p521_snova2965shakeesk,
                     p521_snova2965shakeesk, "1.3.9999.10.62.2", 137),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s
    OQS_SIGALG_ENTRY(slhdsasha2128s, slhdsasha2128s, slhdsasha2128s,
                     "2.16.840.1.101.3.4.3.20", 138),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f
    OQS_SIGALG_ENTRY(slhdsasha2128f, slhdsasha2128f, slhdsasha2128f,
                     "2.16.840.1.101.3.4.3.21", 139),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s
    OQS_SIGALG_ENTRY(slhdsasha2192s, slhdsasha2192s, slhdsasha2192s,
                     "2.16.840.1.101.3.4.3.22", 140),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f
    OQS_SIGALG_ENTRY(slhdsasha2192f, slhdsasha2192f, slhdsasha2192f,
                     "2.16.840.1.101.3.4.3.23", 141),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s
    OQS_SIGALG_ENTRY(slhdsasha2256s, slhdsasha2256s, slhdsasha2256s,
                     "2.16.840.1.101.3.4.3.24", 142),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f
    OQS_SIGALG_ENTRY(slhdsasha2256f, slhdsasha2256f, slhdsasha2256f,
                     "2.16.840.1.101.3.4.3.25", 143),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128s
    OQS_SIGALG_ENTRY(slhdsashake128s, slhdsashake128s, slhdsashake128s,
                     "2.16.840.1.101.3.4.3.26", 144),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128f
    OQS_SIGALG_ENTRY(slhdsashake128f, slhdsashake128f, slhdsashake128f,
                     "2.16.840.1.101.3.4.3.27", 145),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192s
    OQS_SIGALG_ENTRY(slhdsashake192s, slhdsashake192s, slhdsashake192s,
                     "2.16.840.1.101.3.4.3.28", 146),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192f
    OQS_SIGALG_ENTRY(slhdsashake192f, slhdsashake192f, slhdsashake192f,
                     "2.16.840.1.101.3.4.3.29", 147),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256s
    OQS_SIGALG_ENTRY(slhdsashake256s, slhdsashake256s, slhdsashake256s,
                     "2.16.840.1.101.3.4.3.30", 148),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256f
    OQS_SIGALG_ENTRY(slhdsashake256f, slhdsashake256f, slhdsashake256f,
                     "2.16.840.1.101.3.4.3.31", 149),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf2fastr5, mqom2cat1gf2fastr5, mqom2cat1gf2fastr5,
                     "1.3.9999.11.1.21", 150),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf2fastr5, p256_mqom2cat1gf2fastr5,
                     p256_mqom2cat1gf2fastr5, "1.3.9999.11.1.22", 151),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf2fastr3, mqom2cat1gf2fastr3, mqom2cat1gf2fastr3,
                     "1.3.9999.11.1.23", 152),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf2fastr3, p256_mqom2cat1gf2fastr3,
                     p256_mqom2cat1gf2fastr3, "1.3.9999.11.1.24", 153),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_short_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf2shortr5, mqom2cat1gf2shortr5,
                     mqom2cat1gf2shortr5, "1.3.9999.11.1.25", 154),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf2shortr5, p256_mqom2cat1gf2shortr5,
                     p256_mqom2cat1gf2shortr5, "1.3.9999.11.1.26", 155),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_short_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf2shortr3, mqom2cat1gf2shortr3,
                     mqom2cat1gf2shortr3, "1.3.9999.11.1.27", 156),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf2shortr3, p256_mqom2cat1gf2shortr3,
                     p256_mqom2cat1gf2shortr3, "1.3.9999.11.1.28", 157),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf16fastr5, mqom2cat1gf16fastr5,
                     mqom2cat1gf16fastr5, "1.3.9999.11.1.1", 158),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf16fastr5, p256_mqom2cat1gf16fastr5,
                     p256_mqom2cat1gf16fastr5, "1.3.9999.11.1.2", 159),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf16fastr3, mqom2cat1gf16fastr3,
                     mqom2cat1gf16fastr3, "1.3.9999.11.1.3", 160),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf16fastr3, p256_mqom2cat1gf16fastr3,
                     p256_mqom2cat1gf16fastr3, "1.3.9999.11.1.4", 161),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_short_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf16shortr5, mqom2cat1gf16shortr5,
                     mqom2cat1gf16shortr5, "1.3.9999.11.1.5", 162),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf16shortr5, p256_mqom2cat1gf16shortr5,
                     p256_mqom2cat1gf16shortr5, "1.3.9999.11.1.6", 163),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_short_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf16shortr3, mqom2cat1gf16shortr3,
                     mqom2cat1gf16shortr3, "1.3.9999.11.1.7", 164),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf16shortr3, p256_mqom2cat1gf16shortr3,
                     p256_mqom2cat1gf16shortr3, "1.3.9999.11.1.8", 165),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf256fastr5, mqom2cat1gf256fastr5,
                     mqom2cat1gf256fastr5, "1.3.9999.11.1.29", 166),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf256fastr5, p256_mqom2cat1gf256fastr5,
                     p256_mqom2cat1gf256fastr5, "1.3.9999.11.1.30", 167),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf256fastr3, mqom2cat1gf256fastr3,
                     mqom2cat1gf256fastr3, "1.3.9999.11.1.31", 168),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf256fastr3, p256_mqom2cat1gf256fastr3,
                     p256_mqom2cat1gf256fastr3, "1.3.9999.11.1.32", 169),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_short_r5
    OQS_SIGALG_ENTRY(mqom2cat1gf256shortr5, mqom2cat1gf256shortr5,
                     mqom2cat1gf256shortr5, "1.3.9999.11.1.33", 170),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf256shortr5, p256_mqom2cat1gf256shortr5,
                     p256_mqom2cat1gf256shortr5, "1.3.9999.11.1.34", 171),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_short_r3
    OQS_SIGALG_ENTRY(mqom2cat1gf256shortr3, mqom2cat1gf256shortr3,
                     mqom2cat1gf256shortr3, "1.3.9999.11.1.35", 172),
    OQS_SIGALG_ENTRY(p256_mqom2cat1gf256shortr3, p256_mqom2cat1gf256shortr3,
                     p256_mqom2cat1gf256shortr3, "1.3.9999.11.1.36", 173),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf2fastr5, mqom2cat3gf2fastr5, mqom2cat3gf2fastr5,
                     "1.3.9999.11.3.21", 174),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf2fastr5, p384_mqom2cat3gf2fastr5,
                     p384_mqom2cat3gf2fastr5, "1.3.9999.11.3.22", 175),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf2fastr3, mqom2cat3gf2fastr3, mqom2cat3gf2fastr3,
                     "1.3.9999.11.3.23", 176),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf2fastr3, p384_mqom2cat3gf2fastr3,
                     p384_mqom2cat3gf2fastr3, "1.3.9999.11.3.24", 177),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_short_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf2shortr5, mqom2cat3gf2shortr5,
                     mqom2cat3gf2shortr5, "1.3.9999.11.3.25", 178),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf2shortr5, p384_mqom2cat3gf2shortr5,
                     p384_mqom2cat3gf2shortr5, "1.3.9999.11.3.26", 179),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_short_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf2shortr3, mqom2cat3gf2shortr3,
                     mqom2cat3gf2shortr3, "1.3.9999.11.3.27", 180),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf2shortr3, p384_mqom2cat3gf2shortr3,
                     p384_mqom2cat3gf2shortr3, "1.3.9999.11.3.28", 181),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf16fastr5, mqom2cat3gf16fastr5,
                     mqom2cat3gf16fastr5, "1.3.9999.11.3.1", 182),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf16fastr5, p384_mqom2cat3gf16fastr5,
                     p384_mqom2cat3gf16fastr5, "1.3.9999.11.3.2", 183),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf16fastr3, mqom2cat3gf16fastr3,
                     mqom2cat3gf16fastr3, "1.3.9999.11.3.3", 184),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf16fastr3, p384_mqom2cat3gf16fastr3,
                     p384_mqom2cat3gf16fastr3, "1.3.9999.11.3.4", 185),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_short_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf16shortr5, mqom2cat3gf16shortr5,
                     mqom2cat3gf16shortr5, "1.3.9999.11.3.5", 186),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf16shortr5, p384_mqom2cat3gf16shortr5,
                     p384_mqom2cat3gf16shortr5, "1.3.9999.11.3.6", 187),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_short_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf16shortr3, mqom2cat3gf16shortr3,
                     mqom2cat3gf16shortr3, "1.3.9999.11.3.7", 188),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf16shortr3, p384_mqom2cat3gf16shortr3,
                     p384_mqom2cat3gf16shortr3, "1.3.9999.11.3.8", 189),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf256fastr5, mqom2cat3gf256fastr5,
                     mqom2cat3gf256fastr5, "1.3.9999.11.3.29", 190),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf256fastr5, p384_mqom2cat3gf256fastr5,
                     p384_mqom2cat3gf256fastr5, "1.3.9999.11.3.30", 191),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf256fastr3, mqom2cat3gf256fastr3,
                     mqom2cat3gf256fastr3, "1.3.9999.11.3.31", 192),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf256fastr3, p384_mqom2cat3gf256fastr3,
                     p384_mqom2cat3gf256fastr3, "1.3.9999.11.3.32", 193),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_short_r5
    OQS_SIGALG_ENTRY(mqom2cat3gf256shortr5, mqom2cat3gf256shortr5,
                     mqom2cat3gf256shortr5, "1.3.9999.11.3.33", 194),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf256shortr5, p384_mqom2cat3gf256shortr5,
                     p384_mqom2cat3gf256shortr5, "1.3.9999.11.3.34", 195),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_short_r3
    OQS_SIGALG_ENTRY(mqom2cat3gf256shortr3, mqom2cat3gf256shortr3,
                     mqom2cat3gf256shortr3, "1.3.9999.11.3.35", 196),
    OQS_SIGALG_ENTRY(p384_mqom2cat3gf256shortr3, p384_mqom2cat3gf256shortr3,
                     p384_mqom2cat3gf256shortr3, "1.3.9999.11.3.36", 197),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf2fastr5, mqom2cat5gf2fastr5, mqom2cat5gf2fastr5,
                     "1.3.9999.11.5.21", 198),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf2fastr5, p521_mqom2cat5gf2fastr5,
                     p521_mqom2cat5gf2fastr5, "1.3.9999.11.5.22", 199),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf2fastr3, mqom2cat5gf2fastr3, mqom2cat5gf2fastr3,
                     "1.3.9999.11.5.23", 200),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf2fastr3, p521_mqom2cat5gf2fastr3,
                     p521_mqom2cat5gf2fastr3, "1.3.9999.11.5.24", 201),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_short_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf2shortr5, mqom2cat5gf2shortr5,
                     mqom2cat5gf2shortr5, "1.3.9999.11.5.25", 202),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf2shortr5, p521_mqom2cat5gf2shortr5,
                     p521_mqom2cat5gf2shortr5, "1.3.9999.11.5.26", 203),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_short_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf2shortr3, mqom2cat5gf2shortr3,
                     mqom2cat5gf2shortr3, "1.3.9999.11.5.27", 204),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf2shortr3, p521_mqom2cat5gf2shortr3,
                     p521_mqom2cat5gf2shortr3, "1.3.9999.11.5.28", 205),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf16fastr5, mqom2cat5gf16fastr5,
                     mqom2cat5gf16fastr5, "1.3.9999.11.5.1", 206),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf16fastr5, p521_mqom2cat5gf16fastr5,
                     p521_mqom2cat5gf16fastr5, "1.3.9999.11.5.2", 207),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf16fastr3, mqom2cat5gf16fastr3,
                     mqom2cat5gf16fastr3, "1.3.9999.11.5.3", 208),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf16fastr3, p521_mqom2cat5gf16fastr3,
                     p521_mqom2cat5gf16fastr3, "1.3.9999.11.5.4", 209),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_short_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf16shortr5, mqom2cat5gf16shortr5,
                     mqom2cat5gf16shortr5, "1.3.9999.11.5.5", 210),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf16shortr5, p521_mqom2cat5gf16shortr5,
                     p521_mqom2cat5gf16shortr5, "1.3.9999.11.5.6", 211),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_short_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf16shortr3, mqom2cat5gf16shortr3,
                     mqom2cat5gf16shortr3, "1.3.9999.11.5.7", 212),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf16shortr3, p521_mqom2cat5gf16shortr3,
                     p521_mqom2cat5gf16shortr3, "1.3.9999.11.5.8", 213),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_fast_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf256fastr5, mqom2cat5gf256fastr5,
                     mqom2cat5gf256fastr5, "1.3.9999.11.5.29", 214),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf256fastr5, p521_mqom2cat5gf256fastr5,
                     p521_mqom2cat5gf256fastr5, "1.3.9999.11.5.30", 215),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_fast_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf256fastr3, mqom2cat5gf256fastr3,
                     mqom2cat5gf256fastr3, "1.3.9999.11.5.31", 216),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf256fastr3, p521_mqom2cat5gf256fastr3,
                     p521_mqom2cat5gf256fastr3, "1.3.9999.11.5.32", 217),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_short_r5
    OQS_SIGALG_ENTRY(mqom2cat5gf256shortr5, mqom2cat5gf256shortr5,
                     mqom2cat5gf256shortr5, "1.3.9999.11.5.33", 218),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf256shortr5, p521_mqom2cat5gf256shortr5,
                     p521_mqom2cat5gf256shortr5, "1.3.9999.11.5.34", 219),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_short_r3
    OQS_SIGALG_ENTRY(mqom2cat5gf256shortr3, mqom2cat5gf256shortr3,
                     mqom2cat5gf256shortr3, "1.3.9999.11.5.35", 220),
    OQS_SIGALG_ENTRY(p521_mqom2cat5gf256shortr3, p521_mqom2cat5gf256shortr3,
                     p521_mqom2cat5gf256shortr3, "1.3.9999.11.5.36", 221),
#endif
#ifdef OQS_ENABLE_SIG_faest_128s
    OQS_SIGALG_ENTRY(faest128s, faest128s, faest128s, "1.3.9999.16.1.1", 222),
#endif
#ifdef OQS_ENABLE_SIG_faest_128f
    OQS_SIGALG_ENTRY(faest128f, faest128f, faest128f, "1.3.9999.16.2.1", 223),
#endif
#ifdef OQS_ENABLE_SIG_faest_192s
    OQS_SIGALG_ENTRY(faest192s, faest192s, faest192s, "1.3.9999.16.3.1", 224),
#endif
#ifdef OQS_ENABLE_SIG_faest_192f
    OQS_SIGALG_ENTRY(faest192f, faest192f, faest192f, "1.3.9999.16.4.1", 225),
#endif
#ifdef OQS_ENABLE_SIG_faest_256s
    OQS_SIGALG_ENTRY(faest256s, faest256s, faest256s, "1.3.9999.16.5.1", 226),
#endif
#ifdef OQS_ENABLE_SIG_faest_256f
    OQS_SIGALG_ENTRY(faest256f, faest256f, faest256f, "1.3.9999.16.6.1", 227),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128s
    OQS_SIGALG_ENTRY(faestem128s, faestem128s, faestem128s, "1.3.9999.16.7.1",
                     228),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128f
    OQS_SIGALG_ENTRY(faestem128f, faestem128f, faestem128f, "1.3.9999.16.8.1",
                     229),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192s
    OQS_SIGALG_ENTRY(faestem192s, faestem192s, faestem192s, "1.3.9999.16.9.1",
                     230),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192f
    OQS_SIGALG_ENTRY(faestem192f, faestem192f, faestem192f, "1.3.9999.16.10.1",
                     231),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256s
    OQS_SIGALG_ENTRY(faestem256s, faestem256s, faestem256s, "1.3.9999.16.11.1",
                     232),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256f
    OQS_SIGALG_ENTRY(faestem256f, faestem256f, faestem256f, "1.3.9999.16.12.1",
                     233),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_short
    OQS_SIGALG_ENTRY(sdithcat1short, sdithcat1short, sdithcat1short,
                     "1.3.9999.17.1.1", 234),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_fast
    OQS_SIGALG_ENTRY(sdithcat1fast, sdithcat1fast, sdithcat1fast,
                     "1.3.9999.17.2.1", 235),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_short
    OQS_SIGALG_ENTRY(sdithcat3short, sdithcat3short, sdithcat3short,
                     "1.3.9999.17.3.1", 236),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_fast
    OQS_SIGALG_ENTRY(sdithcat3fast, sdithcat3fast, sdithcat3fast,
                     "1.3.9999.17.4.1", 237),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_short
    OQS_SIGALG_ENTRY(sdithcat5short, sdithcat5short, sdithcat5short,
                     "1.3.9999.17.5.1", 238),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_fast
    OQS_SIGALG_ENTRY(sdithcat5fast, sdithcat5fast, sdithcat5fast,
                     "1.3.9999.17.6.1", 239),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_aes
    OQS_SIGALG_ENTRY(qruov1q7l10v740m100aes, qruov1q7l10v740m100aes,
                     qruov1q7l10v740m100aes, "1.3.9999.18.1.1", 240),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_shake
    OQS_SIGALG_ENTRY(qruov1q7l10v740m100shake, qruov1q7l10v740m100shake,
                     qruov1q7l10v740m100shake, "1.3.9999.18.2.1", 241),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_aes
    OQS_SIGALG_ENTRY(qruov1q31l3v165m60aes, qruov1q31l3v165m60aes,
                     qruov1q31l3v165m60aes, "1.3.9999.18.3.1", 242),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_shake
    OQS_SIGALG_ENTRY(qruov1q31l3v165m60shake, qruov1q31l3v165m60shake,
                     qruov1q31l3v165m60shake, "1.3.9999.18.4.1", 243),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_aes
    OQS_SIGALG_ENTRY(qruov1q31l10v600m70aes, qruov1q31l10v600m70aes,
                     qruov1q31l10v600m70aes, "1.3.9999.18.5.1", 244),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_shake
    OQS_SIGALG_ENTRY(qruov1q31l10v600m70shake, qruov1q31l10v600m70shake,
                     qruov1q31l10v600m70shake, "1.3.9999.18.6.1", 245),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_aes
    OQS_SIGALG_ENTRY(qruov1q127l3v156m54aes, qruov1q127l3v156m54aes,
                     qruov1q127l3v156m54aes, "1.3.9999.18.7.1", 246),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_shake
    OQS_SIGALG_ENTRY(qruov1q127l3v156m54shake, qruov1q127l3v156m54shake,
                     qruov1q127l3v156m54shake, "1.3.9999.18.8.1", 247),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_aes
    OQS_SIGALG_ENTRY(qruov3q7l10v1100m140aes, qruov3q7l10v1100m140aes,
                     qruov3q7l10v1100m140aes, "1.3.9999.18.9.1", 248),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_shake
    OQS_SIGALG_ENTRY(qruov3q7l10v1100m140shake, qruov3q7l10v1100m140shake,
                     qruov3q7l10v1100m140shake, "1.3.9999.18.10.1", 249),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_aes
    OQS_SIGALG_ENTRY(qruov3q31l3v246m87aes, qruov3q31l3v246m87aes,
                     qruov3q31l3v246m87aes, "1.3.9999.18.11.1", 250),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_shake
    OQS_SIGALG_ENTRY(qruov3q31l3v246m87shake, qruov3q31l3v246m87shake,
                     qruov3q31l3v246m87shake, "1.3.9999.18.12.1", 251),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_aes
    OQS_SIGALG_ENTRY(qruov3q31l10v890m100aes, qruov3q31l10v890m100aes,
                     qruov3q31l10v890m100aes, "1.3.9999.18.13.1", 252),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_shake
    OQS_SIGALG_ENTRY(qruov3q31l10v890m100shake, qruov3q31l10v890m100shake,
                     qruov3q31l10v890m100shake, "1.3.9999.18.14.1", 253),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_aes
    OQS_SIGALG_ENTRY(qruov3q127l3v228m78aes, qruov3q127l3v228m78aes,
                     qruov3q127l3v228m78aes, "1.3.9999.18.15.1", 254),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_shake
    OQS_SIGALG_ENTRY(qruov3q127l3v228m78shake, qruov3q127l3v228m78shake,
                     qruov3q127l3v228m78shake, "1.3.9999.18.16.1", 255),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_aes
    OQS_SIGALG_ENTRY(qruov5q7l10v1490m190aes, qruov5q7l10v1490m190aes,
                     qruov5q7l10v1490m190aes, "1.3.9999.18.17.1", 256),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_shake
    OQS_SIGALG_ENTRY(qruov5q7l10v1490m190shake, qruov5q7l10v1490m190shake,
                     qruov5q7l10v1490m190shake, "1.3.9999.18.18.1", 257),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_aes
    OQS_SIGALG_ENTRY(qruov5q31l3v324m114aes, qruov5q31l3v324m114aes,
                     qruov5q31l3v324m114aes, "1.3.9999.18.19.1", 258),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_shake
    OQS_SIGALG_ENTRY(qruov5q31l3v324m114shake, qruov5q31l3v324m114shake,
                     qruov5q31l3v324m114shake, "1.3.9999.18.20.1", 259),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_aes
    OQS_SIGALG_ENTRY(qruov5q31l10v1120m120aes, qruov5q31l10v1120m120aes,
                     qruov5q31l10v1120m120aes, "1.3.9999.18.21.1", 260),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_shake
    OQS_SIGALG_ENTRY(qruov5q31l10v1120m120shake, qruov5q31l10v1120m120shake,
                     qruov5q31l10v1120m120shake, "1.3.9999.18.22.1", 261),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_aes
    OQS_SIGALG_ENTRY(qruov5q127l3v306m105aes, qruov5q127l3v306m105aes,
                     qruov5q127l3v306m105aes, "1.3.9999.18.23.1", 262),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_shake
    OQS_SIGALG_ENTRY(qruov5q127l3v306m105shake, qruov5q127l3v306m105shake,
                     qruov5q127l3v306m105shake, "1.3.9999.18.24.1", 263),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl1
    OQS_SIGALG_ENTRY(sqisignlvl1, sqisignlvl1, sqisignlvl1, "1.3.9999.19.1.1",
                     264),
    OQS_SIGALG_ENTRY(p256_sqisignlvl1, p256_sqisignlvl1, p256_sqisignlvl1,
                     "1.3.9999.19.1.2", 265),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl3
    OQS_SIGALG_ENTRY(sqisignlvl3, sqisignlvl3, sqisignlvl3, "1.3.9999.19.2.1",
                     266),
    OQS_SIGALG_ENTRY(p384_sqisignlvl3, p384_sqisignlvl3, p384_sqisignlvl3,
                     "1.3.9999.19.2.2", 267),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl5
    OQS_SIGALG_ENTRY(sqisignlvl5, sqisignlvl5, sqisignlvl5, "1.3.9999.19.3.1",
                     268),
    OQS_SIGALG_ENTRY(p521_sqisignlvl5, p521_sqisignlvl5, p521_sqisignlvl5,
                     "1.3.9999.19.3.2", 269),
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
