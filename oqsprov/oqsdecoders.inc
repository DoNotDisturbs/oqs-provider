// SPDX-License-Identifier: Apache-2.0 AND MIT

/*
 * OQS OpenSSL 3 provider decoders
 *
 * Code strongly inspired by OpenSSL default provider.
 *
 */

#ifndef DECODER_PROVIDER
#error Macro DECODER_PROVIDER undefined
#endif

#define DECODER_STRUCTURE_type_specific_keypair "type-specific"
#define DECODER_STRUCTURE_type_specific_params "type-specific"
#define DECODER_STRUCTURE_type_specific "type-specific"
#define DECODER_STRUCTURE_type_specific_no_pub "type-specific"
#define DECODER_STRUCTURE_PKCS8 "pkcs8"
#define DECODER_STRUCTURE_SubjectPublicKeyInfo "SubjectPublicKeyInfo"
#define DECODER_STRUCTURE_PrivateKeyInfo "PrivateKeyInfo"

/* Arguments are prefixed with '_' to avoid build breaks on certain platforms */
#define DECODER(_name, _input, _output)                                        \
    {_name, "provider=" DECODER_PROVIDER ",input=" #_input,                    \
     (oqs_##_input##_to_##_output##_decoder_functions)}
#define DECODER_w_structure(_name, _input, _structure, _output)                \
    {_name,                                                                    \
     "provider=" DECODER_PROVIDER ",input=" #_input                            \
     ",structure=" DECODER_STRUCTURE_##_structure,                             \
     (oqs_##_structure##_##_input##_to_##_output##_decoder_functions)}

///// OQS_TEMPLATE_FRAGMENT_MAKE_START
#ifdef OQS_KEM_ENCODERS

#ifdef OQS_ENABLE_KEM_efrodokem_640_aes
DECODER_w_structure("efrodo640aes", der, PrivateKeyInfo, efrodo640aes),
    DECODER_w_structure("efrodo640aes", der, SubjectPublicKeyInfo,
                        efrodo640aes),
    DECODER_w_structure("p256_efrodo640aes", der, PrivateKeyInfo,
                        p256_efrodo640aes),
    DECODER_w_structure("p256_efrodo640aes", der, SubjectPublicKeyInfo,
                        p256_efrodo640aes),
    DECODER_w_structure("x25519_efrodo640aes", der, PrivateKeyInfo,
                        x25519_efrodo640aes),
    DECODER_w_structure("x25519_efrodo640aes", der, SubjectPublicKeyInfo,
                        x25519_efrodo640aes),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_640_shake
    DECODER_w_structure("efrodo640shake", der, PrivateKeyInfo, efrodo640shake),
    DECODER_w_structure("efrodo640shake", der, SubjectPublicKeyInfo,
                        efrodo640shake),
    DECODER_w_structure("p256_efrodo640shake", der, PrivateKeyInfo,
                        p256_efrodo640shake),
    DECODER_w_structure("p256_efrodo640shake", der, SubjectPublicKeyInfo,
                        p256_efrodo640shake),
    DECODER_w_structure("x25519_efrodo640shake", der, PrivateKeyInfo,
                        x25519_efrodo640shake),
    DECODER_w_structure("x25519_efrodo640shake", der, SubjectPublicKeyInfo,
                        x25519_efrodo640shake),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_aes
    DECODER_w_structure("efrodo976aes", der, PrivateKeyInfo, efrodo976aes),
    DECODER_w_structure("efrodo976aes", der, SubjectPublicKeyInfo,
                        efrodo976aes),
    DECODER_w_structure("p384_efrodo976aes", der, PrivateKeyInfo,
                        p384_efrodo976aes),
    DECODER_w_structure("p384_efrodo976aes", der, SubjectPublicKeyInfo,
                        p384_efrodo976aes),
    DECODER_w_structure("x448_efrodo976aes", der, PrivateKeyInfo,
                        x448_efrodo976aes),
    DECODER_w_structure("x448_efrodo976aes", der, SubjectPublicKeyInfo,
                        x448_efrodo976aes),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_976_shake
    DECODER_w_structure("efrodo976shake", der, PrivateKeyInfo, efrodo976shake),
    DECODER_w_structure("efrodo976shake", der, SubjectPublicKeyInfo,
                        efrodo976shake),
    DECODER_w_structure("p384_efrodo976shake", der, PrivateKeyInfo,
                        p384_efrodo976shake),
    DECODER_w_structure("p384_efrodo976shake", der, SubjectPublicKeyInfo,
                        p384_efrodo976shake),
    DECODER_w_structure("x448_efrodo976shake", der, PrivateKeyInfo,
                        x448_efrodo976shake),
    DECODER_w_structure("x448_efrodo976shake", der, SubjectPublicKeyInfo,
                        x448_efrodo976shake),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_aes
    DECODER_w_structure("efrodo1344aes", der, PrivateKeyInfo, efrodo1344aes),
    DECODER_w_structure("efrodo1344aes", der, SubjectPublicKeyInfo,
                        efrodo1344aes),
    DECODER_w_structure("p521_efrodo1344aes", der, PrivateKeyInfo,
                        p521_efrodo1344aes),
    DECODER_w_structure("p521_efrodo1344aes", der, SubjectPublicKeyInfo,
                        p521_efrodo1344aes),
#endif
#ifdef OQS_ENABLE_KEM_efrodokem_1344_shake
    DECODER_w_structure("efrodo1344shake", der, PrivateKeyInfo,
                        efrodo1344shake),
    DECODER_w_structure("efrodo1344shake", der, SubjectPublicKeyInfo,
                        efrodo1344shake),
    DECODER_w_structure("p521_efrodo1344shake", der, PrivateKeyInfo,
                        p521_efrodo1344shake),
    DECODER_w_structure("p521_efrodo1344shake", der, SubjectPublicKeyInfo,
                        p521_efrodo1344shake),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_aes
    DECODER_w_structure("frodo640aes", der, PrivateKeyInfo, frodo640aes),
    DECODER_w_structure("frodo640aes", der, SubjectPublicKeyInfo, frodo640aes),
    DECODER_w_structure("p256_frodo640aes", der, PrivateKeyInfo,
                        p256_frodo640aes),
    DECODER_w_structure("p256_frodo640aes", der, SubjectPublicKeyInfo,
                        p256_frodo640aes),
    DECODER_w_structure("x25519_frodo640aes", der, PrivateKeyInfo,
                        x25519_frodo640aes),
    DECODER_w_structure("x25519_frodo640aes", der, SubjectPublicKeyInfo,
                        x25519_frodo640aes),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_640_shake
    DECODER_w_structure("frodo640shake", der, PrivateKeyInfo, frodo640shake),
    DECODER_w_structure("frodo640shake", der, SubjectPublicKeyInfo,
                        frodo640shake),
    DECODER_w_structure("p256_frodo640shake", der, PrivateKeyInfo,
                        p256_frodo640shake),
    DECODER_w_structure("p256_frodo640shake", der, SubjectPublicKeyInfo,
                        p256_frodo640shake),
    DECODER_w_structure("x25519_frodo640shake", der, PrivateKeyInfo,
                        x25519_frodo640shake),
    DECODER_w_structure("x25519_frodo640shake", der, SubjectPublicKeyInfo,
                        x25519_frodo640shake),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_aes
    DECODER_w_structure("frodo976aes", der, PrivateKeyInfo, frodo976aes),
    DECODER_w_structure("frodo976aes", der, SubjectPublicKeyInfo, frodo976aes),
    DECODER_w_structure("p384_frodo976aes", der, PrivateKeyInfo,
                        p384_frodo976aes),
    DECODER_w_structure("p384_frodo976aes", der, SubjectPublicKeyInfo,
                        p384_frodo976aes),
    DECODER_w_structure("x448_frodo976aes", der, PrivateKeyInfo,
                        x448_frodo976aes),
    DECODER_w_structure("x448_frodo976aes", der, SubjectPublicKeyInfo,
                        x448_frodo976aes),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_976_shake
    DECODER_w_structure("frodo976shake", der, PrivateKeyInfo, frodo976shake),
    DECODER_w_structure("frodo976shake", der, SubjectPublicKeyInfo,
                        frodo976shake),
    DECODER_w_structure("p384_frodo976shake", der, PrivateKeyInfo,
                        p384_frodo976shake),
    DECODER_w_structure("p384_frodo976shake", der, SubjectPublicKeyInfo,
                        p384_frodo976shake),
    DECODER_w_structure("x448_frodo976shake", der, PrivateKeyInfo,
                        x448_frodo976shake),
    DECODER_w_structure("x448_frodo976shake", der, SubjectPublicKeyInfo,
                        x448_frodo976shake),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_aes
    DECODER_w_structure("frodo1344aes", der, PrivateKeyInfo, frodo1344aes),
    DECODER_w_structure("frodo1344aes", der, SubjectPublicKeyInfo,
                        frodo1344aes),
    DECODER_w_structure("p521_frodo1344aes", der, PrivateKeyInfo,
                        p521_frodo1344aes),
    DECODER_w_structure("p521_frodo1344aes", der, SubjectPublicKeyInfo,
                        p521_frodo1344aes),
#endif
#ifdef OQS_ENABLE_KEM_frodokem_1344_shake
    DECODER_w_structure("frodo1344shake", der, PrivateKeyInfo, frodo1344shake),
    DECODER_w_structure("frodo1344shake", der, SubjectPublicKeyInfo,
                        frodo1344shake),
    DECODER_w_structure("p521_frodo1344shake", der, PrivateKeyInfo,
                        p521_frodo1344shake),
    DECODER_w_structure("p521_frodo1344shake", der, SubjectPublicKeyInfo,
                        p521_frodo1344shake),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_512
    DECODER_w_structure("mlkem512", der, PrivateKeyInfo, mlkem512),
    DECODER_w_structure("mlkem512", der, SubjectPublicKeyInfo, mlkem512),
    DECODER_w_structure("SecP256r1MLKEM512", der, PrivateKeyInfo,
                        SecP256r1MLKEM512),
    DECODER_w_structure("SecP256r1MLKEM512", der, SubjectPublicKeyInfo,
                        SecP256r1MLKEM512),
    DECODER_w_structure("x25519_mlkem512", der, PrivateKeyInfo,
                        x25519_mlkem512),
    DECODER_w_structure("x25519_mlkem512", der, SubjectPublicKeyInfo,
                        x25519_mlkem512),
    DECODER_w_structure("bp256_mlkem512", der, PrivateKeyInfo, bp256_mlkem512),
    DECODER_w_structure("bp256_mlkem512", der, SubjectPublicKeyInfo,
                        bp256_mlkem512),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_768
    DECODER_w_structure("mlkem768", der, PrivateKeyInfo, mlkem768),
    DECODER_w_structure("mlkem768", der, SubjectPublicKeyInfo, mlkem768),
    DECODER_w_structure("p384_mlkem768", der, PrivateKeyInfo, p384_mlkem768),
    DECODER_w_structure("p384_mlkem768", der, SubjectPublicKeyInfo,
                        p384_mlkem768),
    DECODER_w_structure("x448_mlkem768", der, PrivateKeyInfo, x448_mlkem768),
    DECODER_w_structure("x448_mlkem768", der, SubjectPublicKeyInfo,
                        x448_mlkem768),
    DECODER_w_structure("bp384_mlkem768", der, PrivateKeyInfo, bp384_mlkem768),
    DECODER_w_structure("bp384_mlkem768", der, SubjectPublicKeyInfo,
                        bp384_mlkem768),
    DECODER_w_structure("X25519MLKEM768", der, PrivateKeyInfo, X25519MLKEM768),
    DECODER_w_structure("X25519MLKEM768", der, SubjectPublicKeyInfo,
                        X25519MLKEM768),
    DECODER_w_structure("SecP256r1MLKEM768", der, PrivateKeyInfo,
                        SecP256r1MLKEM768),
    DECODER_w_structure("SecP256r1MLKEM768", der, SubjectPublicKeyInfo,
                        SecP256r1MLKEM768),
#endif
#ifdef OQS_ENABLE_KEM_ml_kem_1024
    DECODER_w_structure("mlkem1024", der, PrivateKeyInfo, mlkem1024),
    DECODER_w_structure("mlkem1024", der, SubjectPublicKeyInfo, mlkem1024),
    DECODER_w_structure("p521_mlkem1024", der, PrivateKeyInfo, p521_mlkem1024),
    DECODER_w_structure("p521_mlkem1024", der, SubjectPublicKeyInfo,
                        p521_mlkem1024),
    DECODER_w_structure("SecP384r1MLKEM1024", der, PrivateKeyInfo,
                        SecP384r1MLKEM1024),
    DECODER_w_structure("SecP384r1MLKEM1024", der, SubjectPublicKeyInfo,
                        SecP384r1MLKEM1024),
    DECODER_w_structure("bp512_mlkem1024", der, PrivateKeyInfo,
                        bp512_mlkem1024),
    DECODER_w_structure("bp512_mlkem1024", der, SubjectPublicKeyInfo,
                        bp512_mlkem1024),
#endif
#ifdef OQS_ENABLE_KEM_bike_l1
    DECODER_w_structure("bikel1", der, PrivateKeyInfo, bikel1),
    DECODER_w_structure("bikel1", der, SubjectPublicKeyInfo, bikel1),
    DECODER_w_structure("p256_bikel1", der, PrivateKeyInfo, p256_bikel1),
    DECODER_w_structure("p256_bikel1", der, SubjectPublicKeyInfo, p256_bikel1),
    DECODER_w_structure("x25519_bikel1", der, PrivateKeyInfo, x25519_bikel1),
    DECODER_w_structure("x25519_bikel1", der, SubjectPublicKeyInfo,
                        x25519_bikel1),
#endif
#ifdef OQS_ENABLE_KEM_bike_l3
    DECODER_w_structure("bikel3", der, PrivateKeyInfo, bikel3),
    DECODER_w_structure("bikel3", der, SubjectPublicKeyInfo, bikel3),
    DECODER_w_structure("p384_bikel3", der, PrivateKeyInfo, p384_bikel3),
    DECODER_w_structure("p384_bikel3", der, SubjectPublicKeyInfo, p384_bikel3),
    DECODER_w_structure("x448_bikel3", der, PrivateKeyInfo, x448_bikel3),
    DECODER_w_structure("x448_bikel3", der, SubjectPublicKeyInfo, x448_bikel3),
#endif
#ifdef OQS_ENABLE_KEM_bike_l5
    DECODER_w_structure("bikel5", der, PrivateKeyInfo, bikel5),
    DECODER_w_structure("bikel5", der, SubjectPublicKeyInfo, bikel5),
    DECODER_w_structure("p521_bikel5", der, PrivateKeyInfo, p521_bikel5),
    DECODER_w_structure("p521_bikel5", der, SubjectPublicKeyInfo, p521_bikel5),
#endif
#ifdef OQS_ENABLE_KEM_hqc_1
    DECODER_w_structure("hqc1", der, PrivateKeyInfo, hqc1),
    DECODER_w_structure("hqc1", der, SubjectPublicKeyInfo, hqc1),
    DECODER_w_structure("p256_hqc1", der, PrivateKeyInfo, p256_hqc1),
    DECODER_w_structure("p256_hqc1", der, SubjectPublicKeyInfo, p256_hqc1),
    DECODER_w_structure("x25519_hqc1", der, PrivateKeyInfo, x25519_hqc1),
    DECODER_w_structure("x25519_hqc1", der, SubjectPublicKeyInfo, x25519_hqc1),
#endif
#ifdef OQS_ENABLE_KEM_hqc_3
    DECODER_w_structure("hqc3", der, PrivateKeyInfo, hqc3),
    DECODER_w_structure("hqc3", der, SubjectPublicKeyInfo, hqc3),
    DECODER_w_structure("p384_hqc3", der, PrivateKeyInfo, p384_hqc3),
    DECODER_w_structure("p384_hqc3", der, SubjectPublicKeyInfo, p384_hqc3),
    DECODER_w_structure("x448_hqc3", der, PrivateKeyInfo, x448_hqc3),
    DECODER_w_structure("x448_hqc3", der, SubjectPublicKeyInfo, x448_hqc3),
#endif
#ifdef OQS_ENABLE_KEM_hqc_5
    DECODER_w_structure("hqc5", der, PrivateKeyInfo, hqc5),
    DECODER_w_structure("hqc5", der, SubjectPublicKeyInfo, hqc5),
    DECODER_w_structure("p521_hqc5", der, PrivateKeyInfo, p521_hqc5),
    DECODER_w_structure("p521_hqc5", der, SubjectPublicKeyInfo, p521_hqc5),
#endif

#endif /* OQS_KEM_ENCODERS */

#ifdef OQS_ENABLE_SIG_ml_dsa_44
    DECODER_w_structure("mldsa44", der, PrivateKeyInfo, mldsa44),
    DECODER_w_structure("mldsa44", der, SubjectPublicKeyInfo, mldsa44),
    DECODER_w_structure("p256_mldsa44", der, PrivateKeyInfo, p256_mldsa44),
    DECODER_w_structure("p256_mldsa44", der, SubjectPublicKeyInfo,
                        p256_mldsa44),
    DECODER_w_structure("rsa3072_mldsa44", der, PrivateKeyInfo,
                        rsa3072_mldsa44),
    DECODER_w_structure("rsa3072_mldsa44", der, SubjectPublicKeyInfo,
                        rsa3072_mldsa44),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_65
    DECODER_w_structure("mldsa65", der, PrivateKeyInfo, mldsa65),
    DECODER_w_structure("mldsa65", der, SubjectPublicKeyInfo, mldsa65),
    DECODER_w_structure("p384_mldsa65", der, PrivateKeyInfo, p384_mldsa65),
    DECODER_w_structure("p384_mldsa65", der, SubjectPublicKeyInfo,
                        p384_mldsa65),
#endif
#ifdef OQS_ENABLE_SIG_ml_dsa_87
    DECODER_w_structure("mldsa87", der, PrivateKeyInfo, mldsa87),
    DECODER_w_structure("mldsa87", der, SubjectPublicKeyInfo, mldsa87),
    DECODER_w_structure("p521_mldsa87", der, PrivateKeyInfo, p521_mldsa87),
    DECODER_w_structure("p521_mldsa87", der, SubjectPublicKeyInfo,
                        p521_mldsa87),
#endif
#ifdef OQS_ENABLE_SIG_falcon_512
    DECODER_w_structure("falcon512", der, PrivateKeyInfo, falcon512),
    DECODER_w_structure("falcon512", der, SubjectPublicKeyInfo, falcon512),
    DECODER_w_structure("p256_falcon512", der, PrivateKeyInfo, p256_falcon512),
    DECODER_w_structure("p256_falcon512", der, SubjectPublicKeyInfo,
                        p256_falcon512),
    DECODER_w_structure("rsa3072_falcon512", der, PrivateKeyInfo,
                        rsa3072_falcon512),
    DECODER_w_structure("rsa3072_falcon512", der, SubjectPublicKeyInfo,
                        rsa3072_falcon512),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_512
    DECODER_w_structure("falconpadded512", der, PrivateKeyInfo,
                        falconpadded512),
    DECODER_w_structure("falconpadded512", der, SubjectPublicKeyInfo,
                        falconpadded512),
    DECODER_w_structure("p256_falconpadded512", der, PrivateKeyInfo,
                        p256_falconpadded512),
    DECODER_w_structure("p256_falconpadded512", der, SubjectPublicKeyInfo,
                        p256_falconpadded512),
    DECODER_w_structure("rsa3072_falconpadded512", der, PrivateKeyInfo,
                        rsa3072_falconpadded512),
    DECODER_w_structure("rsa3072_falconpadded512", der, SubjectPublicKeyInfo,
                        rsa3072_falconpadded512),
#endif
#ifdef OQS_ENABLE_SIG_falcon_1024
    DECODER_w_structure("falcon1024", der, PrivateKeyInfo, falcon1024),
    DECODER_w_structure("falcon1024", der, SubjectPublicKeyInfo, falcon1024),
    DECODER_w_structure("p521_falcon1024", der, PrivateKeyInfo,
                        p521_falcon1024),
    DECODER_w_structure("p521_falcon1024", der, SubjectPublicKeyInfo,
                        p521_falcon1024),
#endif
#ifdef OQS_ENABLE_SIG_falcon_padded_1024
    DECODER_w_structure("falconpadded1024", der, PrivateKeyInfo,
                        falconpadded1024),
    DECODER_w_structure("falconpadded1024", der, SubjectPublicKeyInfo,
                        falconpadded1024),
    DECODER_w_structure("p521_falconpadded1024", der, PrivateKeyInfo,
                        p521_falconpadded1024),
    DECODER_w_structure("p521_falconpadded1024", der, SubjectPublicKeyInfo,
                        p521_falconpadded1024),
#endif
#ifdef OQS_ENABLE_SIG_mayo_1
    DECODER_w_structure("mayo1", der, PrivateKeyInfo, mayo1),
    DECODER_w_structure("mayo1", der, SubjectPublicKeyInfo, mayo1),
    DECODER_w_structure("p256_mayo1", der, PrivateKeyInfo, p256_mayo1),
    DECODER_w_structure("p256_mayo1", der, SubjectPublicKeyInfo, p256_mayo1),
#endif
#ifdef OQS_ENABLE_SIG_mayo_2
    DECODER_w_structure("mayo2", der, PrivateKeyInfo, mayo2),
    DECODER_w_structure("mayo2", der, SubjectPublicKeyInfo, mayo2),
    DECODER_w_structure("p256_mayo2", der, PrivateKeyInfo, p256_mayo2),
    DECODER_w_structure("p256_mayo2", der, SubjectPublicKeyInfo, p256_mayo2),
#endif
#ifdef OQS_ENABLE_SIG_mayo_3
    DECODER_w_structure("mayo3", der, PrivateKeyInfo, mayo3),
    DECODER_w_structure("mayo3", der, SubjectPublicKeyInfo, mayo3),
    DECODER_w_structure("p384_mayo3", der, PrivateKeyInfo, p384_mayo3),
    DECODER_w_structure("p384_mayo3", der, SubjectPublicKeyInfo, p384_mayo3),
#endif
#ifdef OQS_ENABLE_SIG_mayo_5
    DECODER_w_structure("mayo5", der, PrivateKeyInfo, mayo5),
    DECODER_w_structure("mayo5", der, SubjectPublicKeyInfo, mayo5),
    DECODER_w_structure("p521_mayo5", der, PrivateKeyInfo, p521_mayo5),
    DECODER_w_structure("p521_mayo5", der, SubjectPublicKeyInfo, p521_mayo5),
#endif
#ifdef OQS_ENABLE_SIG_cross_rsdp_128_balanced
    DECODER_w_structure("CROSSrsdp128balanced", der, PrivateKeyInfo,
                        CROSSrsdp128balanced),
    DECODER_w_structure("CROSSrsdp128balanced", der, SubjectPublicKeyInfo,
                        CROSSrsdp128balanced),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is
    DECODER_w_structure("OV_Is", der, PrivateKeyInfo, OV_Is),
    DECODER_w_structure("OV_Is", der, SubjectPublicKeyInfo, OV_Is),
    DECODER_w_structure("p256_OV_Is", der, PrivateKeyInfo, p256_OV_Is),
    DECODER_w_structure("p256_OV_Is", der, SubjectPublicKeyInfo, p256_OV_Is),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip
    DECODER_w_structure("OV_Ip", der, PrivateKeyInfo, OV_Ip),
    DECODER_w_structure("OV_Ip", der, SubjectPublicKeyInfo, OV_Ip),
    DECODER_w_structure("p256_OV_Ip", der, PrivateKeyInfo, p256_OV_Ip),
    DECODER_w_structure("p256_OV_Ip", der, SubjectPublicKeyInfo, p256_OV_Ip),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III
    DECODER_w_structure("OV_III", der, PrivateKeyInfo, OV_III),
    DECODER_w_structure("OV_III", der, SubjectPublicKeyInfo, OV_III),
    DECODER_w_structure("p384_OV_III", der, PrivateKeyInfo, p384_OV_III),
    DECODER_w_structure("p384_OV_III", der, SubjectPublicKeyInfo, p384_OV_III),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V
    DECODER_w_structure("OV_V", der, PrivateKeyInfo, OV_V),
    DECODER_w_structure("OV_V", der, SubjectPublicKeyInfo, OV_V),
    DECODER_w_structure("p521_OV_V", der, PrivateKeyInfo, p521_OV_V),
    DECODER_w_structure("p521_OV_V", der, SubjectPublicKeyInfo, p521_OV_V),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc
    DECODER_w_structure("OV_Is_pkc", der, PrivateKeyInfo, OV_Is_pkc),
    DECODER_w_structure("OV_Is_pkc", der, SubjectPublicKeyInfo, OV_Is_pkc),
    DECODER_w_structure("p256_OV_Is_pkc", der, PrivateKeyInfo, p256_OV_Is_pkc),
    DECODER_w_structure("p256_OV_Is_pkc", der, SubjectPublicKeyInfo,
                        p256_OV_Is_pkc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc
    DECODER_w_structure("OV_Ip_pkc", der, PrivateKeyInfo, OV_Ip_pkc),
    DECODER_w_structure("OV_Ip_pkc", der, SubjectPublicKeyInfo, OV_Ip_pkc),
    DECODER_w_structure("p256_OV_Ip_pkc", der, PrivateKeyInfo, p256_OV_Ip_pkc),
    DECODER_w_structure("p256_OV_Ip_pkc", der, SubjectPublicKeyInfo,
                        p256_OV_Ip_pkc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc
    DECODER_w_structure("OV_III_pkc", der, PrivateKeyInfo, OV_III_pkc),
    DECODER_w_structure("OV_III_pkc", der, SubjectPublicKeyInfo, OV_III_pkc),
    DECODER_w_structure("p384_OV_III_pkc", der, PrivateKeyInfo,
                        p384_OV_III_pkc),
    DECODER_w_structure("p384_OV_III_pkc", der, SubjectPublicKeyInfo,
                        p384_OV_III_pkc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc
    DECODER_w_structure("OV_V_pkc", der, PrivateKeyInfo, OV_V_pkc),
    DECODER_w_structure("OV_V_pkc", der, SubjectPublicKeyInfo, OV_V_pkc),
    DECODER_w_structure("p521_OV_V_pkc", der, PrivateKeyInfo, p521_OV_V_pkc),
    DECODER_w_structure("p521_OV_V_pkc", der, SubjectPublicKeyInfo,
                        p521_OV_V_pkc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Is_pkc_skc
    DECODER_w_structure("OV_Is_pkc_skc", der, PrivateKeyInfo, OV_Is_pkc_skc),
    DECODER_w_structure("OV_Is_pkc_skc", der, SubjectPublicKeyInfo,
                        OV_Is_pkc_skc),
    DECODER_w_structure("p256_OV_Is_pkc_skc", der, PrivateKeyInfo,
                        p256_OV_Is_pkc_skc),
    DECODER_w_structure("p256_OV_Is_pkc_skc", der, SubjectPublicKeyInfo,
                        p256_OV_Is_pkc_skc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_Ip_pkc_skc
    DECODER_w_structure("OV_Ip_pkc_skc", der, PrivateKeyInfo, OV_Ip_pkc_skc),
    DECODER_w_structure("OV_Ip_pkc_skc", der, SubjectPublicKeyInfo,
                        OV_Ip_pkc_skc),
    DECODER_w_structure("p256_OV_Ip_pkc_skc", der, PrivateKeyInfo,
                        p256_OV_Ip_pkc_skc),
    DECODER_w_structure("p256_OV_Ip_pkc_skc", der, SubjectPublicKeyInfo,
                        p256_OV_Ip_pkc_skc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_III_pkc_skc
    DECODER_w_structure("OV_III_pkc_skc", der, PrivateKeyInfo, OV_III_pkc_skc),
    DECODER_w_structure("OV_III_pkc_skc", der, SubjectPublicKeyInfo,
                        OV_III_pkc_skc),
    DECODER_w_structure("p384_OV_III_pkc_skc", der, PrivateKeyInfo,
                        p384_OV_III_pkc_skc),
    DECODER_w_structure("p384_OV_III_pkc_skc", der, SubjectPublicKeyInfo,
                        p384_OV_III_pkc_skc),
#endif
#ifdef OQS_ENABLE_SIG_uov_ov_V_pkc_skc
    DECODER_w_structure("OV_V_pkc_skc", der, PrivateKeyInfo, OV_V_pkc_skc),
    DECODER_w_structure("OV_V_pkc_skc", der, SubjectPublicKeyInfo,
                        OV_V_pkc_skc),
    DECODER_w_structure("p521_OV_V_pkc_skc", der, PrivateKeyInfo,
                        p521_OV_V_pkc_skc),
    DECODER_w_structure("p521_OV_V_pkc_skc", der, SubjectPublicKeyInfo,
                        p521_OV_V_pkc_skc),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4
    DECODER_w_structure("snova2454", der, PrivateKeyInfo, snova2454),
    DECODER_w_structure("snova2454", der, SubjectPublicKeyInfo, snova2454),
    DECODER_w_structure("p256_snova2454", der, PrivateKeyInfo, p256_snova2454),
    DECODER_w_structure("p256_snova2454", der, SubjectPublicKeyInfo,
                        p256_snova2454),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_SHAKE
    DECODER_w_structure("snova2454shake", der, PrivateKeyInfo, snova2454shake),
    DECODER_w_structure("snova2454shake", der, SubjectPublicKeyInfo,
                        snova2454shake),
    DECODER_w_structure("p256_snova2454shake", der, PrivateKeyInfo,
                        p256_snova2454shake),
    DECODER_w_structure("p256_snova2454shake", der, SubjectPublicKeyInfo,
                        p256_snova2454shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_esk
    DECODER_w_structure("snova2454esk", der, PrivateKeyInfo, snova2454esk),
    DECODER_w_structure("snova2454esk", der, SubjectPublicKeyInfo,
                        snova2454esk),
    DECODER_w_structure("p256_snova2454esk", der, PrivateKeyInfo,
                        p256_snova2454esk),
    DECODER_w_structure("p256_snova2454esk", der, SubjectPublicKeyInfo,
                        p256_snova2454esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_4_SHAKE_esk
    DECODER_w_structure("snova2454shakeesk", der, PrivateKeyInfo,
                        snova2454shakeesk),
    DECODER_w_structure("snova2454shakeesk", der, SubjectPublicKeyInfo,
                        snova2454shakeesk),
    DECODER_w_structure("p256_snova2454shakeesk", der, PrivateKeyInfo,
                        p256_snova2454shakeesk),
    DECODER_w_structure("p256_snova2454shakeesk", der, SubjectPublicKeyInfo,
                        p256_snova2454shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2
    DECODER_w_structure("snova37172", der, PrivateKeyInfo, snova37172),
    DECODER_w_structure("snova37172", der, SubjectPublicKeyInfo, snova37172),
    DECODER_w_structure("p256_snova37172", der, PrivateKeyInfo,
                        p256_snova37172),
    DECODER_w_structure("p256_snova37172", der, SubjectPublicKeyInfo,
                        p256_snova37172),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_SHAKE
    DECODER_w_structure("snova37172shake", der, PrivateKeyInfo,
                        snova37172shake),
    DECODER_w_structure("snova37172shake", der, SubjectPublicKeyInfo,
                        snova37172shake),
    DECODER_w_structure("p256_snova37172shake", der, PrivateKeyInfo,
                        p256_snova37172shake),
    DECODER_w_structure("p256_snova37172shake", der, SubjectPublicKeyInfo,
                        p256_snova37172shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_esk
    DECODER_w_structure("snova37172esk", der, PrivateKeyInfo, snova37172esk),
    DECODER_w_structure("snova37172esk", der, SubjectPublicKeyInfo,
                        snova37172esk),
    DECODER_w_structure("p256_snova37172esk", der, PrivateKeyInfo,
                        p256_snova37172esk),
    DECODER_w_structure("p256_snova37172esk", der, SubjectPublicKeyInfo,
                        p256_snova37172esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_17_2_SHAKE_esk
    DECODER_w_structure("snova37172shakeesk", der, PrivateKeyInfo,
                        snova37172shakeesk),
    DECODER_w_structure("snova37172shakeesk", der, SubjectPublicKeyInfo,
                        snova37172shakeesk),
    DECODER_w_structure("p256_snova37172shakeesk", der, PrivateKeyInfo,
                        p256_snova37172shakeesk),
    DECODER_w_structure("p256_snova37172shakeesk", der, SubjectPublicKeyInfo,
                        p256_snova37172shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3
    DECODER_w_structure("snova2583", der, PrivateKeyInfo, snova2583),
    DECODER_w_structure("snova2583", der, SubjectPublicKeyInfo, snova2583),
    DECODER_w_structure("p256_snova2583", der, PrivateKeyInfo, p256_snova2583),
    DECODER_w_structure("p256_snova2583", der, SubjectPublicKeyInfo,
                        p256_snova2583),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_SHAKE
    DECODER_w_structure("snova2583shake", der, PrivateKeyInfo, snova2583shake),
    DECODER_w_structure("snova2583shake", der, SubjectPublicKeyInfo,
                        snova2583shake),
    DECODER_w_structure("p256_snova2583shake", der, PrivateKeyInfo,
                        p256_snova2583shake),
    DECODER_w_structure("p256_snova2583shake", der, SubjectPublicKeyInfo,
                        p256_snova2583shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_esk
    DECODER_w_structure("snova2583esk", der, PrivateKeyInfo, snova2583esk),
    DECODER_w_structure("snova2583esk", der, SubjectPublicKeyInfo,
                        snova2583esk),
    DECODER_w_structure("p256_snova2583esk", der, PrivateKeyInfo,
                        p256_snova2583esk),
    DECODER_w_structure("p256_snova2583esk", der, SubjectPublicKeyInfo,
                        p256_snova2583esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_25_8_3_SHAKE_esk
    DECODER_w_structure("snova2583shakeesk", der, PrivateKeyInfo,
                        snova2583shakeesk),
    DECODER_w_structure("snova2583shakeesk", der, SubjectPublicKeyInfo,
                        snova2583shakeesk),
    DECODER_w_structure("p256_snova2583shakeesk", der, PrivateKeyInfo,
                        p256_snova2583shakeesk),
    DECODER_w_structure("p256_snova2583shakeesk", der, SubjectPublicKeyInfo,
                        p256_snova2583shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2
    DECODER_w_structure("snova56252", der, PrivateKeyInfo, snova56252),
    DECODER_w_structure("snova56252", der, SubjectPublicKeyInfo, snova56252),
    DECODER_w_structure("p384_snova56252", der, PrivateKeyInfo,
                        p384_snova56252),
    DECODER_w_structure("p384_snova56252", der, SubjectPublicKeyInfo,
                        p384_snova56252),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_SHAKE
    DECODER_w_structure("snova56252shake", der, PrivateKeyInfo,
                        snova56252shake),
    DECODER_w_structure("snova56252shake", der, SubjectPublicKeyInfo,
                        snova56252shake),
    DECODER_w_structure("p384_snova56252shake", der, PrivateKeyInfo,
                        p384_snova56252shake),
    DECODER_w_structure("p384_snova56252shake", der, SubjectPublicKeyInfo,
                        p384_snova56252shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_esk
    DECODER_w_structure("snova56252esk", der, PrivateKeyInfo, snova56252esk),
    DECODER_w_structure("snova56252esk", der, SubjectPublicKeyInfo,
                        snova56252esk),
    DECODER_w_structure("p384_snova56252esk", der, PrivateKeyInfo,
                        p384_snova56252esk),
    DECODER_w_structure("p384_snova56252esk", der, SubjectPublicKeyInfo,
                        p384_snova56252esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_56_25_2_SHAKE_esk
    DECODER_w_structure("snova56252shakeesk", der, PrivateKeyInfo,
                        snova56252shakeesk),
    DECODER_w_structure("snova56252shakeesk", der, SubjectPublicKeyInfo,
                        snova56252shakeesk),
    DECODER_w_structure("p384_snova56252shakeesk", der, PrivateKeyInfo,
                        p384_snova56252shakeesk),
    DECODER_w_structure("p384_snova56252shakeesk", der, SubjectPublicKeyInfo,
                        p384_snova56252shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3
    DECODER_w_structure("snova49113", der, PrivateKeyInfo, snova49113),
    DECODER_w_structure("snova49113", der, SubjectPublicKeyInfo, snova49113),
    DECODER_w_structure("p384_snova49113", der, PrivateKeyInfo,
                        p384_snova49113),
    DECODER_w_structure("p384_snova49113", der, SubjectPublicKeyInfo,
                        p384_snova49113),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_SHAKE
    DECODER_w_structure("snova49113shake", der, PrivateKeyInfo,
                        snova49113shake),
    DECODER_w_structure("snova49113shake", der, SubjectPublicKeyInfo,
                        snova49113shake),
    DECODER_w_structure("p384_snova49113shake", der, PrivateKeyInfo,
                        p384_snova49113shake),
    DECODER_w_structure("p384_snova49113shake", der, SubjectPublicKeyInfo,
                        p384_snova49113shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_esk
    DECODER_w_structure("snova49113esk", der, PrivateKeyInfo, snova49113esk),
    DECODER_w_structure("snova49113esk", der, SubjectPublicKeyInfo,
                        snova49113esk),
    DECODER_w_structure("p384_snova49113esk", der, PrivateKeyInfo,
                        p384_snova49113esk),
    DECODER_w_structure("p384_snova49113esk", der, SubjectPublicKeyInfo,
                        p384_snova49113esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_49_11_3_SHAKE_esk
    DECODER_w_structure("snova49113shakeesk", der, PrivateKeyInfo,
                        snova49113shakeesk),
    DECODER_w_structure("snova49113shakeesk", der, SubjectPublicKeyInfo,
                        snova49113shakeesk),
    DECODER_w_structure("p384_snova49113shakeesk", der, PrivateKeyInfo,
                        p384_snova49113shakeesk),
    DECODER_w_structure("p384_snova49113shakeesk", der, SubjectPublicKeyInfo,
                        p384_snova49113shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4
    DECODER_w_structure("snova3784", der, PrivateKeyInfo, snova3784),
    DECODER_w_structure("snova3784", der, SubjectPublicKeyInfo, snova3784),
    DECODER_w_structure("p384_snova3784", der, PrivateKeyInfo, p384_snova3784),
    DECODER_w_structure("p384_snova3784", der, SubjectPublicKeyInfo,
                        p384_snova3784),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_SHAKE
    DECODER_w_structure("snova3784shake", der, PrivateKeyInfo, snova3784shake),
    DECODER_w_structure("snova3784shake", der, SubjectPublicKeyInfo,
                        snova3784shake),
    DECODER_w_structure("p384_snova3784shake", der, PrivateKeyInfo,
                        p384_snova3784shake),
    DECODER_w_structure("p384_snova3784shake", der, SubjectPublicKeyInfo,
                        p384_snova3784shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_esk
    DECODER_w_structure("snova3784esk", der, PrivateKeyInfo, snova3784esk),
    DECODER_w_structure("snova3784esk", der, SubjectPublicKeyInfo,
                        snova3784esk),
    DECODER_w_structure("p384_snova3784esk", der, PrivateKeyInfo,
                        p384_snova3784esk),
    DECODER_w_structure("p384_snova3784esk", der, SubjectPublicKeyInfo,
                        p384_snova3784esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_37_8_4_SHAKE_esk
    DECODER_w_structure("snova3784shakeesk", der, PrivateKeyInfo,
                        snova3784shakeesk),
    DECODER_w_structure("snova3784shakeesk", der, SubjectPublicKeyInfo,
                        snova3784shakeesk),
    DECODER_w_structure("p384_snova3784shakeesk", der, PrivateKeyInfo,
                        p384_snova3784shakeesk),
    DECODER_w_structure("p384_snova3784shakeesk", der, SubjectPublicKeyInfo,
                        p384_snova3784shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5
    DECODER_w_structure("snova2455", der, PrivateKeyInfo, snova2455),
    DECODER_w_structure("snova2455", der, SubjectPublicKeyInfo, snova2455),
    DECODER_w_structure("p384_snova2455", der, PrivateKeyInfo, p384_snova2455),
    DECODER_w_structure("p384_snova2455", der, SubjectPublicKeyInfo,
                        p384_snova2455),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_SHAKE
    DECODER_w_structure("snova2455shake", der, PrivateKeyInfo, snova2455shake),
    DECODER_w_structure("snova2455shake", der, SubjectPublicKeyInfo,
                        snova2455shake),
    DECODER_w_structure("p384_snova2455shake", der, PrivateKeyInfo,
                        p384_snova2455shake),
    DECODER_w_structure("p384_snova2455shake", der, SubjectPublicKeyInfo,
                        p384_snova2455shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_esk
    DECODER_w_structure("snova2455esk", der, PrivateKeyInfo, snova2455esk),
    DECODER_w_structure("snova2455esk", der, SubjectPublicKeyInfo,
                        snova2455esk),
    DECODER_w_structure("p384_snova2455esk", der, PrivateKeyInfo,
                        p384_snova2455esk),
    DECODER_w_structure("p384_snova2455esk", der, SubjectPublicKeyInfo,
                        p384_snova2455esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_24_5_5_SHAKE_esk
    DECODER_w_structure("snova2455shakeesk", der, PrivateKeyInfo,
                        snova2455shakeesk),
    DECODER_w_structure("snova2455shakeesk", der, SubjectPublicKeyInfo,
                        snova2455shakeesk),
    DECODER_w_structure("p384_snova2455shakeesk", der, PrivateKeyInfo,
                        p384_snova2455shakeesk),
    DECODER_w_structure("p384_snova2455shakeesk", der, SubjectPublicKeyInfo,
                        p384_snova2455shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2
    DECODER_w_structure("snova75332", der, PrivateKeyInfo, snova75332),
    DECODER_w_structure("snova75332", der, SubjectPublicKeyInfo, snova75332),
    DECODER_w_structure("p521_snova75332", der, PrivateKeyInfo,
                        p521_snova75332),
    DECODER_w_structure("p521_snova75332", der, SubjectPublicKeyInfo,
                        p521_snova75332),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_SHAKE
    DECODER_w_structure("snova75332shake", der, PrivateKeyInfo,
                        snova75332shake),
    DECODER_w_structure("snova75332shake", der, SubjectPublicKeyInfo,
                        snova75332shake),
    DECODER_w_structure("p521_snova75332shake", der, PrivateKeyInfo,
                        p521_snova75332shake),
    DECODER_w_structure("p521_snova75332shake", der, SubjectPublicKeyInfo,
                        p521_snova75332shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_esk
    DECODER_w_structure("snova75332esk", der, PrivateKeyInfo, snova75332esk),
    DECODER_w_structure("snova75332esk", der, SubjectPublicKeyInfo,
                        snova75332esk),
    DECODER_w_structure("p521_snova75332esk", der, PrivateKeyInfo,
                        p521_snova75332esk),
    DECODER_w_structure("p521_snova75332esk", der, SubjectPublicKeyInfo,
                        p521_snova75332esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_75_33_2_SHAKE_esk
    DECODER_w_structure("snova75332shakeesk", der, PrivateKeyInfo,
                        snova75332shakeesk),
    DECODER_w_structure("snova75332shakeesk", der, SubjectPublicKeyInfo,
                        snova75332shakeesk),
    DECODER_w_structure("p521_snova75332shakeesk", der, PrivateKeyInfo,
                        p521_snova75332shakeesk),
    DECODER_w_structure("p521_snova75332shakeesk", der, SubjectPublicKeyInfo,
                        p521_snova75332shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3
    DECODER_w_structure("snova66153", der, PrivateKeyInfo, snova66153),
    DECODER_w_structure("snova66153", der, SubjectPublicKeyInfo, snova66153),
    DECODER_w_structure("p521_snova66153", der, PrivateKeyInfo,
                        p521_snova66153),
    DECODER_w_structure("p521_snova66153", der, SubjectPublicKeyInfo,
                        p521_snova66153),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_SHAKE
    DECODER_w_structure("snova66153shake", der, PrivateKeyInfo,
                        snova66153shake),
    DECODER_w_structure("snova66153shake", der, SubjectPublicKeyInfo,
                        snova66153shake),
    DECODER_w_structure("p521_snova66153shake", der, PrivateKeyInfo,
                        p521_snova66153shake),
    DECODER_w_structure("p521_snova66153shake", der, SubjectPublicKeyInfo,
                        p521_snova66153shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_esk
    DECODER_w_structure("snova66153esk", der, PrivateKeyInfo, snova66153esk),
    DECODER_w_structure("snova66153esk", der, SubjectPublicKeyInfo,
                        snova66153esk),
    DECODER_w_structure("p521_snova66153esk", der, PrivateKeyInfo,
                        p521_snova66153esk),
    DECODER_w_structure("p521_snova66153esk", der, SubjectPublicKeyInfo,
                        p521_snova66153esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_66_15_3_SHAKE_esk
    DECODER_w_structure("snova66153shakeesk", der, PrivateKeyInfo,
                        snova66153shakeesk),
    DECODER_w_structure("snova66153shakeesk", der, SubjectPublicKeyInfo,
                        snova66153shakeesk),
    DECODER_w_structure("p521_snova66153shakeesk", der, PrivateKeyInfo,
                        p521_snova66153shakeesk),
    DECODER_w_structure("p521_snova66153shakeesk", der, SubjectPublicKeyInfo,
                        p521_snova66153shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4
    DECODER_w_structure("snova60104", der, PrivateKeyInfo, snova60104),
    DECODER_w_structure("snova60104", der, SubjectPublicKeyInfo, snova60104),
    DECODER_w_structure("p521_snova60104", der, PrivateKeyInfo,
                        p521_snova60104),
    DECODER_w_structure("p521_snova60104", der, SubjectPublicKeyInfo,
                        p521_snova60104),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_SHAKE
    DECODER_w_structure("snova60104shake", der, PrivateKeyInfo,
                        snova60104shake),
    DECODER_w_structure("snova60104shake", der, SubjectPublicKeyInfo,
                        snova60104shake),
    DECODER_w_structure("p521_snova60104shake", der, PrivateKeyInfo,
                        p521_snova60104shake),
    DECODER_w_structure("p521_snova60104shake", der, SubjectPublicKeyInfo,
                        p521_snova60104shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_esk
    DECODER_w_structure("snova60104esk", der, PrivateKeyInfo, snova60104esk),
    DECODER_w_structure("snova60104esk", der, SubjectPublicKeyInfo,
                        snova60104esk),
    DECODER_w_structure("p521_snova60104esk", der, PrivateKeyInfo,
                        p521_snova60104esk),
    DECODER_w_structure("p521_snova60104esk", der, SubjectPublicKeyInfo,
                        p521_snova60104esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_60_10_4_SHAKE_esk
    DECODER_w_structure("snova60104shakeesk", der, PrivateKeyInfo,
                        snova60104shakeesk),
    DECODER_w_structure("snova60104shakeesk", der, SubjectPublicKeyInfo,
                        snova60104shakeesk),
    DECODER_w_structure("p521_snova60104shakeesk", der, PrivateKeyInfo,
                        p521_snova60104shakeesk),
    DECODER_w_structure("p521_snova60104shakeesk", der, SubjectPublicKeyInfo,
                        p521_snova60104shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5
    DECODER_w_structure("snova2965", der, PrivateKeyInfo, snova2965),
    DECODER_w_structure("snova2965", der, SubjectPublicKeyInfo, snova2965),
    DECODER_w_structure("p521_snova2965", der, PrivateKeyInfo, p521_snova2965),
    DECODER_w_structure("p521_snova2965", der, SubjectPublicKeyInfo,
                        p521_snova2965),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_SHAKE
    DECODER_w_structure("snova2965shake", der, PrivateKeyInfo, snova2965shake),
    DECODER_w_structure("snova2965shake", der, SubjectPublicKeyInfo,
                        snova2965shake),
    DECODER_w_structure("p521_snova2965shake", der, PrivateKeyInfo,
                        p521_snova2965shake),
    DECODER_w_structure("p521_snova2965shake", der, SubjectPublicKeyInfo,
                        p521_snova2965shake),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_esk
    DECODER_w_structure("snova2965esk", der, PrivateKeyInfo, snova2965esk),
    DECODER_w_structure("snova2965esk", der, SubjectPublicKeyInfo,
                        snova2965esk),
    DECODER_w_structure("p521_snova2965esk", der, PrivateKeyInfo,
                        p521_snova2965esk),
    DECODER_w_structure("p521_snova2965esk", der, SubjectPublicKeyInfo,
                        p521_snova2965esk),
#endif
#ifdef OQS_ENABLE_SIG_snova_SNOVA_29_6_5_SHAKE_esk
    DECODER_w_structure("snova2965shakeesk", der, PrivateKeyInfo,
                        snova2965shakeesk),
    DECODER_w_structure("snova2965shakeesk", der, SubjectPublicKeyInfo,
                        snova2965shakeesk),
    DECODER_w_structure("p521_snova2965shakeesk", der, PrivateKeyInfo,
                        p521_snova2965shakeesk),
    DECODER_w_structure("p521_snova2965shakeesk", der, SubjectPublicKeyInfo,
                        p521_snova2965shakeesk),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s
    DECODER_w_structure("slhdsasha2128s", der, PrivateKeyInfo, slhdsasha2128s),
    DECODER_w_structure("slhdsasha2128s", der, SubjectPublicKeyInfo,
                        slhdsasha2128s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f
    DECODER_w_structure("slhdsasha2128f", der, PrivateKeyInfo, slhdsasha2128f),
    DECODER_w_structure("slhdsasha2128f", der, SubjectPublicKeyInfo,
                        slhdsasha2128f),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s
    DECODER_w_structure("slhdsasha2192s", der, PrivateKeyInfo, slhdsasha2192s),
    DECODER_w_structure("slhdsasha2192s", der, SubjectPublicKeyInfo,
                        slhdsasha2192s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f
    DECODER_w_structure("slhdsasha2192f", der, PrivateKeyInfo, slhdsasha2192f),
    DECODER_w_structure("slhdsasha2192f", der, SubjectPublicKeyInfo,
                        slhdsasha2192f),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s
    DECODER_w_structure("slhdsasha2256s", der, PrivateKeyInfo, slhdsasha2256s),
    DECODER_w_structure("slhdsasha2256s", der, SubjectPublicKeyInfo,
                        slhdsasha2256s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f
    DECODER_w_structure("slhdsasha2256f", der, PrivateKeyInfo, slhdsasha2256f),
    DECODER_w_structure("slhdsasha2256f", der, SubjectPublicKeyInfo,
                        slhdsasha2256f),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128s
    DECODER_w_structure("slhdsashake128s", der, PrivateKeyInfo,
                        slhdsashake128s),
    DECODER_w_structure("slhdsashake128s", der, SubjectPublicKeyInfo,
                        slhdsashake128s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_128f
    DECODER_w_structure("slhdsashake128f", der, PrivateKeyInfo,
                        slhdsashake128f),
    DECODER_w_structure("slhdsashake128f", der, SubjectPublicKeyInfo,
                        slhdsashake128f),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192s
    DECODER_w_structure("slhdsashake192s", der, PrivateKeyInfo,
                        slhdsashake192s),
    DECODER_w_structure("slhdsashake192s", der, SubjectPublicKeyInfo,
                        slhdsashake192s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_192f
    DECODER_w_structure("slhdsashake192f", der, PrivateKeyInfo,
                        slhdsashake192f),
    DECODER_w_structure("slhdsashake192f", der, SubjectPublicKeyInfo,
                        slhdsashake192f),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256s
    DECODER_w_structure("slhdsashake256s", der, PrivateKeyInfo,
                        slhdsashake256s),
    DECODER_w_structure("slhdsashake256s", der, SubjectPublicKeyInfo,
                        slhdsashake256s),
#endif
#ifdef OQS_ENABLE_SIG_slh_dsa_pure_shake_256f
    DECODER_w_structure("slhdsashake256f", der, PrivateKeyInfo,
                        slhdsashake256f),
    DECODER_w_structure("slhdsashake256f", der, SubjectPublicKeyInfo,
                        slhdsashake256f),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_fast_r5
    DECODER_w_structure("mqom2cat1gf2fastr5", der, PrivateKeyInfo,
                        mqom2cat1gf2fastr5),
    DECODER_w_structure("mqom2cat1gf2fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf2fastr5),
    DECODER_w_structure("p256_mqom2cat1gf2fastr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf2fastr5),
    DECODER_w_structure("p256_mqom2cat1gf2fastr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf2fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_fast_r3
    DECODER_w_structure("mqom2cat1gf2fastr3", der, PrivateKeyInfo,
                        mqom2cat1gf2fastr3),
    DECODER_w_structure("mqom2cat1gf2fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf2fastr3),
    DECODER_w_structure("p256_mqom2cat1gf2fastr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf2fastr3),
    DECODER_w_structure("p256_mqom2cat1gf2fastr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf2fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_short_r5
    DECODER_w_structure("mqom2cat1gf2shortr5", der, PrivateKeyInfo,
                        mqom2cat1gf2shortr5),
    DECODER_w_structure("mqom2cat1gf2shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf2shortr5),
    DECODER_w_structure("p256_mqom2cat1gf2shortr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf2shortr5),
    DECODER_w_structure("p256_mqom2cat1gf2shortr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf2shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf2_short_r3
    DECODER_w_structure("mqom2cat1gf2shortr3", der, PrivateKeyInfo,
                        mqom2cat1gf2shortr3),
    DECODER_w_structure("mqom2cat1gf2shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf2shortr3),
    DECODER_w_structure("p256_mqom2cat1gf2shortr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf2shortr3),
    DECODER_w_structure("p256_mqom2cat1gf2shortr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf2shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_fast_r5
    DECODER_w_structure("mqom2cat1gf16fastr5", der, PrivateKeyInfo,
                        mqom2cat1gf16fastr5),
    DECODER_w_structure("mqom2cat1gf16fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf16fastr5),
    DECODER_w_structure("p256_mqom2cat1gf16fastr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf16fastr5),
    DECODER_w_structure("p256_mqom2cat1gf16fastr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf16fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_fast_r3
    DECODER_w_structure("mqom2cat1gf16fastr3", der, PrivateKeyInfo,
                        mqom2cat1gf16fastr3),
    DECODER_w_structure("mqom2cat1gf16fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf16fastr3),
    DECODER_w_structure("p256_mqom2cat1gf16fastr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf16fastr3),
    DECODER_w_structure("p256_mqom2cat1gf16fastr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf16fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_short_r5
    DECODER_w_structure("mqom2cat1gf16shortr5", der, PrivateKeyInfo,
                        mqom2cat1gf16shortr5),
    DECODER_w_structure("mqom2cat1gf16shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf16shortr5),
    DECODER_w_structure("p256_mqom2cat1gf16shortr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf16shortr5),
    DECODER_w_structure("p256_mqom2cat1gf16shortr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf16shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf16_short_r3
    DECODER_w_structure("mqom2cat1gf16shortr3", der, PrivateKeyInfo,
                        mqom2cat1gf16shortr3),
    DECODER_w_structure("mqom2cat1gf16shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf16shortr3),
    DECODER_w_structure("p256_mqom2cat1gf16shortr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf16shortr3),
    DECODER_w_structure("p256_mqom2cat1gf16shortr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf16shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_fast_r5
    DECODER_w_structure("mqom2cat1gf256fastr5", der, PrivateKeyInfo,
                        mqom2cat1gf256fastr5),
    DECODER_w_structure("mqom2cat1gf256fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf256fastr5),
    DECODER_w_structure("p256_mqom2cat1gf256fastr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf256fastr5),
    DECODER_w_structure("p256_mqom2cat1gf256fastr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf256fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_fast_r3
    DECODER_w_structure("mqom2cat1gf256fastr3", der, PrivateKeyInfo,
                        mqom2cat1gf256fastr3),
    DECODER_w_structure("mqom2cat1gf256fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf256fastr3),
    DECODER_w_structure("p256_mqom2cat1gf256fastr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf256fastr3),
    DECODER_w_structure("p256_mqom2cat1gf256fastr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf256fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_short_r5
    DECODER_w_structure("mqom2cat1gf256shortr5", der, PrivateKeyInfo,
                        mqom2cat1gf256shortr5),
    DECODER_w_structure("mqom2cat1gf256shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat1gf256shortr5),
    DECODER_w_structure("p256_mqom2cat1gf256shortr5", der, PrivateKeyInfo,
                        p256_mqom2cat1gf256shortr5),
    DECODER_w_structure("p256_mqom2cat1gf256shortr5", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf256shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat1_gf256_short_r3
    DECODER_w_structure("mqom2cat1gf256shortr3", der, PrivateKeyInfo,
                        mqom2cat1gf256shortr3),
    DECODER_w_structure("mqom2cat1gf256shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat1gf256shortr3),
    DECODER_w_structure("p256_mqom2cat1gf256shortr3", der, PrivateKeyInfo,
                        p256_mqom2cat1gf256shortr3),
    DECODER_w_structure("p256_mqom2cat1gf256shortr3", der, SubjectPublicKeyInfo,
                        p256_mqom2cat1gf256shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_fast_r5
    DECODER_w_structure("mqom2cat3gf2fastr5", der, PrivateKeyInfo,
                        mqom2cat3gf2fastr5),
    DECODER_w_structure("mqom2cat3gf2fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf2fastr5),
    DECODER_w_structure("p384_mqom2cat3gf2fastr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf2fastr5),
    DECODER_w_structure("p384_mqom2cat3gf2fastr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf2fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_fast_r3
    DECODER_w_structure("mqom2cat3gf2fastr3", der, PrivateKeyInfo,
                        mqom2cat3gf2fastr3),
    DECODER_w_structure("mqom2cat3gf2fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf2fastr3),
    DECODER_w_structure("p384_mqom2cat3gf2fastr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf2fastr3),
    DECODER_w_structure("p384_mqom2cat3gf2fastr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf2fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_short_r5
    DECODER_w_structure("mqom2cat3gf2shortr5", der, PrivateKeyInfo,
                        mqom2cat3gf2shortr5),
    DECODER_w_structure("mqom2cat3gf2shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf2shortr5),
    DECODER_w_structure("p384_mqom2cat3gf2shortr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf2shortr5),
    DECODER_w_structure("p384_mqom2cat3gf2shortr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf2shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf2_short_r3
    DECODER_w_structure("mqom2cat3gf2shortr3", der, PrivateKeyInfo,
                        mqom2cat3gf2shortr3),
    DECODER_w_structure("mqom2cat3gf2shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf2shortr3),
    DECODER_w_structure("p384_mqom2cat3gf2shortr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf2shortr3),
    DECODER_w_structure("p384_mqom2cat3gf2shortr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf2shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_fast_r5
    DECODER_w_structure("mqom2cat3gf16fastr5", der, PrivateKeyInfo,
                        mqom2cat3gf16fastr5),
    DECODER_w_structure("mqom2cat3gf16fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf16fastr5),
    DECODER_w_structure("p384_mqom2cat3gf16fastr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf16fastr5),
    DECODER_w_structure("p384_mqom2cat3gf16fastr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf16fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_fast_r3
    DECODER_w_structure("mqom2cat3gf16fastr3", der, PrivateKeyInfo,
                        mqom2cat3gf16fastr3),
    DECODER_w_structure("mqom2cat3gf16fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf16fastr3),
    DECODER_w_structure("p384_mqom2cat3gf16fastr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf16fastr3),
    DECODER_w_structure("p384_mqom2cat3gf16fastr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf16fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_short_r5
    DECODER_w_structure("mqom2cat3gf16shortr5", der, PrivateKeyInfo,
                        mqom2cat3gf16shortr5),
    DECODER_w_structure("mqom2cat3gf16shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf16shortr5),
    DECODER_w_structure("p384_mqom2cat3gf16shortr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf16shortr5),
    DECODER_w_structure("p384_mqom2cat3gf16shortr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf16shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf16_short_r3
    DECODER_w_structure("mqom2cat3gf16shortr3", der, PrivateKeyInfo,
                        mqom2cat3gf16shortr3),
    DECODER_w_structure("mqom2cat3gf16shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf16shortr3),
    DECODER_w_structure("p384_mqom2cat3gf16shortr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf16shortr3),
    DECODER_w_structure("p384_mqom2cat3gf16shortr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf16shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_fast_r5
    DECODER_w_structure("mqom2cat3gf256fastr5", der, PrivateKeyInfo,
                        mqom2cat3gf256fastr5),
    DECODER_w_structure("mqom2cat3gf256fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf256fastr5),
    DECODER_w_structure("p384_mqom2cat3gf256fastr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf256fastr5),
    DECODER_w_structure("p384_mqom2cat3gf256fastr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf256fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_fast_r3
    DECODER_w_structure("mqom2cat3gf256fastr3", der, PrivateKeyInfo,
                        mqom2cat3gf256fastr3),
    DECODER_w_structure("mqom2cat3gf256fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf256fastr3),
    DECODER_w_structure("p384_mqom2cat3gf256fastr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf256fastr3),
    DECODER_w_structure("p384_mqom2cat3gf256fastr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf256fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_short_r5
    DECODER_w_structure("mqom2cat3gf256shortr5", der, PrivateKeyInfo,
                        mqom2cat3gf256shortr5),
    DECODER_w_structure("mqom2cat3gf256shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat3gf256shortr5),
    DECODER_w_structure("p384_mqom2cat3gf256shortr5", der, PrivateKeyInfo,
                        p384_mqom2cat3gf256shortr5),
    DECODER_w_structure("p384_mqom2cat3gf256shortr5", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf256shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat3_gf256_short_r3
    DECODER_w_structure("mqom2cat3gf256shortr3", der, PrivateKeyInfo,
                        mqom2cat3gf256shortr3),
    DECODER_w_structure("mqom2cat3gf256shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat3gf256shortr3),
    DECODER_w_structure("p384_mqom2cat3gf256shortr3", der, PrivateKeyInfo,
                        p384_mqom2cat3gf256shortr3),
    DECODER_w_structure("p384_mqom2cat3gf256shortr3", der, SubjectPublicKeyInfo,
                        p384_mqom2cat3gf256shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_fast_r5
    DECODER_w_structure("mqom2cat5gf2fastr5", der, PrivateKeyInfo,
                        mqom2cat5gf2fastr5),
    DECODER_w_structure("mqom2cat5gf2fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf2fastr5),
    DECODER_w_structure("p521_mqom2cat5gf2fastr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf2fastr5),
    DECODER_w_structure("p521_mqom2cat5gf2fastr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf2fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_fast_r3
    DECODER_w_structure("mqom2cat5gf2fastr3", der, PrivateKeyInfo,
                        mqom2cat5gf2fastr3),
    DECODER_w_structure("mqom2cat5gf2fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf2fastr3),
    DECODER_w_structure("p521_mqom2cat5gf2fastr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf2fastr3),
    DECODER_w_structure("p521_mqom2cat5gf2fastr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf2fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_short_r5
    DECODER_w_structure("mqom2cat5gf2shortr5", der, PrivateKeyInfo,
                        mqom2cat5gf2shortr5),
    DECODER_w_structure("mqom2cat5gf2shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf2shortr5),
    DECODER_w_structure("p521_mqom2cat5gf2shortr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf2shortr5),
    DECODER_w_structure("p521_mqom2cat5gf2shortr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf2shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf2_short_r3
    DECODER_w_structure("mqom2cat5gf2shortr3", der, PrivateKeyInfo,
                        mqom2cat5gf2shortr3),
    DECODER_w_structure("mqom2cat5gf2shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf2shortr3),
    DECODER_w_structure("p521_mqom2cat5gf2shortr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf2shortr3),
    DECODER_w_structure("p521_mqom2cat5gf2shortr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf2shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_fast_r5
    DECODER_w_structure("mqom2cat5gf16fastr5", der, PrivateKeyInfo,
                        mqom2cat5gf16fastr5),
    DECODER_w_structure("mqom2cat5gf16fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf16fastr5),
    DECODER_w_structure("p521_mqom2cat5gf16fastr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf16fastr5),
    DECODER_w_structure("p521_mqom2cat5gf16fastr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf16fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_fast_r3
    DECODER_w_structure("mqom2cat5gf16fastr3", der, PrivateKeyInfo,
                        mqom2cat5gf16fastr3),
    DECODER_w_structure("mqom2cat5gf16fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf16fastr3),
    DECODER_w_structure("p521_mqom2cat5gf16fastr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf16fastr3),
    DECODER_w_structure("p521_mqom2cat5gf16fastr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf16fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_short_r5
    DECODER_w_structure("mqom2cat5gf16shortr5", der, PrivateKeyInfo,
                        mqom2cat5gf16shortr5),
    DECODER_w_structure("mqom2cat5gf16shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf16shortr5),
    DECODER_w_structure("p521_mqom2cat5gf16shortr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf16shortr5),
    DECODER_w_structure("p521_mqom2cat5gf16shortr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf16shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf16_short_r3
    DECODER_w_structure("mqom2cat5gf16shortr3", der, PrivateKeyInfo,
                        mqom2cat5gf16shortr3),
    DECODER_w_structure("mqom2cat5gf16shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf16shortr3),
    DECODER_w_structure("p521_mqom2cat5gf16shortr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf16shortr3),
    DECODER_w_structure("p521_mqom2cat5gf16shortr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf16shortr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_fast_r5
    DECODER_w_structure("mqom2cat5gf256fastr5", der, PrivateKeyInfo,
                        mqom2cat5gf256fastr5),
    DECODER_w_structure("mqom2cat5gf256fastr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf256fastr5),
    DECODER_w_structure("p521_mqom2cat5gf256fastr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf256fastr5),
    DECODER_w_structure("p521_mqom2cat5gf256fastr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf256fastr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_fast_r3
    DECODER_w_structure("mqom2cat5gf256fastr3", der, PrivateKeyInfo,
                        mqom2cat5gf256fastr3),
    DECODER_w_structure("mqom2cat5gf256fastr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf256fastr3),
    DECODER_w_structure("p521_mqom2cat5gf256fastr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf256fastr3),
    DECODER_w_structure("p521_mqom2cat5gf256fastr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf256fastr3),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_short_r5
    DECODER_w_structure("mqom2cat5gf256shortr5", der, PrivateKeyInfo,
                        mqom2cat5gf256shortr5),
    DECODER_w_structure("mqom2cat5gf256shortr5", der, SubjectPublicKeyInfo,
                        mqom2cat5gf256shortr5),
    DECODER_w_structure("p521_mqom2cat5gf256shortr5", der, PrivateKeyInfo,
                        p521_mqom2cat5gf256shortr5),
    DECODER_w_structure("p521_mqom2cat5gf256shortr5", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf256shortr5),
#endif
#ifdef OQS_ENABLE_SIG_mqom_mqom2_cat5_gf256_short_r3
    DECODER_w_structure("mqom2cat5gf256shortr3", der, PrivateKeyInfo,
                        mqom2cat5gf256shortr3),
    DECODER_w_structure("mqom2cat5gf256shortr3", der, SubjectPublicKeyInfo,
                        mqom2cat5gf256shortr3),
    DECODER_w_structure("p521_mqom2cat5gf256shortr3", der, PrivateKeyInfo,
                        p521_mqom2cat5gf256shortr3),
    DECODER_w_structure("p521_mqom2cat5gf256shortr3", der, SubjectPublicKeyInfo,
                        p521_mqom2cat5gf256shortr3),
#endif
#ifdef OQS_ENABLE_SIG_faest_128s
    DECODER_w_structure("faest128s", der, PrivateKeyInfo, faest128s),
    DECODER_w_structure("faest128s", der, SubjectPublicKeyInfo, faest128s),
#endif
#ifdef OQS_ENABLE_SIG_faest_128f
    DECODER_w_structure("faest128f", der, PrivateKeyInfo, faest128f),
    DECODER_w_structure("faest128f", der, SubjectPublicKeyInfo, faest128f),
#endif
#ifdef OQS_ENABLE_SIG_faest_192s
    DECODER_w_structure("faest192s", der, PrivateKeyInfo, faest192s),
    DECODER_w_structure("faest192s", der, SubjectPublicKeyInfo, faest192s),
#endif
#ifdef OQS_ENABLE_SIG_faest_192f
    DECODER_w_structure("faest192f", der, PrivateKeyInfo, faest192f),
    DECODER_w_structure("faest192f", der, SubjectPublicKeyInfo, faest192f),
#endif
#ifdef OQS_ENABLE_SIG_faest_256s
    DECODER_w_structure("faest256s", der, PrivateKeyInfo, faest256s),
    DECODER_w_structure("faest256s", der, SubjectPublicKeyInfo, faest256s),
#endif
#ifdef OQS_ENABLE_SIG_faest_256f
    DECODER_w_structure("faest256f", der, PrivateKeyInfo, faest256f),
    DECODER_w_structure("faest256f", der, SubjectPublicKeyInfo, faest256f),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128s
    DECODER_w_structure("faestem128s", der, PrivateKeyInfo, faestem128s),
    DECODER_w_structure("faestem128s", der, SubjectPublicKeyInfo, faestem128s),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_128f
    DECODER_w_structure("faestem128f", der, PrivateKeyInfo, faestem128f),
    DECODER_w_structure("faestem128f", der, SubjectPublicKeyInfo, faestem128f),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192s
    DECODER_w_structure("faestem192s", der, PrivateKeyInfo, faestem192s),
    DECODER_w_structure("faestem192s", der, SubjectPublicKeyInfo, faestem192s),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_192f
    DECODER_w_structure("faestem192f", der, PrivateKeyInfo, faestem192f),
    DECODER_w_structure("faestem192f", der, SubjectPublicKeyInfo, faestem192f),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256s
    DECODER_w_structure("faestem256s", der, PrivateKeyInfo, faestem256s),
    DECODER_w_structure("faestem256s", der, SubjectPublicKeyInfo, faestem256s),
#endif
#ifdef OQS_ENABLE_SIG_faest_em_256f
    DECODER_w_structure("faestem256f", der, PrivateKeyInfo, faestem256f),
    DECODER_w_structure("faestem256f", der, SubjectPublicKeyInfo, faestem256f),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_short
    DECODER_w_structure("sdithcat1short", der, PrivateKeyInfo, sdithcat1short),
    DECODER_w_structure("sdithcat1short", der, SubjectPublicKeyInfo,
                        sdithcat1short),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat1_fast
    DECODER_w_structure("sdithcat1fast", der, PrivateKeyInfo, sdithcat1fast),
    DECODER_w_structure("sdithcat1fast", der, SubjectPublicKeyInfo,
                        sdithcat1fast),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_short
    DECODER_w_structure("sdithcat3short", der, PrivateKeyInfo, sdithcat3short),
    DECODER_w_structure("sdithcat3short", der, SubjectPublicKeyInfo,
                        sdithcat3short),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat3_fast
    DECODER_w_structure("sdithcat3fast", der, PrivateKeyInfo, sdithcat3fast),
    DECODER_w_structure("sdithcat3fast", der, SubjectPublicKeyInfo,
                        sdithcat3fast),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_short
    DECODER_w_structure("sdithcat5short", der, PrivateKeyInfo, sdithcat5short),
    DECODER_w_structure("sdithcat5short", der, SubjectPublicKeyInfo,
                        sdithcat5short),
#endif
#ifdef OQS_ENABLE_SIG_sdith_cat5_fast
    DECODER_w_structure("sdithcat5fast", der, PrivateKeyInfo, sdithcat5fast),
    DECODER_w_structure("sdithcat5fast", der, SubjectPublicKeyInfo,
                        sdithcat5fast),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_aes
    DECODER_w_structure("qruov1q7l10v740m100aes", der, PrivateKeyInfo,
                        qruov1q7l10v740m100aes),
    DECODER_w_structure("qruov1q7l10v740m100aes", der, SubjectPublicKeyInfo,
                        qruov1q7l10v740m100aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q7l10_shake
    DECODER_w_structure("qruov1q7l10v740m100shake", der, PrivateKeyInfo,
                        qruov1q7l10v740m100shake),
    DECODER_w_structure("qruov1q7l10v740m100shake", der, SubjectPublicKeyInfo,
                        qruov1q7l10v740m100shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_aes
    DECODER_w_structure("qruov1q31l3v165m60aes", der, PrivateKeyInfo,
                        qruov1q31l3v165m60aes),
    DECODER_w_structure("qruov1q31l3v165m60aes", der, SubjectPublicKeyInfo,
                        qruov1q31l3v165m60aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l3_shake
    DECODER_w_structure("qruov1q31l3v165m60shake", der, PrivateKeyInfo,
                        qruov1q31l3v165m60shake),
    DECODER_w_structure("qruov1q31l3v165m60shake", der, SubjectPublicKeyInfo,
                        qruov1q31l3v165m60shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_aes
    DECODER_w_structure("qruov1q31l10v600m70aes", der, PrivateKeyInfo,
                        qruov1q31l10v600m70aes),
    DECODER_w_structure("qruov1q31l10v600m70aes", der, SubjectPublicKeyInfo,
                        qruov1q31l10v600m70aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q31l10_shake
    DECODER_w_structure("qruov1q31l10v600m70shake", der, PrivateKeyInfo,
                        qruov1q31l10v600m70shake),
    DECODER_w_structure("qruov1q31l10v600m70shake", der, SubjectPublicKeyInfo,
                        qruov1q31l10v600m70shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_aes
    DECODER_w_structure("qruov1q127l3v156m54aes", der, PrivateKeyInfo,
                        qruov1q127l3v156m54aes),
    DECODER_w_structure("qruov1q127l3v156m54aes", der, SubjectPublicKeyInfo,
                        qruov1q127l3v156m54aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_1q127l3_shake
    DECODER_w_structure("qruov1q127l3v156m54shake", der, PrivateKeyInfo,
                        qruov1q127l3v156m54shake),
    DECODER_w_structure("qruov1q127l3v156m54shake", der, SubjectPublicKeyInfo,
                        qruov1q127l3v156m54shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_aes
    DECODER_w_structure("qruov3q7l10v1100m140aes", der, PrivateKeyInfo,
                        qruov3q7l10v1100m140aes),
    DECODER_w_structure("qruov3q7l10v1100m140aes", der, SubjectPublicKeyInfo,
                        qruov3q7l10v1100m140aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q7l10_shake
    DECODER_w_structure("qruov3q7l10v1100m140shake", der, PrivateKeyInfo,
                        qruov3q7l10v1100m140shake),
    DECODER_w_structure("qruov3q7l10v1100m140shake", der, SubjectPublicKeyInfo,
                        qruov3q7l10v1100m140shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_aes
    DECODER_w_structure("qruov3q31l3v246m87aes", der, PrivateKeyInfo,
                        qruov3q31l3v246m87aes),
    DECODER_w_structure("qruov3q31l3v246m87aes", der, SubjectPublicKeyInfo,
                        qruov3q31l3v246m87aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l3_shake
    DECODER_w_structure("qruov3q31l3v246m87shake", der, PrivateKeyInfo,
                        qruov3q31l3v246m87shake),
    DECODER_w_structure("qruov3q31l3v246m87shake", der, SubjectPublicKeyInfo,
                        qruov3q31l3v246m87shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_aes
    DECODER_w_structure("qruov3q31l10v890m100aes", der, PrivateKeyInfo,
                        qruov3q31l10v890m100aes),
    DECODER_w_structure("qruov3q31l10v890m100aes", der, SubjectPublicKeyInfo,
                        qruov3q31l10v890m100aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q31l10_shake
    DECODER_w_structure("qruov3q31l10v890m100shake", der, PrivateKeyInfo,
                        qruov3q31l10v890m100shake),
    DECODER_w_structure("qruov3q31l10v890m100shake", der, SubjectPublicKeyInfo,
                        qruov3q31l10v890m100shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_aes
    DECODER_w_structure("qruov3q127l3v228m78aes", der, PrivateKeyInfo,
                        qruov3q127l3v228m78aes),
    DECODER_w_structure("qruov3q127l3v228m78aes", der, SubjectPublicKeyInfo,
                        qruov3q127l3v228m78aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_3q127l3_shake
    DECODER_w_structure("qruov3q127l3v228m78shake", der, PrivateKeyInfo,
                        qruov3q127l3v228m78shake),
    DECODER_w_structure("qruov3q127l3v228m78shake", der, SubjectPublicKeyInfo,
                        qruov3q127l3v228m78shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_aes
    DECODER_w_structure("qruov5q7l10v1490m190aes", der, PrivateKeyInfo,
                        qruov5q7l10v1490m190aes),
    DECODER_w_structure("qruov5q7l10v1490m190aes", der, SubjectPublicKeyInfo,
                        qruov5q7l10v1490m190aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q7l10_shake
    DECODER_w_structure("qruov5q7l10v1490m190shake", der, PrivateKeyInfo,
                        qruov5q7l10v1490m190shake),
    DECODER_w_structure("qruov5q7l10v1490m190shake", der, SubjectPublicKeyInfo,
                        qruov5q7l10v1490m190shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_aes
    DECODER_w_structure("qruov5q31l3v324m114aes", der, PrivateKeyInfo,
                        qruov5q31l3v324m114aes),
    DECODER_w_structure("qruov5q31l3v324m114aes", der, SubjectPublicKeyInfo,
                        qruov5q31l3v324m114aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l3_shake
    DECODER_w_structure("qruov5q31l3v324m114shake", der, PrivateKeyInfo,
                        qruov5q31l3v324m114shake),
    DECODER_w_structure("qruov5q31l3v324m114shake", der, SubjectPublicKeyInfo,
                        qruov5q31l3v324m114shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_aes
    DECODER_w_structure("qruov5q31l10v1120m120aes", der, PrivateKeyInfo,
                        qruov5q31l10v1120m120aes),
    DECODER_w_structure("qruov5q31l10v1120m120aes", der, SubjectPublicKeyInfo,
                        qruov5q31l10v1120m120aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q31l10_shake
    DECODER_w_structure("qruov5q31l10v1120m120shake", der, PrivateKeyInfo,
                        qruov5q31l10v1120m120shake),
    DECODER_w_structure("qruov5q31l10v1120m120shake", der, SubjectPublicKeyInfo,
                        qruov5q31l10v1120m120shake),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_aes
    DECODER_w_structure("qruov5q127l3v306m105aes", der, PrivateKeyInfo,
                        qruov5q127l3v306m105aes),
    DECODER_w_structure("qruov5q127l3v306m105aes", der, SubjectPublicKeyInfo,
                        qruov5q127l3v306m105aes),
#endif
#ifdef OQS_ENABLE_SIG_qruov_5q127l3_shake
    DECODER_w_structure("qruov5q127l3v306m105shake", der, PrivateKeyInfo,
                        qruov5q127l3v306m105shake),
    DECODER_w_structure("qruov5q127l3v306m105shake", der, SubjectPublicKeyInfo,
                        qruov5q127l3v306m105shake),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl1
    DECODER_w_structure("sqisignlvl1", der, PrivateKeyInfo, sqisignlvl1),
    DECODER_w_structure("sqisignlvl1", der, SubjectPublicKeyInfo, sqisignlvl1),
    DECODER_w_structure("p256_sqisignlvl1", der, PrivateKeyInfo,
                        p256_sqisignlvl1),
    DECODER_w_structure("p256_sqisignlvl1", der, SubjectPublicKeyInfo,
                        p256_sqisignlvl1),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl3
    DECODER_w_structure("sqisignlvl3", der, PrivateKeyInfo, sqisignlvl3),
    DECODER_w_structure("sqisignlvl3", der, SubjectPublicKeyInfo, sqisignlvl3),
    DECODER_w_structure("p384_sqisignlvl3", der, PrivateKeyInfo,
                        p384_sqisignlvl3),
    DECODER_w_structure("p384_sqisignlvl3", der, SubjectPublicKeyInfo,
                        p384_sqisignlvl3),
#endif
#ifdef OQS_ENABLE_SIG_sqisign_lvl5
    DECODER_w_structure("sqisignlvl5", der, PrivateKeyInfo, sqisignlvl5),
    DECODER_w_structure("sqisignlvl5", der, SubjectPublicKeyInfo, sqisignlvl5),
    DECODER_w_structure("p521_sqisignlvl5", der, PrivateKeyInfo,
                        p521_sqisignlvl5),
    DECODER_w_structure("p521_sqisignlvl5", der, SubjectPublicKeyInfo,
                        p521_sqisignlvl5),
#endif
    ///// OQS_TEMPLATE_FRAGMENT_MAKE_END
