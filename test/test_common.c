// SPDX-License-Identifier: Apache-2.0 AND MIT

#include "test_common.h"

#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <string.h>

///// OQS_TEMPLATE_FRAGMENT_HYBRID_SIG_ALGS_START

/** \brief List of hybrid signature algorithms. */
const char *kHybridSignatureAlgorithms[] = {
    "p256_mldsa44",
    "rsa3072_mldsa44",
    "p384_mldsa65",
    "p521_mldsa87",
    "p256_falcon512",
    "rsa3072_falcon512",
    "p256_falconpadded512",
    "rsa3072_falconpadded512",
    "p521_falcon1024",
    "p521_falconpadded1024",
    "p256_mayo1",
    "p256_mayo2",
    "p384_mayo3",
    "p521_mayo5",
    "p256_OV_Is",
    "p256_OV_Ip",
    "p384_OV_III",
    "p521_OV_V",
    "p256_OV_Is_pkc",
    "p256_OV_Ip_pkc",
    "p384_OV_III_pkc",
    "p521_OV_V_pkc",
    "p256_OV_Is_pkc_skc",
    "p256_OV_Ip_pkc_skc",
    "p384_OV_III_pkc_skc",
    "p521_OV_V_pkc_skc",
    "p256_snova2454",
    "p256_snova2454shake",
    "p256_snova2454esk",
    "p256_snova2454shakeesk",
    "p256_snova37172",
    "p256_snova37172shake",
    "p256_snova37172esk",
    "p256_snova37172shakeesk",
    "p256_snova2583",
    "p256_snova2583shake",
    "p256_snova2583esk",
    "p256_snova2583shakeesk",
    "p384_snova56252",
    "p384_snova56252shake",
    "p384_snova56252esk",
    "p384_snova56252shakeesk",
    "p384_snova49113",
    "p384_snova49113shake",
    "p384_snova49113esk",
    "p384_snova49113shakeesk",
    "p384_snova3784",
    "p384_snova3784shake",
    "p384_snova3784esk",
    "p384_snova3784shakeesk",
    "p384_snova2455",
    "p384_snova2455shake",
    "p384_snova2455esk",
    "p384_snova2455shakeesk",
    "p521_snova75332",
    "p521_snova75332shake",
    "p521_snova75332esk",
    "p521_snova75332shakeesk",
    "p521_snova66153",
    "p521_snova66153shake",
    "p521_snova66153esk",
    "p521_snova66153shakeesk",
    "p521_snova60104",
    "p521_snova60104shake",
    "p521_snova60104esk",
    "p521_snova60104shakeesk",
    "p521_snova2965",
    "p521_snova2965shake",
    "p521_snova2965esk",
    "p521_snova2965shakeesk",
    "p256_mqom2cat1gf2fastr5",
    "p256_mqom2cat1gf2fastr3",
    "p256_mqom2cat1gf2shortr5",
    "p256_mqom2cat1gf2shortr3",
    "p256_mqom2cat1gf16fastr5",
    "p256_mqom2cat1gf16fastr3",
    "p256_mqom2cat1gf16shortr5",
    "p256_mqom2cat1gf16shortr3",
    "p256_mqom2cat1gf256fastr5",
    "p256_mqom2cat1gf256fastr3",
    "p256_mqom2cat1gf256shortr5",
    "p256_mqom2cat1gf256shortr3",
    "p384_mqom2cat3gf2fastr5",
    "p384_mqom2cat3gf2fastr3",
    "p384_mqom2cat3gf2shortr5",
    "p384_mqom2cat3gf2shortr3",
    "p384_mqom2cat3gf16fastr5",
    "p384_mqom2cat3gf16fastr3",
    "p384_mqom2cat3gf16shortr5",
    "p384_mqom2cat3gf16shortr3",
    "p384_mqom2cat3gf256fastr5",
    "p384_mqom2cat3gf256fastr3",
    "p384_mqom2cat3gf256shortr5",
    "p384_mqom2cat3gf256shortr3",
    "p521_mqom2cat5gf2fastr5",
    "p521_mqom2cat5gf2fastr3",
    "p521_mqom2cat5gf2shortr5",
    "p521_mqom2cat5gf2shortr3",
    "p521_mqom2cat5gf16fastr5",
    "p521_mqom2cat5gf16fastr3",
    "p521_mqom2cat5gf16shortr5",
    "p521_mqom2cat5gf16shortr3",
    "p521_mqom2cat5gf256fastr5",
    "p521_mqom2cat5gf256fastr3",
    "p521_mqom2cat5gf256shortr5",
    "p521_mqom2cat5gf256shortr3",
    "p256_sqisignlvl1",
    "p384_sqisignlvl3",
    "p521_sqisignlvl5",
    NULL,
};
///// OQS_TEMPLATE_FRAGMENT_HYBRID_SIG_ALGS_END

typedef struct {
    char *oqsname;
    char *alg_name;
} oqs_naming_dict;

///// OQS_TEMPLATE_FRAGMENT_CTX_STR_SIG_ALGS_START

#define SIGS_DICT_LEN 270

/** \brief Mapping of signature algorithm with PQ naming in liboqs */
oqs_naming_dict kOQSNameMapSignatureAlgorithms[SIGS_DICT_LEN] = {

    {OQS_SIG_alg_ml_dsa_44, "mldsa44"},
    {OQS_SIG_alg_ml_dsa_44, "p256_mldsa44"},
    {OQS_SIG_alg_ml_dsa_44, "rsa3072_mldsa44"},
    {OQS_SIG_alg_ml_dsa_65, "mldsa65"},
    {OQS_SIG_alg_ml_dsa_65, "p384_mldsa65"},
    {OQS_SIG_alg_ml_dsa_87, "mldsa87"},
    {OQS_SIG_alg_ml_dsa_87, "p521_mldsa87"},
    {OQS_SIG_alg_falcon_512, "falcon512"},
    {OQS_SIG_alg_falcon_512, "p256_falcon512"},
    {OQS_SIG_alg_falcon_512, "rsa3072_falcon512"},
    {OQS_SIG_alg_falcon_padded_512, "falconpadded512"},
    {OQS_SIG_alg_falcon_padded_512, "p256_falconpadded512"},
    {OQS_SIG_alg_falcon_padded_512, "rsa3072_falconpadded512"},
    {OQS_SIG_alg_falcon_1024, "falcon1024"},
    {OQS_SIG_alg_falcon_1024, "p521_falcon1024"},
    {OQS_SIG_alg_falcon_padded_1024, "falconpadded1024"},
    {OQS_SIG_alg_falcon_padded_1024, "p521_falconpadded1024"},
    {OQS_SIG_alg_mayo_1, "mayo1"},
    {OQS_SIG_alg_mayo_1, "p256_mayo1"},
    {OQS_SIG_alg_mayo_2, "mayo2"},
    {OQS_SIG_alg_mayo_2, "p256_mayo2"},
    {OQS_SIG_alg_mayo_3, "mayo3"},
    {OQS_SIG_alg_mayo_3, "p384_mayo3"},
    {OQS_SIG_alg_mayo_5, "mayo5"},
    {OQS_SIG_alg_mayo_5, "p521_mayo5"},
    {OQS_SIG_alg_cross_rsdp_128_balanced, "CROSSrsdp128balanced"},
    {OQS_SIG_alg_uov_ov_Is, "OV_Is"},
    {OQS_SIG_alg_uov_ov_Is, "p256_OV_Is"},
    {OQS_SIG_alg_uov_ov_Ip, "OV_Ip"},
    {OQS_SIG_alg_uov_ov_Ip, "p256_OV_Ip"},
    {OQS_SIG_alg_uov_ov_III, "OV_III"},
    {OQS_SIG_alg_uov_ov_III, "p384_OV_III"},
    {OQS_SIG_alg_uov_ov_V, "OV_V"},
    {OQS_SIG_alg_uov_ov_V, "p521_OV_V"},
    {OQS_SIG_alg_uov_ov_Is_pkc, "OV_Is_pkc"},
    {OQS_SIG_alg_uov_ov_Is_pkc, "p256_OV_Is_pkc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc, "OV_Ip_pkc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc, "p256_OV_Ip_pkc"},
    {OQS_SIG_alg_uov_ov_III_pkc, "OV_III_pkc"},
    {OQS_SIG_alg_uov_ov_III_pkc, "p384_OV_III_pkc"},
    {OQS_SIG_alg_uov_ov_V_pkc, "OV_V_pkc"},
    {OQS_SIG_alg_uov_ov_V_pkc, "p521_OV_V_pkc"},
    {OQS_SIG_alg_uov_ov_Is_pkc_skc, "OV_Is_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Is_pkc_skc, "p256_OV_Is_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc_skc, "OV_Ip_pkc_skc"},
    {OQS_SIG_alg_uov_ov_Ip_pkc_skc, "p256_OV_Ip_pkc_skc"},
    {OQS_SIG_alg_uov_ov_III_pkc_skc, "OV_III_pkc_skc"},
    {OQS_SIG_alg_uov_ov_III_pkc_skc, "p384_OV_III_pkc_skc"},
    {OQS_SIG_alg_uov_ov_V_pkc_skc, "OV_V_pkc_skc"},
    {OQS_SIG_alg_uov_ov_V_pkc_skc, "p521_OV_V_pkc_skc"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4, "snova2454"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4, "p256_snova2454"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE, "snova2454shake"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE, "p256_snova2454shake"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_esk, "snova2454esk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_esk, "p256_snova2454esk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE_esk, "snova2454shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE_esk, "p256_snova2454shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2, "snova37172"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2, "p256_snova37172"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_SHAKE, "snova37172shake"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_SHAKE, "p256_snova37172shake"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_esk, "snova37172esk"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_esk, "p256_snova37172esk"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_SHAKE_esk, "snova37172shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_37_17_2_SHAKE_esk, "p256_snova37172shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3, "snova2583"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3, "p256_snova2583"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_SHAKE, "snova2583shake"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_SHAKE, "p256_snova2583shake"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_esk, "snova2583esk"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_esk, "p256_snova2583esk"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_SHAKE_esk, "snova2583shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_25_8_3_SHAKE_esk, "p256_snova2583shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2, "snova56252"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2, "p384_snova56252"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_SHAKE, "snova56252shake"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_SHAKE, "p384_snova56252shake"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_esk, "snova56252esk"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_esk, "p384_snova56252esk"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_SHAKE_esk, "snova56252shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_56_25_2_SHAKE_esk, "p384_snova56252shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3, "snova49113"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3, "p384_snova49113"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_SHAKE, "snova49113shake"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_SHAKE, "p384_snova49113shake"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_esk, "snova49113esk"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_esk, "p384_snova49113esk"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_SHAKE_esk, "snova49113shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_49_11_3_SHAKE_esk, "p384_snova49113shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4, "snova3784"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4, "p384_snova3784"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_SHAKE, "snova3784shake"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_SHAKE, "p384_snova3784shake"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_esk, "snova3784esk"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_esk, "p384_snova3784esk"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_SHAKE_esk, "snova3784shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_37_8_4_SHAKE_esk, "p384_snova3784shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5, "snova2455"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5, "p384_snova2455"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_SHAKE, "snova2455shake"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_SHAKE, "p384_snova2455shake"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_esk, "snova2455esk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_esk, "p384_snova2455esk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_SHAKE_esk, "snova2455shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_24_5_5_SHAKE_esk, "p384_snova2455shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2, "snova75332"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2, "p521_snova75332"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_SHAKE, "snova75332shake"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_SHAKE, "p521_snova75332shake"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_esk, "snova75332esk"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_esk, "p521_snova75332esk"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_SHAKE_esk, "snova75332shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_75_33_2_SHAKE_esk, "p521_snova75332shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3, "snova66153"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3, "p521_snova66153"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_SHAKE, "snova66153shake"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_SHAKE, "p521_snova66153shake"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_esk, "snova66153esk"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_esk, "p521_snova66153esk"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_SHAKE_esk, "snova66153shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_66_15_3_SHAKE_esk, "p521_snova66153shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4, "snova60104"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4, "p521_snova60104"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_SHAKE, "snova60104shake"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_SHAKE, "p521_snova60104shake"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_esk, "snova60104esk"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_esk, "p521_snova60104esk"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_SHAKE_esk, "snova60104shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_60_10_4_SHAKE_esk, "p521_snova60104shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5, "snova2965"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5, "p521_snova2965"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_SHAKE, "snova2965shake"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_SHAKE, "p521_snova2965shake"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_esk, "snova2965esk"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_esk, "p521_snova2965esk"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_SHAKE_esk, "snova2965shakeesk"},
    {OQS_SIG_alg_snova_SNOVA_29_6_5_SHAKE_esk, "p521_snova2965shakeesk"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_128s, "slhdsasha2128s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_128f, "slhdsasha2128f"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_192s, "slhdsasha2192s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_192f, "slhdsasha2192f"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_256s, "slhdsasha2256s"},
    {OQS_SIG_alg_slh_dsa_pure_sha2_256f, "slhdsasha2256f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_128s, "slhdsashake128s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_128f, "slhdsashake128f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_192s, "slhdsashake192s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_192f, "slhdsashake192f"},
    {OQS_SIG_alg_slh_dsa_pure_shake_256s, "slhdsashake256s"},
    {OQS_SIG_alg_slh_dsa_pure_shake_256f, "slhdsashake256f"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_fast_r5, "mqom2cat1gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_fast_r5, "p256_mqom2cat1gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_fast_r3, "mqom2cat1gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_fast_r3, "p256_mqom2cat1gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_short_r5, "mqom2cat1gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_short_r5, "p256_mqom2cat1gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_short_r3, "mqom2cat1gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf2_short_r3, "p256_mqom2cat1gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_fast_r5, "mqom2cat1gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_fast_r5, "p256_mqom2cat1gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_fast_r3, "mqom2cat1gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_fast_r3, "p256_mqom2cat1gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_short_r5, "mqom2cat1gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_short_r5, "p256_mqom2cat1gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_short_r3, "mqom2cat1gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf16_short_r3, "p256_mqom2cat1gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_fast_r5, "mqom2cat1gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_fast_r5, "p256_mqom2cat1gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_fast_r3, "mqom2cat1gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_fast_r3, "p256_mqom2cat1gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_short_r5, "mqom2cat1gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_short_r5, "p256_mqom2cat1gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_short_r3, "mqom2cat1gf256shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat1_gf256_short_r3, "p256_mqom2cat1gf256shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_fast_r5, "mqom2cat3gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_fast_r5, "p384_mqom2cat3gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_fast_r3, "mqom2cat3gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_fast_r3, "p384_mqom2cat3gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_short_r5, "mqom2cat3gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_short_r5, "p384_mqom2cat3gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_short_r3, "mqom2cat3gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf2_short_r3, "p384_mqom2cat3gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_fast_r5, "mqom2cat3gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_fast_r5, "p384_mqom2cat3gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_fast_r3, "mqom2cat3gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_fast_r3, "p384_mqom2cat3gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_short_r5, "mqom2cat3gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_short_r5, "p384_mqom2cat3gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_short_r3, "mqom2cat3gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf16_short_r3, "p384_mqom2cat3gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_fast_r5, "mqom2cat3gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_fast_r5, "p384_mqom2cat3gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_fast_r3, "mqom2cat3gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_fast_r3, "p384_mqom2cat3gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_short_r5, "mqom2cat3gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_short_r5, "p384_mqom2cat3gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_short_r3, "mqom2cat3gf256shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat3_gf256_short_r3, "p384_mqom2cat3gf256shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_fast_r5, "mqom2cat5gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_fast_r5, "p521_mqom2cat5gf2fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_fast_r3, "mqom2cat5gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_fast_r3, "p521_mqom2cat5gf2fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_short_r5, "mqom2cat5gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_short_r5, "p521_mqom2cat5gf2shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_short_r3, "mqom2cat5gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf2_short_r3, "p521_mqom2cat5gf2shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_fast_r5, "mqom2cat5gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_fast_r5, "p521_mqom2cat5gf16fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_fast_r3, "mqom2cat5gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_fast_r3, "p521_mqom2cat5gf16fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_short_r5, "mqom2cat5gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_short_r5, "p521_mqom2cat5gf16shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_short_r3, "mqom2cat5gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf16_short_r3, "p521_mqom2cat5gf16shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_fast_r5, "mqom2cat5gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_fast_r5, "p521_mqom2cat5gf256fastr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_fast_r3, "mqom2cat5gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_fast_r3, "p521_mqom2cat5gf256fastr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_short_r5, "mqom2cat5gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_short_r5, "p521_mqom2cat5gf256shortr5"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_short_r3, "mqom2cat5gf256shortr3"},
    {OQS_SIG_alg_mqom_mqom2_cat5_gf256_short_r3, "p521_mqom2cat5gf256shortr3"},
    {OQS_SIG_alg_faest_128s, "faest128s"},
    {OQS_SIG_alg_faest_128f, "faest128f"},
    {OQS_SIG_alg_faest_192s, "faest192s"},
    {OQS_SIG_alg_faest_192f, "faest192f"},
    {OQS_SIG_alg_faest_256s, "faest256s"},
    {OQS_SIG_alg_faest_256f, "faest256f"},
    {OQS_SIG_alg_faest_em_128s, "faestem128s"},
    {OQS_SIG_alg_faest_em_128f, "faestem128f"},
    {OQS_SIG_alg_faest_em_192s, "faestem192s"},
    {OQS_SIG_alg_faest_em_192f, "faestem192f"},
    {OQS_SIG_alg_faest_em_256s, "faestem256s"},
    {OQS_SIG_alg_faest_em_256f, "faestem256f"},
    {OQS_SIG_alg_sdith_cat1_short, "sdithcat1short"},
    {OQS_SIG_alg_sdith_cat1_fast, "sdithcat1fast"},
    {OQS_SIG_alg_sdith_cat3_short, "sdithcat3short"},
    {OQS_SIG_alg_sdith_cat3_fast, "sdithcat3fast"},
    {OQS_SIG_alg_sdith_cat5_short, "sdithcat5short"},
    {OQS_SIG_alg_sdith_cat5_fast, "sdithcat5fast"},
    {OQS_SIG_alg_qruov_1q7l10_aes, "qruov1q7l10v740m100aes"},
    {OQS_SIG_alg_qruov_1q7l10_shake, "qruov1q7l10v740m100shake"},
    {OQS_SIG_alg_qruov_1q31l3_aes, "qruov1q31l3v165m60aes"},
    {OQS_SIG_alg_qruov_1q31l3_shake, "qruov1q31l3v165m60shake"},
    {OQS_SIG_alg_qruov_1q31l10_aes, "qruov1q31l10v600m70aes"},
    {OQS_SIG_alg_qruov_1q31l10_shake, "qruov1q31l10v600m70shake"},
    {OQS_SIG_alg_qruov_1q127l3_aes, "qruov1q127l3v156m54aes"},
    {OQS_SIG_alg_qruov_1q127l3_shake, "qruov1q127l3v156m54shake"},
    {OQS_SIG_alg_qruov_3q7l10_aes, "qruov3q7l10v1100m140aes"},
    {OQS_SIG_alg_qruov_3q7l10_shake, "qruov3q7l10v1100m140shake"},
    {OQS_SIG_alg_qruov_3q31l3_aes, "qruov3q31l3v246m87aes"},
    {OQS_SIG_alg_qruov_3q31l3_shake, "qruov3q31l3v246m87shake"},
    {OQS_SIG_alg_qruov_3q31l10_aes, "qruov3q31l10v890m100aes"},
    {OQS_SIG_alg_qruov_3q31l10_shake, "qruov3q31l10v890m100shake"},
    {OQS_SIG_alg_qruov_3q127l3_aes, "qruov3q127l3v228m78aes"},
    {OQS_SIG_alg_qruov_3q127l3_shake, "qruov3q127l3v228m78shake"},
    {OQS_SIG_alg_qruov_5q7l10_aes, "qruov5q7l10v1490m190aes"},
    {OQS_SIG_alg_qruov_5q7l10_shake, "qruov5q7l10v1490m190shake"},
    {OQS_SIG_alg_qruov_5q31l3_aes, "qruov5q31l3v324m114aes"},
    {OQS_SIG_alg_qruov_5q31l3_shake, "qruov5q31l3v324m114shake"},
    {OQS_SIG_alg_qruov_5q31l10_aes, "qruov5q31l10v1120m120aes"},
    {OQS_SIG_alg_qruov_5q31l10_shake, "qruov5q31l10v1120m120shake"},
    {OQS_SIG_alg_qruov_5q127l3_aes, "qruov5q127l3v306m105aes"},
    {OQS_SIG_alg_qruov_5q127l3_shake, "qruov5q127l3v306m105shake"},
    {OQS_SIG_alg_sqisign_lvl1, "sqisignlvl1"},
    {OQS_SIG_alg_sqisign_lvl1, "p256_sqisignlvl1"},
    {OQS_SIG_alg_sqisign_lvl3, "sqisignlvl3"},
    {OQS_SIG_alg_sqisign_lvl3, "p384_sqisignlvl3"},
    {OQS_SIG_alg_sqisign_lvl5, "sqisignlvl5"},
    {OQS_SIG_alg_sqisign_lvl5, "p521_sqisignlvl5"},
};
///// OQS_TEMPLATE_FRAGMENT_CTX_STR_SIG_ALGS_END

///// OQS_TEMPLATE_FRAGMENT_HYBRID_KEM_ALGS_START

/** \brief List of hybrid KEMs. */
const char *kHybridKEMAlgorithms[] = {
    "p256_efrodo640aes",   "x25519_efrodo640aes",
    "p256_efrodo640shake", "x25519_efrodo640shake",
    "p384_efrodo976aes",   "x448_efrodo976aes",
    "p384_efrodo976shake", "x448_efrodo976shake",
    "p521_efrodo1344aes",  "p521_efrodo1344shake",
    "p256_frodo640aes",    "x25519_frodo640aes",
    "p256_frodo640shake",  "x25519_frodo640shake",
    "p384_frodo976aes",    "x448_frodo976aes",
    "p384_frodo976shake",  "x448_frodo976shake",
    "p521_frodo1344aes",   "p521_frodo1344shake",
    "SecP256r1MLKEM512",   "x25519_mlkem512",
    "bp256_mlkem512",      "p384_mlkem768",
    "x448_mlkem768",       "bp384_mlkem768",
    "X25519MLKEM768",      "SecP256r1MLKEM768",
    "p521_mlkem1024",      "SecP384r1MLKEM1024",
    "bp512_mlkem1024",     "p256_bikel1",
    "x25519_bikel1",       "p384_bikel3",
    "x448_bikel3",         "p521_bikel5",
    "p256_hqc1",           "x25519_hqc1",
    "p384_hqc3",           "x448_hqc3",
    "p521_hqc5",           NULL,
}; ///// OQS_TEMPLATE_FRAGMENT_HYBRID_KEM_ALGS_END

void hexdump(const void *ptr, size_t len) {
    const unsigned char *p = ptr;
    size_t i, j;

    for (i = 0; i < len; i += j) {
        for (j = 0; j < 16 && i + j < len; j++)
            fprintf(stderr, "%s%02x", j ? "" : " ", p[i + j]);
    }
    fprintf(stderr, "\n");
}

#define MIN(X, Y) (((X) < (Y)) ? (X) : (Y))
int alg_is_enabled(const char *algname) {
    char *alglist = getenv("OQS_SKIP_TESTS");
    char *comma = NULL;
    char totest[200];

    if (alglist == NULL)
        return 1;

    while ((comma = strchr(alglist, ','))) {
        memcpy(totest, alglist, MIN(200, comma - alglist));
        totest[comma - alglist] = '\0';
        if (strstr(algname, totest))
            return 0;
        alglist = comma + 1;
    }
    return strstr(algname, alglist) == NULL;
}

OSSL_PROVIDER *load_default_provider(OSSL_LIB_CTX *libctx) {
    OSSL_PROVIDER *provider;
    T((provider = OSSL_PROVIDER_load(libctx, "default")));
    return provider;
}

#ifdef OQS_PROVIDER_STATIC
#define OQS_PROVIDER_ENTRYPOINT_NAME oqs_provider_init
#else
#define OQS_PROVIDER_ENTRYPOINT_NAME OSSL_provider_init
#endif // ifdef OQS_PROVIDER_STATIC

#ifndef OQS_PROVIDER_STATIC

/* Loads the oqs-provider from a shared module (.so). */
void load_oqs_provider(OSSL_LIB_CTX *libctx, const char *modulename,
                       const char *configfile) {
    T(OSSL_LIB_CTX_load_config(libctx, configfile));
    T(OSSL_PROVIDER_available(libctx, modulename));
}

#else

extern OSSL_provider_init_fn OQS_PROVIDER_ENTRYPOINT_NAME;

/* Loads the statically linked oqs-provider. */
void load_oqs_provider(OSSL_LIB_CTX *libctx, const char *modulename,
                       const char *configfile) {
    (void)configfile;
    T(OSSL_PROVIDER_add_builtin(libctx, modulename,
                                OQS_PROVIDER_ENTRYPOINT_NAME));
    T(OSSL_PROVIDER_load(libctx, "default"));
}

#endif // ifndef OQS_PROVIDER_STATIC

/** \brief Indicates if a string is in a given list of strings.
 *
 * \param list List of strings.
 * \param s String to test.
 *
 * \return 1 if `s` is in `list`, else 0. */
static int is_string_in_list(const char **list, const char *s) {
    for (; *list != NULL && strcmp(*list, s) != 0; ++list)
        ;
    if (*list != NULL) {
        return 1;
    }
    return 0;
}

int is_signature_algorithm_hybrid(const char *_alg_) {
    return is_string_in_list(kHybridSignatureAlgorithms, _alg_);
}

int is_kem_algorithm_hybrid(const char *_alg_) {
    return is_string_in_list(kHybridKEMAlgorithms, _alg_);
}

#if defined OQS_VERSION_MINOR &&                                               \
    (OQS_VERSION_MAJOR > 0 || OQS_VERSION_MINOR >= 14)
int does_signature_algorithm_support_ctx_str(const char *_alg_) {
    for (unsigned int i = 0; i < SIGS_DICT_LEN; i++) {
        if (strcmp(kOQSNameMapSignatureAlgorithms[i].alg_name, _alg_) == 0)
            return OQS_SIG_supports_ctx_str(
                kOQSNameMapSignatureAlgorithms[i].oqsname);
    }
    return 0;
}
#endif

int get_param_octet_string(const EVP_PKEY *key, const char *param_name,
                           uint8_t **buf, size_t *buf_len) {
    *buf = NULL;
    *buf_len = 0;
    int ret = -1;

    if (EVP_PKEY_get_octet_string_param(key, param_name, NULL, 0, buf_len) !=
        1) {
        fprintf(stderr,
                cRED
                "`EVP_PKEY_get_octet_string_param` failed with param `%s`: ",
                param_name);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
        goto out;
    }
    if (!(*buf = malloc(*buf_len))) {
        fprintf(stderr, "failed to allocate %#zx byte(s)\n", *buf_len);
        goto out;
    }
    if (EVP_PKEY_get_octet_string_param(key, param_name, *buf, *buf_len,
                                        buf_len) != 1) {
        fprintf(stderr,
                cRED
                "`EVP_PKEY_get_octet_string_param` failed with param `%s`: ",
                param_name);
        ERR_print_errors_fp(stderr);
        fputs(cNORM "\n", stderr);
        free(*buf);
        *buf = NULL;
    } else {
        ret = 0;
    }

out:
    return ret;
}
