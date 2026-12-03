#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/common/il2cpp_meta.h"

#define ASSERT_TRUE(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); exit(1); } } while (0)
#define ASSERT_EQ_U64(a, b) do { unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); if (_a != _b) { fprintf(stderr, "FAIL %s:%d: %llu != %llu\n", __FILE__, __LINE__, _a, _b); exit(1); } } while (0)

static void wr_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void test_synthetic_v39(void) {
    uint8_t buf[2048];
    memset(buf, 0, sizeof(buf));

    /* v39 header */
    wr_u32(buf + 0x00, 0xFAB11BAFu);
    wr_u32(buf + 0x04, 39u);

    /* string table at 0x200 */
    const char strs[] =
        "\0"
        "Start\0"
        "UnityEntry\0"
        "Game\0"
        "GameModel\0"
        "Game.Battle\0"
        "BattleModel\0";
    uint32_t str_off = 0x200;
    uint32_t str_sz = (uint32_t)sizeof(strs);
    memcpy(buf + str_off, strs, str_sz);
    wr_u32(buf + 0x20, str_off);
    wr_u32(buf + 0x24, str_sz);

    /* 3 TypeDefinitions at 0x300, stride 82 */
    uint32_t td_off = 0x300;
    uint32_t stride = 82;
    uint32_t td_cnt = 3;
    wr_u32(buf + 0xEC, td_off);
    wr_u32(buf + 0xF0, td_cnt * stride);
    wr_u32(buf + 0xF4, td_cnt);

    /* [0] Start.UnityEntry */
    wr_u32(buf + td_off + 0 * stride + 0, 7);  /* "UnityEntry" */
    wr_u32(buf + td_off + 0 * stride + 4, 1);  /* "Start" */
    /* [1] Game.GameModel */
    wr_u32(buf + td_off + 1 * stride + 0, 23); /* "GameModel" */
    wr_u32(buf + td_off + 1 * stride + 4, 18); /* "Game" */
    /* [2] Game.Battle.BattleModel */
    wr_u32(buf + td_off + 2 * stride + 0, 45); /* "BattleModel" */
    wr_u32(buf + td_off + 2 * stride + 4, 33); /* "Game.Battle" */

    uint32_t ver = 0;
    int32_t idx[RR_KLASS_COUNT];
    int n = rr_il2cpp_parse_metadata_buf(buf, sizeof(buf), &ver, idx);
    ASSERT_EQ_U64(ver, 39);
    ASSERT_EQ_U64(n, 3);
    ASSERT_EQ_U64(idx[RR_K_UNITY_ENTRY], 0);
    ASSERT_EQ_U64(idx[RR_K_GAME_MODEL], 1);
    ASSERT_EQ_U64(idx[RR_K_BATTLE_MODEL], 2);
    ASSERT_TRUE(idx[RR_K_GAME] == -1);

    /* Bad sanity fails */
    wr_u32(buf + 0x00, 0xDEADBEEFu);
    ASSERT_TRUE(rr_il2cpp_parse_metadata_buf(buf, sizeof(buf), &ver, idx) < 0);
}

static uint8_t* load_file(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t* b = (uint8_t*)malloc((size_t)sz);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1, (size_t)sz, f) != (size_t)sz) {
        free(b);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return b;
}

static void test_real_dumps_if_present(void) {
    size_t len = 0;
    uint8_t* meta = load_file("/Users/youssi/Documents/Git/ROBRUN-RINGX/dumps/global-metadata.dat", &len);
    if (meta) {
        uint32_t ver = 0;
        int32_t idx[RR_KLASS_COUNT];
        int n = rr_il2cpp_parse_metadata_buf(meta, len, &ver, idx);
        ASSERT_EQ_U64(ver, 39);
        ASSERT_TRUE(n >= 8);
        ASSERT_EQ_U64(idx[RR_K_UNITY_ENTRY], 29454);
        ASSERT_EQ_U64(idx[RR_K_GAME], 29485);
        ASSERT_EQ_U64(idx[RR_K_GAME_MODEL], 29486);
        ASSERT_EQ_U64(idx[RR_K_BATTLE_MODEL], 5532);
        ASSERT_EQ_U64(idx[RR_K_BATTLE_ENTITIES_MODEL], 5522);
        ASSERT_EQ_U64(idx[RR_K_WORLD_ENTITIES_MODEL], 3347);
        ASSERT_EQ_U64(idx[RR_K_BATTLE_UPDATER], 5564);
        ASSERT_EQ_U64(idx[RR_K_BATTLE_ENTITIES_UPDATER], 5529);
        free(meta);
        printf("real global-metadata.dat verified (%d/%d classes)\n", n, RR_KLASS_COUNT);
    }

    uint8_t* ga = load_file("/Users/youssi/Documents/Git/ROBRUN-RINGX/dumps/GameAssembly.dll", &len);
    if (ga) {
        uint32_t rva = rr_il2cpp_find_type_info_table_rva_buf(ga, len);
        ASSERT_EQ_U64(rva, 0x86D94D0u);
        free(ga);
        printf("real GameAssembly.dll verified (s_TypeInfoDefinitionTable RVA=0x%X)\n", rva);
    }
}

int main(void) {
    test_synthetic_v39();
    test_real_dumps_if_present();
    printf("ALL_IL2CPP_META_TESTS_OK\n");
    return 0;
}
