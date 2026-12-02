/*
 * test_features_diag.c — host smoke test for the payload diagnostic record.
 *
 * Build:  cc -DFDIAG_HOST_TEST -I../src/payload test_features_diag.c ../src/payload/features_diag.c -o test_features_diag
 * Run:    ./test_features_diag
 *
 * Covers the pure logic that decides what the on-disk report says, which is the
 * only thing a remote audit can rely on:
 *   1. layout stability (magic/version/size/checksum round-trip)
 *   2. repeated failures of the same VA collapse into one slot with a count
 *   3. the failure ring saturates without overflowing
 *   4. the name census hashes and truncates deterministically
 *   5. the record is written and can be read back with a valid checksum
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "features_diag.h"

static int g_failed;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
            g_failed++;                                                        \
        }                                                                      \
    } while (0)

static void test_layout(void)
{
    fdiag_reset();

    /* The host reader addresses the record by these offsets; pin them. */
    CHECK(sizeof(fdiag_fail_t) == 32);
    CHECK(sizeof(fdiag_name_t) == 64);
    CHECK(offsetof(fdiag_record_t, magic)        == 0);
    CHECK(offsetof(fdiag_record_t, version)      == 8);
    CHECK(offsetof(fdiag_record_t, size)         == 12);
    CHECK(offsetof(fdiag_record_t, checksum)     == 16);
    CHECK(offsetof(fdiag_record_t, verdict)      == 20);
    CHECK(offsetof(fdiag_record_t, target_pid)   == 24);
    CHECK(offsetof(fdiag_record_t, chain_stage)  == 28);
    CHECK(offsetof(fdiag_record_t, mm_runs)      == 32);
    CHECK(offsetof(fdiag_record_t, self_cr3)     == 40);
    CHECK(offsetof(fdiag_record_t, target_cr3)   == 48);
    CHECK(offsetof(fdiag_record_t, mod_up)       == 56);
    CHECK(offsetof(fdiag_record_t, mod_ga)       == 64);
    CHECK(offsetof(fdiag_record_t, gom)          == 72);
    CHECK(offsetof(fdiag_record_t, cam)          == 80);
    CHECK(offsetof(fdiag_record_t, ue_go)        == 88);
    CHECK(offsetof(fdiag_record_t, ue_comp)      == 96);
    CHECK(offsetof(fdiag_record_t, phys_upper)   == 104);
    CHECK(offsetof(fdiag_record_t, identity_va)  == 112);
    CHECK(offsetof(fdiag_record_t, identity_size)== 120);
    CHECK(offsetof(fdiag_record_t, list_nodes)   == 128);
    CHECK(offsetof(fdiag_record_t, list_ue_match)== 152);
    CHECK(offsetof(fdiag_record_t, name_count)   == 160);
    CHECK(offsetof(fdiag_record_t, fails)        == 184);
    CHECK(offsetof(fdiag_record_t, names)        == 184 + 64 * 32);
    CHECK(offsetof(fdiag_record_t, ue_klass)     == 184 + 64 * 32 + 96 * 64);
    CHECK(offsetof(fdiag_record_t, ue_klass_rva) == 184 + 64 * 32 + 96 * 64 + 8);
    CHECK(offsetof(fdiag_record_t, game_obj)     == 184 + 64 * 32 + 96 * 64 + 16);
    CHECK(offsetof(fdiag_record_t, probe_count)  == 184 + 64 * 32 + 96 * 64 + 24);
    CHECK(offsetof(fdiag_record_t, probe)        == 184 + 64 * 32 + 96 * 64 + 32);
    CHECK(sizeof(fdiag_record_t) == 184 + 64 * 32 + 96 * 64 + 32 + FDIAG_PROBE_SLOTS * 72);

    /* the host reader must never need to guess: size is recorded in-band */
    fdiag_set_mm_runs(5);
    fdiag_set_context(0x1111, 0x2222, 4242, 0x1200000000ull,
                      0x352440000000ull, 0x1BC0000000ull);
    fdiag_set_modules(0x7FF940670000ull, 0x7FF9375E0000ull, 0x277800D6590ull);
    fdiag_set_chain_stage(2);
    CHECK(fdiag_write() == 0);

    FILE* f = fopen("robrun_diag.bin", "rb");
    CHECK(f != NULL);
    if (!f) return;
    fdiag_record_t back;
    CHECK(fread(&back, 1, sizeof(back), f) == sizeof(back));
    fclose(f);

    CHECK(back.magic   == FDIAG_MAGIC);
    CHECK(back.version == FDIAG_VERSION);
    CHECK(back.size    == (uint32_t)sizeof(fdiag_record_t));
    CHECK(back.checksum == fdiag_checksum(&back));
    CHECK(back.target_pid == 4242);
    CHECK(back.mm_runs == 5);
    CHECK(back.identity_va == 0x352440000000ull);
    CHECK(back.gom == 0x277800D6590ull);
    CHECK(back.chain_stage == 2);
}

static void test_fail_collapse(void)
{
    fdiag_reset();
    fdiag_note_read_fail(0x277800D65B8ull, FDIAG_STAGE_PDPT, 0xFFFFFFFEu, 0xB39BA000ull);
    fdiag_note_read_fail(0x277800D65B8ull, FDIAG_STAGE_PDPT, 0xFFFFFFFEu, 0xB39BA000ull);
    fdiag_note_read_fail(0x277800D65B8ull, FDIAG_STAGE_PD,   0xFFFFFFFEu, 0xB39BA000ull);
    CHECK(g_rec_fail_count() == 1);          /* helper below */
    CHECK(g_rec_fail_total() == 3);
    CHECK(g_rec_fail(0)->count == 3);
    CHECK(g_rec_fail(0)->stage == FDIAG_STAGE_PD);   /* last stage wins */
}

static void test_fail_ring(void)
{
    fdiag_reset();
    for (uint32_t i = 0; i < FDIAG_FAIL_SLOTS + 40u; i++)
        fdiag_note_read_fail(0x1000000000ull + (uint64_t)i * 0x1000ull,
                             FDIAG_STAGE_PT, 0xFFFFFFFFu, 0xB39BA000ull);
    CHECK(g_rec_fail_count() == FDIAG_FAIL_SLOTS);
    CHECK(g_rec_fail_total() == FDIAG_FAIL_SLOTS + 40u);
    CHECK(g_rec_fail(FDIAG_FAIL_SLOTS - 1)->va ==
          0x1000000000ull + (uint64_t)(FDIAG_FAIL_SLOTS - 1) * 0x1000ull);
}

static void test_names(void)
{
    fdiag_reset();
    fdiag_chain_begin();
    fdiag_note_name(0x1000ull, "UnityEntry");
    fdiag_note_name(0x2000ull, "Main Camera");
    fdiag_note_name(0x3000ull, "");                 /* skipped */
    CHECK(g_rec_name_count() == 2);
    CHECK(strcmp(g_rec_name(0)->name, "UnityEntry") == 0);
    CHECK(g_rec_name(0)->len == 10);
    CHECK(g_rec_name(0)->name_hash == fdiag_fnv1a("UnityEntry", 10));
    CHECK(g_rec_name(1)->name_hash == fdiag_fnv1a("Main Camera", 11));

    char longname[128];
    memset(longname, 'A', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = 0;
    fdiag_note_name(0x4000ull, longname);
    CHECK(g_rec_name(2)->len == FDIAG_NAME_LEN - 1);
    CHECK(g_rec_name(2)->name[FDIAG_NAME_LEN - 1] == 0);
}

static void test_verdict_reset(void)
{
    /* A verdict must not outlive the chain pass that produced it: a stale
       NO_MODULES sitting next to live module bases sent a live audit down the
       wrong path. Every new pass starts from UNKNOWN and re-earns its verdict. */
    fdiag_reset();
    fdiag_set_verdict(FDIAG_VERDICT_ENTRY_ABSENT);
    fdiag_chain_begin();
    CHECK(g_rec_verdict() == FDIAG_VERDICT_UNKNOWN);

    /* and the new pass can then set its own verdict */
    fdiag_set_verdict(FDIAG_VERDICT_OK);
    CHECK(g_rec_verdict() == FDIAG_VERDICT_OK);
}

static void test_name_plausible(void)
{
    /* Real class names pass. */
    CHECK(fdiag_name_plausible("UnityEntry") == 1);
    CHECK(fdiag_name_plausible("BattleEntitiesUpdater") == 1);
    CHECK(fdiag_name_plausible("List`1") == 1);
    CHECK(fdiag_name_plausible("Text (TMP)") == 1);

    /* Garbage from a stale/garbage read must be rejected so it is never cached.
       This is the exact failure that poisoned the class cache and made a live
       chain report "UnityEntry not found" mid-session. */
    CHECK(fdiag_name_plausible("") == 0);
    CHECK(fdiag_name_plausible(NULL) == 0);
    CHECK(fdiag_name_plausible("\x01\x02\x03") == 0);
    CHECK(fdiag_name_plausible("\xeb\xd7\x35\xae\x1a") == 0);      /* high-bit bytes */
    CHECK(fdiag_name_plausible("\x00") == 0);

    char longname[64];
    memset(longname, 'A', sizeof(longname));
    longname[sizeof(longname) - 1] = 0;
    CHECK(fdiag_name_plausible(longname) == 0);   /* >= 48 chars: not a name */
    longname[47] = 0;
    CHECK(fdiag_name_plausible(longname) == 1);
}

int main(void)
{
    test_name_plausible();
    test_layout();
    test_fail_collapse();
    test_fail_ring();
    test_names();
    test_verdict_reset();
    remove("robrun_diag.bin");

    if (g_failed) { printf("%d check(s) failed\n", g_failed); return 1; }
    printf("test_features_diag: all checks passed\n");
    return 0;
}
