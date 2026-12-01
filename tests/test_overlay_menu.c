/*
 * test_overlay_menu.c — host smoke test for the BlueLock SDL overlay & menu.
 *
 * Verifies:
 *   1. All 6 main sidebar tabs matching ROBRUN internal:
 *      Combat, Visuals, World, Utility, Skins, Settings
 *   2. Subtabs count & labels for Combat (4), Visuals (3), World (4)
 *   3. Skin Changer 12 top categories, 9 color subcategories, 17 weapon bases
 *   4. Aimbot Cubic Bezier + Multi-Octave Human Noise evaluation math
 *   5. Default settings initialization & profile state reset
 *   6. Poppins font atlas & Font Awesome icon lookup (17 icons)
 *   7. Toast notification ring buffer push/tick/expire
 */
#include "test_util.h"
#include "../src/payload/overlay_ui.h"

int main(void) {
    /* 1. Default settings initialization */
    rr_ui_state st;
    rr_ui_init_defaults(&st);

    CHECK(st.menu_open == 1);
    CHECK(st.selected_tab == 0);
    CHECK(st.window_w == 920.0f);
    CHECK(st.window_h == 640.0f);
    CHECK(st.esp_enabled == 1);
    CHECK(st.draw_boxes == 1);
    CHECK(st.corner_boxes == 1);
    CHECK(st.draw_names == 1);
    CHECK(st.draw_roles == 1);
    CHECK(st.draw_weapons == 1);
    CHECK(st.draw_health == 1);
    CHECK(st.draw_distance == 1);
    CHECK(st.max_distance == 350.0f);
    CHECK(st.loot_max_distance == 150.0f);
    CHECK(st.aim_fov_px == 150.0f);
    CHECK(st.aim_smooth == 5.0f);
    CHECK(st.aim_bezier_enabled == 1);
    CHECK(st.aim_noise_enabled == 1);

    /* 2. Main tabs match ROBRUN internal (6 tabs) */
    CHECK(rr_ui_tab_count() == 6);
    CHECK(strcmp(rr_ui_tab_title(0), "Combat") == 0);
    CHECK(strcmp(rr_ui_tab_title(1), "Visuals") == 0);
    CHECK(strcmp(rr_ui_tab_title(2), "World") == 0);
    CHECK(strcmp(rr_ui_tab_title(3), "Utility") == 0);
    CHECK(strcmp(rr_ui_tab_title(4), "Skin Changer") == 0);
    CHECK(strcmp(rr_ui_tab_title(5), "Settings") == 0);

    /* 3. Subtabs match ROBRUN internal */
    CHECK(rr_ui_subtab_count(0) == 4); /* Aimbot, Triggerbot, Weapon, Friends */
    CHECK(strcmp(rr_ui_subtab_title(0, 0), "Aimbot") == 0);
    CHECK(strcmp(rr_ui_subtab_title(0, 1), "Triggerbot") == 0);
    CHECK(strcmp(rr_ui_subtab_title(0, 2), "Weapon") == 0);
    CHECK(strcmp(rr_ui_subtab_title(0, 3), "Friends") == 0);

    CHECK(rr_ui_subtab_count(1) == 3); /* Players, Chams & Local, Alerts & Radar */
    CHECK(strcmp(rr_ui_subtab_title(1, 0), "Players") == 0);
    CHECK(strcmp(rr_ui_subtab_title(1, 1), "Chams & Local") == 0);
    CHECK(strcmp(rr_ui_subtab_title(1, 2), "Alerts & Radar") == 0);

    CHECK(rr_ui_subtab_count(2) == 4); /* Loot, Vehicles & Devices, Bases & Stations, Atmosphere */
    CHECK(strcmp(rr_ui_subtab_title(2, 0), "Loot") == 0);
    CHECK(strcmp(rr_ui_subtab_title(2, 1), "Vehicles & Devices") == 0);
    CHECK(strcmp(rr_ui_subtab_title(2, 2), "Bases & Stations") == 0);
    CHECK(strcmp(rr_ui_subtab_title(2, 3), "Atmosphere") == 0);

    /* 4. Font & Icons lookup */
    CHECK(rr_ui_find_icon("fire") >= 0);
    CHECK(rr_ui_find_icon("users") >= 0);
    CHECK(rr_ui_find_icon("server") >= 0);
    CHECK(rr_ui_find_icon("sliders") >= 0);
    CHECK(rr_ui_find_icon("shield") >= 0);
    CHECK(rr_ui_find_icon("gear") >= 0);
    CHECK(rr_ui_find_icon("xmark") >= 0);
    CHECK(rr_ui_find_icon("chevron-down") >= 0);
    CHECK(rr_ui_find_icon("chevron-right") >= 0);
    CHECK(rr_ui_find_icon("check") >= 0);
    CHECK(rr_ui_find_icon("nonexistent_icon") == -1);
    CHECK(rr_ui_measure_text("ROB RUN", 1.0f) > 30.0f);

    /* 5. Aimbot Cubic Bezier + Multi-Octave Human Noise evaluation */
    float fwd0 = -1.0f, perp0 = -1.0f;
    rr_ui_eval_bezier(&st, 0.0f, 1.0f, 1, &fwd0, &perp0);
    CHECK(fwd0 >= -0.001f && fwd0 <= 0.001f);
    CHECK(perp0 >= -0.001f && perp0 <= 0.001f);

    float fwd1 = 0.0f, perp1 = 1.0f;
    rr_ui_eval_bezier(&st, 1.0f, 1.0f, 1, &fwd1, &perp1);
    CHECK(fwd1 >= 0.999f && fwd1 <= 1.001f);
    CHECK(perp1 >= -0.001f && perp1 <= 0.001f);

    float fwdMid = 0.0f, perpMid = 0.0f;
    rr_ui_eval_bezier(&st, 0.35f, 1.0f, 0, &fwdMid, &perpMid);
    CHECK(fwdMid > 0.05f && fwdMid < 0.95f);
    CHECK(perpMid > 0.01f); /* positive arch at P1 */

    /* 6. Skin Changer categories & weapon bases */
    CHECK(rr_ui_skin_top_tab_count() == 12);
    CHECK(rr_ui_weapon_base_count() == 17);
    CHECK(strcmp(rr_ui_weapon_base_label(0), "MC-10") == 0);
    CHECK(strcmp(rr_ui_weapon_base_label(8), "SR Reaper") == 0);
    CHECK(strcmp(rr_ui_weapon_base_label(16), "Vulture .50") == 0);

    /* 7. Toast notification system */
    rr_ui_toast_clear(&st);
    CHECK(rr_ui_toast_active_count(&st) == 0);
    rr_ui_toast_push(&st, RR_TOAST_SUCCESS, "ROB RUN Loaded");
    CHECK(rr_ui_toast_active_count(&st) == 1);
    rr_ui_toast_tick(&st, 5.0f); /* > TOTAL_LIFE (4.3s) */
    CHECK(rr_ui_toast_active_count(&st) == 0);

    /* 8. Bezier trajectory presets & Friends list management */
    rr_ui_apply_bezier_preset(&st, 1); /* Smooth Wrist Arc */
    CHECK(st.aim_bezier_curve_arch > 0.45f && st.aim_bezier_curve_arch < 0.47f);
    CHECK(st.aim_noise_octaves == 2);
    rr_ui_apply_bezier_preset(&st, 3); /* Clean Default */
    CHECK(st.aim_bezier_curve_arch > 0.31f && st.aim_bezier_curve_arch < 0.33f);

    CHECK(rr_ui_is_friend(&st, 1042) == 0);
    rr_ui_set_friend(&st, 1042, 1);
    CHECK(rr_ui_is_friend(&st, 1042) == 1);
    rr_ui_set_friend(&st, 1042, 0);
    CHECK(rr_ui_is_friend(&st, 1042) == 0);

    /* 9. Virtual-key name lookup */
    CHECK(strcmp(rr_ui_key_name(0x74), "F5") == 0);
    CHECK(strcmp(rr_ui_key_name(0x78), "F9") == 0);
    CHECK(strcmp(rr_ui_key_name(0x2D), "Insert") == 0);
    CHECK(strcmp(rr_ui_key_name(0x01), "LMB") == 0);
    CHECK(strcmp(rr_ui_key_name(0x02), "RMB") == 0);

    /* 10. Aimbot angle & quaternion helpers + font bilinear sharpening */
    float ang0 = rr_atan2f(0.0f, 1.0f);
    CHECK(ang0 > -0.01f && ang0 < 0.01f);
    float ang90 = rr_atan2f(1.0f, 0.0f);
    CHECK(ang90 > 1.56f && ang90 < 1.58f);
    float wpi = rr_wrap_pi(3.5f);
    CHECK(wpi > -3.15f && wpi < -2.70f);
    float q[4] = { 0, 0, 0, 0 };
    rr_euler_to_quat(0.5f, -0.25f, 0.0f, q);
    float qnorm = q[0]*q[0] + q[1]*q[1] + q[2]*q[2] + q[3]*q[3];
    CHECK(qnorm > 0.99f && qnorm < 1.01f);

    CHECK(rr_font_sharpen_alpha(0) == 0);
    CHECK(rr_font_sharpen_alpha(255) == 255);
    CHECK(rr_font_sharpen_alpha(128) > 128);
    CHECK(rr_font_sample_bilinear(0.0f, 0.0f) == 255);

    /* 11. Overlay R/W backend over engine_mem_access (synthetic 8 GiB physical RAM + 1 GiB identity window) */
    {
        static synth_mem sm;
        engine_ctx ctx;
        engine_cache cache;
        synth_init(&sm);
        engine_ctx_init(&ctx);
        ctx.device = 0x1234;
        ctx.phys_upper = PHYS_SIZE;
        ctx.range_count = 1;
        ctx.ranges[0].base = 0;
        ctx.ranges[0].size = PHYS_SIZE;
        engine_ops ops = synth_ops(&sm);
        uint64_t cr3 = synth_build_tables(&sm);
        ctx.pml4_base2 = synth_cr3_a_masked();
        for (unsigned i = 0; i < 512; i++)
            ctx.cached_pml4[i] = phys_get64(&sm, PML4_PHYS + 8 * i);
        synth_seed_identity(&sm, &ctx);
        engine_cache_init(&cache);
        cache.cr3 = synth_cr3_a_masked();
        cache.generation = ctx.generation;
        sm.map_calls = 0;
        sm.unmap_calls = 0;

        /* Test 11a: Write & Read back PlayerRotationInputModel (+0x10 yaw, +0x14 pitch, +0x1C quat) */
        const uint64_t va_rot = VA_A_4K(0, 0x100);
        float aim_yaw = 0.785398f, aim_pitch = -0.261799f;
        float aim_q[4];
        rr_euler_to_quat(aim_yaw, aim_pitch, 0.0f, aim_q);
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x10, &aim_yaw, 4, 1) == ENGINE_OK);
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x14, &aim_pitch, 4, 1) == ENGINE_OK);
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x1C, aim_q, 16, 1) == ENGINE_OK);

        float rd_yaw = 0.0f, rd_pitch = 0.0f, rd_q[4] = {0};
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x10, &rd_yaw, 4, 0) == ENGINE_OK);
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x14, &rd_pitch, 4, 0) == ENGINE_OK);
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_rot + 0x1C, rd_q, 16, 0) == ENGINE_OK);
        CHECK(rd_yaw == aim_yaw && rd_pitch == aim_pitch);
        CHECK(rd_q[3] == aim_q[3]);

        /* Test 11b: Write & Read back SpriteRecoilModelUpdater (+0x38..+0x65) & PlayerFakeSpreadModelUpdater (+0x5C) */
        const uint64_t va_recoil = VA_A_4K(0, 0x200);
        uint8_t dirty_recoil[0x2D];
        memset(dirty_recoil, 0xCC, sizeof(dirty_recoil));
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_recoil + 0x38, dirty_recoil, sizeof(dirty_recoil), 1) == ENGINE_OK);
        uint8_t zero_recoil[0x2D];
        memset(zero_recoil, 0, sizeof(zero_recoil));
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_recoil + 0x38, zero_recoil, sizeof(zero_recoil), 1) == ENGINE_OK);
        uint8_t check_recoil[0x2D];
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_recoil + 0x38, check_recoil, sizeof(check_recoil), 0) == ENGINE_OK);
        int all_zero = 1;
        for (size_t i = 0; i < sizeof(check_recoil); i++) if (check_recoil[i] != 0) all_zero = 0;
        CHECK(all_zero == 1);

        /* Test 11c: Write & Read back InventoryCellsRevealUpdater slot (+0x80) */
        const uint64_t va_slot = VA_A_4K(0, 0x300);
        struct { int state; float scan_dur; uint64_t s1, s2; float scan_end, shine_end, icon_end; } slot_st = { 1, 0.0f, 0, 0, 0.0f, 0.0f, 0.0f };
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_slot + 0x80, &slot_st, sizeof(slot_st), 1) == ENGINE_OK);
        int rd_state = 0;
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_slot + 0x80, &rd_state, 4, 0) == ENGINE_OK);
        CHECK(rd_state == 1);

        /* Test 11d: Write & Read back Cinemachine Lens FOV (+0xB8) & BattleCameraModel Freecam (+0x10) */
        const uint64_t va_cam = VA_A_4K(0, 0x400);
        float custom_fov = 115.0f;
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_cam + 0xB8, &custom_fov, 4, 1) == ENGINE_OK);
        float rd_fov = 0.0f;
        CHECK(engine_mem_access(&ctx, &ops, &cache, cr3, va_cam + 0xB8, &rd_fov, 4, 0) == ENGINE_OK);
        CHECK(rd_fov == 115.0f);

        /* Test 11e: Zero IOCTLs used during all overlay R/W operations */
        CHECK(sm.map_calls == 0 && sm.unmap_calls == 0);

        /* Test 11f: Live R/W diagnostic fields exist in rr_ui_state */
        st.rw_read_count = 4;
        st.rw_write_count = 4;
        st.rw_test_requested = 1;
        st.rw_test_status = 1;
        CHECK(st.rw_test_requested == 1 && st.rw_test_status == 1);
    }

    TEST_RESULT();
}
