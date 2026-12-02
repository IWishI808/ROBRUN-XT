/*
 * overlay_tabs.c — BlueLock 6-tab menu layout matching ROBRUN-RINGX internal,
 * SkinCardGrid visual showcase, and SDL overlay frame loop.
 * Included directly by gui.c.
 */

static void ui_fmt_str2(char* out, int cap, const char* prefix, const char* suffix) {
    int i = 0;
    if (prefix) while (*prefix && i < cap - 1) out[i++] = *prefix++;
    if (suffix) while (*suffix && i < cap - 1) out[i++] = *suffix++;
    out[i] = 0;
}

static void ui_fmt_int(char* out, int cap, const char* prefix, int val, const char* suffix) {
    int i = 0;
    if (prefix) while (*prefix && i < cap - 1) out[i++] = *prefix++;
    if (val < 0) { if (i < cap - 1) out[i++] = '-'; val = -val; }
    char tmp[16]; int t = 0;
    do { tmp[t++] = (char)('0' + (val % 10)); val /= 10; } while (val && t < 15);
    while (t && i < cap - 1) out[i++] = tmp[--t];
    if (suffix) while (*suffix && i < cap - 1) out[i++] = *suffix++;
    out[i] = 0;
}

/* Showcase skin catalog for visual card grid (100% standalone UI) */
static const rr_skin_preview_item g_skin_showcase[15] = {
    { "Cyber Phantom",   "Neon Spec",     "mc_10",      5, 0, 0.13f, 0.83f, 0.93f },
    { "Crimson Viper",   "Syndicate",     "kl_545",     4, 0, 0.94f, 0.27f, 0.27f },
    { "Obsidian Ghost",  "Stealth Ops",   "sr_reaper",  5, 0, 0.62f, 0.28f, 0.92f },
    { "Golden Cartel",   "Kingpin",       "rc_556",     5, 0, 0.95f, 0.65f, 0.12f },
    { "Arctic Zero",     "Frostbite",     "pdw_90",     3, 0, 0.15f, 0.62f, 0.95f },
    { "Emerald Enforcer","Tactical",      "starh",      3, 0, 0.16f, 0.78f, 0.42f },
    { "Cobalt Strike",   "Urban Division","dp_9",       2, 0, 0.20f, 0.55f, 0.90f },
    { "Apex Predator",   "Black Market",  "vulture_50", 5, 0, 0.96f, 0.52f, 0.10f },
    { "Void Runner",     "Nightfall",     "ap_scalar",  4, 0, 0.58f, 0.25f, 0.95f },
    { "Titanium Hex",    "Heavy Duty",    "lmg",        3, 0, 0.45f, 0.75f, 0.95f },
    { "Neon Pulse",      "Overdrive",     "jp_7",       4, 1, 0.13f, 0.92f, 0.98f },
    { "Blood Moon",      "Eclipse",       "drm_14",     5, 1, 0.95f, 0.22f, 0.32f },
    { "Toxic Hazard",    "Bio-Lab",       "harris_500", 3, 1, 0.35f, 0.92f, 0.42f },
    { "Royal Amethyst",  "Prestige",      "lbr_44",     4, 1, 0.75f, 0.38f, 0.98f },
    { "Solar Flare",     "Ignition",      "tag_12k",    5, 1, 1.00f, 0.72f, 0.18f }
};

static rr_color skin_rarity_color(int rarity) {
    switch (rarity) {
    case 5:  return (rr_color){ 0.95f, 0.65f, 0.12f, 1.0f }; /* Legendary Gold */
    case 4:  return (rr_color){ 0.62f, 0.28f, 0.92f, 1.0f }; /* Epic Purple */
    case 3:  return (rr_color){ 0.15f, 0.62f, 0.95f, 1.0f }; /* Rare Blue */
    case 2:  return (rr_color){ 0.16f, 0.78f, 0.42f, 1.0f }; /* Uncommon Green */
    default: return (rr_color){ 0.45f, 0.52f, 0.60f, 1.0f }; /* Common Slate */
    }
}

static int ui_skin_card_grid(int category, int selected_idx) {
    float avail_w = ui_cw();
    const int cols = 5;
    const float gap = 10.0f;
    float card_w = (avail_w - gap * (float)(cols - 1)) / (float)cols;
    float card_h = 128.0f;
    const int total_cards = 1 + 14; /* 1 Original + 14 showcase cards */
    const int total_rows = (total_cards + cols - 1) / cols;
    int clicked_res = -2;

    int is_color_cat = (category >= 5 && category <= 10) ||
                       category == 13 || category == 18 || category == 19;

    for (int row = 0; row < total_rows; row++) {
        float row_y = g_m.cursor_y;
        if (!ui_vis(row_y, card_h)) {
            g_m.cursor_y += card_h + gap;
            continue;
        }
        for (int col = 0; col < cols; col++) {
            int card_idx = row * cols + col;
            if (card_idx >= total_cards) break;
            float card_x = g_m.content_x + (float)col * (card_w + gap);
            int is_orig = (card_idx == 0);
            int opt_idx = is_orig ? -1 : (card_idx - 1);
            int is_sel  = (selected_idx == opt_idx);
            int hov     = ui_in_rect(card_x, row_y, card_w, card_h);

            rr_color bg_top = is_sel ? (rr_color){ 0.08f, 0.19f, 0.29f, 0.98f }
                                     : (hov ? (rr_color){ 0.11f, 0.15f, 0.22f, 0.98f }
                                            : (rr_color){ 0.07f, 0.09f, 0.14f, 0.96f });
            rr_color bg_bot = is_sel ? (rr_color){ 0.05f, 0.13f, 0.21f, 0.98f }
                                     : (hov ? (rr_color){ 0.08f, 0.11f, 0.17f, 0.98f }
                                            : (rr_color){ 0.05f, 0.065f, 0.105f, 0.96f });
            rdr_gradient_rect(card_x, row_y, card_w, card_h, bg_top, bg_bot, 1);

            float cx = card_x + card_w * 0.5f;
            if (is_orig) {
                float ow = ui_tw("(original)", 0.85f);
                ui_text(cx - ow * 0.5f, row_y + 38.0f, "(original)",
                        is_sel ? C_TEXT : C_TEXT_SEC, 0.85f, 0);
                float tw = ui_tw("Original Skin", 0.85f);
                ui_text(cx - tw * 0.5f, row_y + card_h - 26.0f, "Original Skin",
                        is_sel ? C_PRIMARY_GLOW : C_TEXT, 0.85f, 0);
                rdr_rect(card_x + 2.0f, row_y + card_h - 3.0f, card_w - 4.0f, 2.5f,
                         is_sel ? C_PRIMARY_GLOW : C_BORDER_HOVER);
                rdr_rect_outline(card_x, row_y, card_w, card_h, is_sel ? 1.8f : 1.0f,
                                 is_sel ? C_PRIMARY_GLOW : (hov ? C_BORDER_HOVER : C_BORDER));
            } else {
                const rr_skin_preview_item* it = &g_skin_showcase[opt_idx % 15];
                rr_color rcol = skin_rarity_color(it->rarity);
                float art_cy = row_y + 42.0f;
                rdr_circle(cx, art_cy, 25.0f, col_alpha(rcol, 0.12f), 16);

                if (is_color_cat || it->has_swatch) {
                    rr_color sw = { it->sr, it->sg, it->sb, 1.0f };
                    rdr_circle(cx, art_cy, 19.0f, sw, 18);
                    rdr_circle(cx - 5.0f, art_cy - 5.0f, 4.5f, (rr_color){ 1.0f, 1.0f, 1.0f, 0.28f }, 10);
                } else if (category == 1) {
                    /* Outfit torso silhouette */
                    rr_color suit = { rcol.r * 0.85f + 0.15f, rcol.g * 0.85f + 0.15f, rcol.b * 0.85f + 0.15f, 0.92f };
                    rr_color lapel = { suit.r * 0.55f, suit.g * 0.55f, suit.b * 0.55f, 0.95f };
                    rdr_rect(cx - 15.0f, art_cy - 15.0f, 30.0f, 26.0f, suit);
                    rdr_rect(cx - 22.0f, art_cy - 13.0f, 6.0f, 22.0f, lapel);
                    rdr_rect(cx + 16.0f, art_cy - 13.0f, 6.0f, 22.0f, lapel);
                    rdr_triangle(cx - 6.0f, art_cy - 15.0f, cx + 6.0f, art_cy - 15.0f,
                                 cx, art_cy - 3.0f, (rr_color){ 0.12f, 0.14f, 0.18f, 1.0f });
                } else if (category == 0) {
                    /* Weapon silhouette */
                    rr_color gun = { rcol.r * 0.7f + 0.3f, rcol.g * 0.7f + 0.3f, rcol.b * 0.7f + 0.3f, 0.95f };
                    rdr_rect(cx - 18.0f, art_cy - 6.0f, 26.0f, 7.0f, gun);
                    rdr_rect(cx + 8.0f,  art_cy - 5.0f, 14.0f, 3.5f, gun);
                    rdr_rect(cx - 24.0f, art_cy - 5.0f, 6.0f,  9.0f, col_alpha(gun, 0.75f));
                    rdr_rect(cx - 4.0f,  art_cy + 1.0f, 5.0f, 11.0f, col_alpha(gun, 0.70f));
                } else if (category == 11) {
                    /* Bag silhouette */
                    rr_color bag = { rcol.r * 0.75f + 0.2f, rcol.g * 0.75f + 0.2f, rcol.b * 0.75f + 0.2f, 0.92f };
                    rdr_rect(cx - 13.0f, art_cy - 12.0f, 26.0f, 28.0f, bag);
                    rdr_rect_outline(cx - 6.0f, art_cy - 17.0f, 12.0f, 6.0f, 1.5f, bag);
                } else {
                    /* Mask / Cosmetic emblem */
                    rr_color emb = { rcol.r * 0.8f + 0.2f, rcol.g * 0.8f + 0.2f, rcol.b * 0.8f + 0.2f, 0.92f };
                    rdr_circle(cx, art_cy, 16.0f, emb, 16);
                    rdr_circle(cx, art_cy, 8.5f, C_SURFACE, 12);
                }

                float stw = ui_tw(it->subtitle, 0.76f);
                ui_text(cx - stw * 0.5f, row_y + card_h - 41.0f, it->subtitle, C_TEXT_SEC, 0.76f, 0);
                float ntw = ui_tw(it->name, 0.82f);
                ui_text(cx - ntw * 0.5f, row_y + card_h - 25.0f, it->name,
                        is_sel ? C_PRIMARY_GLOW : C_TEXT, 0.82f, 0);

                rdr_rect(card_x + 2.0f, row_y + card_h - 3.5f, card_w - 4.0f, 3.0f, rcol);
                rdr_rect_outline(card_x, row_y, card_w, card_h, is_sel ? 1.8f : 1.0f,
                                 is_sel ? C_PRIMARY_GLOW : (hov ? C_BORDER_HOVER : C_BORDER));
                if (is_sel)
                    rdr_circle(card_x + card_w - 10.0f, row_y + 10.0f, 4.0f, C_PRIMARY_GLOW, 10);
            }
            if (hov && g_m.mclicked)
                clicked_res = opt_idx;
        }
        g_m.cursor_y += card_h + gap;
    }
    return clicked_res;
}

/* Sync role flags helper when Master Player ESP toggles change */
static void sync_role_boxes(int v)    { g_ui.role_robber.box = g_ui.role_police.box = g_ui.role_civilian.box = v; }
static void sync_role_skel(int v)     { g_ui.role_robber.skeleton = g_ui.role_police.skeleton = g_ui.role_civilian.skeleton = v; }
static void sync_role_head(int v)     { g_ui.role_robber.head_marker = g_ui.role_police.head_marker = g_ui.role_civilian.head_marker = v; }
static void sync_role_fov(int v)      { g_ui.role_robber.view_fov = g_ui.role_police.view_fov = g_ui.role_civilian.view_fov = v; }
static void sync_role_snap(int v)     { g_ui.role_robber.snapline = g_ui.role_police.snapline = g_ui.role_civilian.snapline = v; }
static void sync_role_name(int v)     { g_ui.role_robber.name = g_ui.role_police.name = g_ui.role_civilian.name = v; }
static void sync_role_badge(int v)    { g_ui.role_robber.role_badge = g_ui.role_police.role_badge = g_ui.role_civilian.role_badge = v; }
static void sync_role_hp(int v)       { g_ui.role_robber.health = g_ui.role_police.health = g_ui.role_civilian.health = v; }
static void sync_role_armor(int v)    { g_ui.role_robber.armor = g_ui.role_police.armor = g_ui.role_civilian.armor = v; }
static void sync_role_wpn(int v)      { g_ui.role_robber.weapon = g_ui.role_police.weapon = g_ui.role_civilian.weapon = v; }
static void sync_role_crouch(int v)   { g_ui.role_robber.crouch = g_ui.role_police.crouch = g_ui.role_civilian.crouch = v; }
static void sync_role_dist(int v)     { g_ui.role_robber.distance = g_ui.role_police.distance = g_ui.role_civilian.distance = v; }
static void sync_role_chams(int v)    { g_ui.role_robber.chams = g_ui.role_police.chams = g_ui.role_civilian.chams = v; }

/* Poll keybinding if user clicked a "Bind Key" button */
static int s_ins_was_down;
static int s_menu_was_down;
static int s_esp_was_down;
static int s_free_was_down;

static void poll_key_binding(void) {
    int* target_key = 0;
    int* bind_flag  = 0;
    int  rebind_win = 0;

    if (g_ui.binding_menu_key)    { target_key = &g_ui.toggle_menu_key; bind_flag = &g_ui.binding_menu_key; rebind_win = 1; }
    else if (g_ui.binding_esp_key){ target_key = &g_ui.toggle_esp_key;  bind_flag = &g_ui.binding_esp_key;  rebind_win = 1; }
    else if (g_ui.binding_freecam_key) { target_key = &g_ui.freecam_key; bind_flag = &g_ui.binding_freecam_key; rebind_win = 1; }
    else if (g_ui.binding_aim_key){ target_key = &g_ui.aim_key;         bind_flag = &g_ui.binding_aim_key; }
    else if (g_ui.binding_silent_key) { target_key = &g_ui.silent_aim_key; bind_flag = &g_ui.binding_silent_key; }
    else if (g_ui.binding_trigger_key){ target_key = &g_ui.trigger_key; bind_flag = &g_ui.binding_trigger_key; }

    if (!g_get_async_key_state) return;

    if (!target_key || !bind_flag) {
        /* Fallback GetAsyncKeyState hotkey polling so F5 / Insert / F9 / F6
           always work even if another process claimed RegisterHotKey */
        int ins_dn  = (g_get_async_key_state(0x2D) & 0x8000) != 0;
        int menu_dn = (g_ui.toggle_menu_key > 0 && g_ui.toggle_menu_key != 0x2D)
                    ? ((g_get_async_key_state(g_ui.toggle_menu_key) & 0x8000) != 0) : 0;
        int esp_dn  = (g_ui.toggle_esp_key > 0)
                    ? ((g_get_async_key_state(g_ui.toggle_esp_key) & 0x8000) != 0) : 0;
        int free_dn = (g_ui.freecam_key > 0)
                    ? ((g_get_async_key_state(g_ui.freecam_key) & 0x8000) != 0) : 0;

        if ((ins_dn && !s_ins_was_down) || (menu_dn && !s_menu_was_down)) {
            overlay_toggle_menu_debounced();
        }
        if (esp_dn && !s_esp_was_down) {
            g_ui.esp_enabled = !g_ui.esp_enabled;
            g_esp_on = g_ui.esp_enabled;
            rr_ui_toast_push(&g_ui, g_ui.esp_enabled ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                             g_ui.esp_enabled ? "ESP Enabled" : "ESP Disabled");
        }
        if (free_dn && !s_free_was_down) {
            g_ui.freecam_enabled = !g_ui.freecam_enabled;
            rr_ui_toast_push(&g_ui, g_ui.freecam_enabled ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                             g_ui.freecam_enabled ? "Freecam Enabled (WASD/Space/Ctrl)" : "Freecam Disabled");
        }
        s_ins_was_down  = ins_dn;
        s_menu_was_down = menu_dn;
        s_esp_was_down  = esp_dn;
        s_free_was_down = free_dn;
        return;
    }
    if (g_get_async_key_state(0x1B) & 0x8000) { /* VK_ESCAPE cancels */
        *bind_flag = 0;
        return;
    }
    for (int vk = 2; vk < 256; vk++) {
        if (vk == 0x1B) continue;
        if (g_get_async_key_state(vk) & 0x8000) {
            *target_key = vk;
            *bind_flag  = 0;
            if (rebind_win) overlay_rebind_hotkeys();
            return;
        }
    }
}

static void draw_bluelock_menu(void) {
    /* Update live footer status */
    if (g_ui.diag_camera_valid) {
        rr_strcopy(g_ui.footer_text, sizeof(g_ui.footer_text), "IN MATCH  |  v2.0");
        g_ui.footer_active = 1;
    } else {
        rr_strcopy(g_ui.footer_text, sizeof(g_ui.footer_text), "IN LOBBY  |  v2.0");
        g_ui.footer_active = 0;
    }

    if (g_ui.toggle_menu_key == 0x2D)
        rr_strcopy(g_ui.keybind_hint, sizeof(g_ui.keybind_hint), "INS");
    else
        ui_fmt_str2(g_ui.keybind_hint, sizeof(g_ui.keybind_hint),
                    rr_ui_key_name(g_ui.toggle_menu_key), " / INS");

    const char* win_title = rr_ui_tab_title(g_ui.selected_tab);
    if (!ui_begin_window(win_title))
        return;

    ui_begin_tabs();
    for (int t = 0; t < rr_ui_tab_count(); t++)
        ui_tab(rr_ui_tab_sidebar_label(t), t, rr_ui_tab_icon(t));
    ui_end_tabs();

    int tab = g_ui.selected_tab;

    /* Subtabs bar for Combat (0), Visuals (1), World (2) */
    if (tab == 0) {
        static const char* const c_subs[4] = { "Aimbot", "Triggerbot", "Weapon", "Friends" };
        ui_subtabs("combat_subtabs", &g_ui.combat_subtab, c_subs, 4);
    } else if (tab == 1) {
        static const char* const v_subs[3] = { "Players", "Chams & Local", "Alerts & Radar" };
        ui_subtabs("visuals_subtabs", &g_ui.visuals_subtab, v_subs, 3);
    } else if (tab == 2) {
        static const char* const w_subs[4] = { "Loot", "Vehicles & Devices", "Bases & Stations", "Atmosphere" };
        ui_subtabs("world_subtabs", &g_ui.world_subtab, w_subs, 4);
    }

    /* ====================================================================
     * TAB 0: COMBAT
     * ==================================================================== */
    if (tab == 0 && g_ui.combat_subtab == 0) {
        if (ui_begin_section("Aimbot Modes")) {
            ui_begin_row(2);
            ui_toggle("Memory Aimbot", &g_ui.memory_aim_enabled,
                      "Smoothly rotates your camera toward the locked target while holding the aim key", 0);
            char ak_buf[64];
            ui_fmt_str2(ak_buf, sizeof(ak_buf), "Aim Hold Key: ",
                        g_ui.binding_aim_key ? "[Press Key...]" : rr_ui_key_name(g_ui.aim_key));
            if (ui_button(ak_buf)) g_ui.binding_aim_key = 1;
            if (g_ui.memory_aim_enabled)
                ui_slider_float("Camera Smoothing", &g_ui.aim_smooth, 1.0f, 10.0f, "%.1f",
                                "Higher values produce slower, more natural camera movement");

            ui_next_col();
            ui_toggle("Silent Aim", &g_ui.silent_aim_enabled,
                      "Redirects bullets toward the target without moving your visible camera", 1);
            char sk_buf[64];
            ui_fmt_str2(sk_buf, sizeof(sk_buf), "Silent Hold Key: ",
                        g_ui.binding_silent_key ? "[Press Key...]" : rr_ui_key_name(g_ui.silent_aim_key));
            if (ui_button(sk_buf)) g_ui.binding_silent_key = 1;
            if (g_ui.silent_aim_enabled)
                ui_slider_int("Silent Hit Chance", &g_ui.aim_silent_hit_chance, 0, 100,
                              "Percentage of silent shots that redirect onto the target");
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Targeting")) {
            ui_begin_row(2);
            static const char* bone_items[4] = { "Head", "Neck", "Chest", "Pelvis" };
            ui_combo("Target Bone", &g_ui.aim_bone, bone_items, 4,
                     "Preferred hitbox bone for Aimbot and Silent Aim");
            ui_slider_float("Max Aim Distance", &g_ui.aim_max_distance, 15.0f, 500.0f, "%.0fm", 0);
            ui_toggle("Only Visible Enemies", &g_ui.aim_visible_only,
                      "Skip targets that are behind walls or obstacles", 0);
            ui_toggle("Ignore Knocked Players", &g_ui.aim_skip_knocked,
                      "Skip downed players (shared with Triggerbot)", 0);

            ui_next_col();
            ui_toggle("Prioritize Closest Distance", &g_ui.aim_closest_first,
                      "Lock onto the nearest enemy instead of the one closest to your crosshair", 0);
            ui_toggle("Target Clan Members", &g_ui.aim_target_clan, 0, 0);
            ui_toggle("Target Police Teammates", &g_ui.aim_target_police, 0, 0);
            ui_toggle("Robbers Only Mode", &g_ui.only_robbers,
                      "Restricts both ESP and Aimbot to Robbers only", 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("FOV Circle")) {
            ui_begin_row(2);
            ui_toggle("Show FOV Circle", &g_ui.aim_draw_fov,
                      "Draws the aim acquisition radius around your crosshair", 0);
            ui_slider_float("FOV Radius", &g_ui.aim_fov_px, 30.0f, 600.0f, "%.0f px", 0);

            ui_next_col();
            if (g_ui.aim_draw_fov) {
                ui_toggle("Spinning Ring", &g_ui.aim_fov_spin, 0, 0);
                ui_toggle("Filled Circle", &g_ui.aim_fov_fill, 0, 0);
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Bezier Curve & Human Noise")) {
            ui_aim_bezier_preview(172.0f);

            ui_begin_row(2);
            if (ui_button("Preset: Human S-Flick"))      rr_ui_apply_bezier_preset(&g_ui, 0);
            if (ui_button("Preset: Smooth Wrist Arc"))   rr_ui_apply_bezier_preset(&g_ui, 1);
            ui_next_col();
            if (ui_button("Preset: High Adrenaline Jitter")) rr_ui_apply_bezier_preset(&g_ui, 2);
            if (ui_button("Reset: Clean Default"))       rr_ui_apply_bezier_preset(&g_ui, 3);
            ui_end_row();

            ui_separator();

            ui_begin_row(2);
            ui_toggle("Enable Cubic Bezier Trajectory", &g_ui.aim_bezier_enabled,
                      "Curves camera movement along a human Cubic Bezier arc", 0);
            ui_toggle("Draw Live HUD Trajectory Curve", &g_ui.aim_bezier_draw_path,
                      "Draws the live Bezier + Noise path from your crosshair to the target", 0);
            if (g_ui.aim_bezier_enabled) {
                ui_slider_float("P1 Curve Arch", &g_ui.aim_bezier_curve_arch, -1.0f, 1.0f, "%.2f", 0);
                ui_slider_float("P2 S-Curve / Overshoot", &g_ui.aim_bezier_overshoot, -1.0f, 1.0f, "%.2f", 0);
                ui_slider_float("P1 Forward Bias", &g_ui.aim_bezier_bias1, 0.05f, 0.95f, "%.2f", 0);
                ui_slider_float("P2 Forward Bias", &g_ui.aim_bezier_bias2, 0.05f, 0.95f, "%.2f", 0);
                ui_slider_float("Velocity Ease Profile", &g_ui.aim_bezier_speed_profile, 0.20f, 3.00f, "%.2fx", 0);
            }

            ui_next_col();
            ui_toggle("Enable Human Micro-Noise", &g_ui.aim_noise_enabled,
                      "Adds organic multi-octave hand tremor along the Bezier curve", 0);
            if (g_ui.aim_noise_enabled) {
                ui_slider_float("Noise Amplitude", &g_ui.aim_noise_amplitude, 0.0f, 25.0f, "%.1f", 0);
                ui_slider_float("Noise Frequency (Hz)", &g_ui.aim_noise_frequency, 0.5f, 15.0f, "%.1f Hz", 0);
                ui_slider_int("Harmonic Octaves", &g_ui.aim_noise_octaves, 1, 4, 0);
                ui_slider_float("Noise Roughness", &g_ui.aim_noise_roughness, 0.10f, 0.90f, "%.2f", 0);
                ui_slider_float("Target-Lock Damping", &g_ui.aim_noise_damping, 0.00f, 1.00f, "%.2f", 0);
            }
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 0 && g_ui.combat_subtab == 1) {
        if (ui_begin_section("Triggerbot")) {
            ui_begin_row(2);
            ui_toggle("Enable Triggerbot", &g_ui.trigger_enabled,
                      "Automatically fires when an eligible enemy crosses your crosshair", 0);
            ui_toggle("Only Visible Targets", &g_ui.trigger_visible_only,
                      "Require clear line-of-sight before firing", 0);
            ui_toggle("Ignore Knocked Players", &g_ui.aim_skip_knocked,
                      "Skip downed players (shared with Aimbot)", 0);

            ui_next_col();
            char tk_buf[64];
            ui_fmt_str2(tk_buf, sizeof(tk_buf), "Trigger Hold Key: ",
                        g_ui.binding_trigger_key ? "[Press Key...]" : rr_ui_key_name(g_ui.trigger_key));
            if (ui_button(tk_buf)) g_ui.binding_trigger_key = 1;
            ui_slider_float("Max Trigger Range", &g_ui.trigger_max_distance, 15.0f, 500.0f, "%.0fm", 0);
            ui_slider_int("Shot Delay (ms)", &g_ui.trigger_cooldown_ms, 80, 1000,
                          "Minimum delay between automatic trigger shots");
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 0 && g_ui.combat_subtab == 2) {
        if (ui_begin_section("Weapon Control")) {
            ui_begin_row(2);
            ui_toggle("No Weapon Recoil", &g_ui.no_recoil_enabled,
                      "Reduces or eliminates vertical and horizontal weapon kick", 1);
            if (g_ui.no_recoil_enabled)
                ui_slider_int("Recoil Reduction (%)", &g_ui.no_recoil_percent, 0, 100, 0);

            ui_next_col();
            ui_toggle("No Weapon Spread", &g_ui.no_spread_enabled,
                      "Tightens hipfire and firing bullet spread", 1);
            if (g_ui.no_spread_enabled)
                ui_slider_int("Spread Reduction (%)", &g_ui.no_spread_percent, 0, 100, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Custom Crosshair")) {
            ui_begin_row(2);
            if (ui_toggle("Enable Custom Crosshair", &g_ui.crosshair_enabled,
                          "Draws an animated custom reticle at the center of the screen", 0)) {
                if (g_ui.crosshair_enabled) g_ui.crosshair_hide_native = 1;
            }
            ui_toggle("Remove Game Crosshair", &g_ui.crosshair_hide_native, 0, 0);
            if (g_ui.crosshair_enabled) {
                static const char* xh_styles[6] = {
                    "Cyber Shuriken", "Spinning Tactical", "Vortex Dual-Ring",
                    "Trinity Delta", "Helix X-Pulse", "Pro Cross"
                };
                ui_combo("Crosshair Style##combat", &g_ui.crosshair_style, xh_styles, 6, 0);
                ui_toggle("Spin Animation##combat", &g_ui.crosshair_spin, 0, 0);
                if (g_ui.crosshair_spin)
                    ui_slider_float("Spin Speed##combat", &g_ui.crosshair_spin_speed, 0.2f, 6.0f, "%.1fx", 0);
                ui_toggle("Breathing Pulse##combat", &g_ui.crosshair_pulse, 0, 0);
            }

            ui_next_col();
            if (g_ui.crosshair_enabled) {
                ui_slider_float("Crosshair Size##combat", &g_ui.crosshair_size, 4.0f, 35.0f, "%.1f px", 0);
                ui_slider_float("Center Gap##combat", &g_ui.crosshair_gap, 0.0f, 25.0f, "%.1f px", 0);
                ui_slider_float("Line Thickness##combat", &g_ui.crosshair_thickness, 1.0f, 5.0f, "%.1f px", 0);
                ui_toggle("Center Dot##combat", &g_ui.crosshair_dot, 0, 0);
                ui_toggle("Dark Contrast Outline##combat", &g_ui.crosshair_outline, 0, 0);
                ui_toggle("Chroma Rainbow Cycle##combat", &g_ui.crosshair_rainbow, 0, 0);
                if (!g_ui.crosshair_rainbow)
                    ui_color_palette("Crosshair Color##combat", g_ui.crosshair_color);
            }
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 0 && g_ui.combat_subtab == 3) {
        if (ui_begin_section("Protected Players")) {
            ui_begin_row(2);
            char fsum[48];
            ui_fmt_int(fsum, sizeof(fsum), "", g_ui.friend_count, " protected");
            ui_label_value("Friends:", fsum);
            ui_next_col();
            if (g_ui.friend_count > 0) {
                if (ui_button("Clear All Friends")) {
                    g_ui.friend_count = 0;
                    rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Cleared protected friends");
                }
            }
            ui_end_row();
            ui_separator();
            if (g_ui.live_actor_count <= 0) {
                ui_label("No other players detected in the current match.", C_TEXT_SEC);
            } else {
                for (int i = 0; i < g_ui.live_actor_count; i++) {
                    const rr_ui_actor_entry* ae = &g_ui.live_actors[i];
                    int is_fr = rr_ui_is_friend(&g_ui, ae->entity_id);
                    char row_lbl[128];
                    int p = 0;
                    const char* nm = ae->name[0] ? ae->name : "Player";
                    while (*nm && p < 52) row_lbl[p++] = *nm++;
                    const char* sp = "  [";
                    while (*sp && p < 60) row_lbl[p++] = *sp++;
                    const char* rl = ae->role_name[0] ? ae->role_name : (ae->is_bot ? "BOT" : "PLAYER");
                    while (*rl && p < 84) row_lbl[p++] = *rl++;
                    const char* mid = "]  ";
                    while (*mid && p < 90) row_lbl[p++] = *mid++;
                    int dm = (int)(ae->distance + 0.5f);
                    char dstr[24];
                    ui_fmt_int(dstr, sizeof(dstr), "", dm, "m##fr_");
                    const char* dp = dstr;
                    while (*dp && p < 110) row_lbl[p++] = *dp++;
                    char idstr[16];
                    ui_fmt_int(idstr, sizeof(idstr), "", ae->entity_id, "");
                    const char* ip = idstr;
                    while (*ip && p < 126) row_lbl[p++] = *ip++;
                    row_lbl[p] = 0;
                    if (ui_toggle(row_lbl, &is_fr, "Toggle friend protection (skips in Aimbot/Triggerbot & highlights green)", 0)) {
                        rr_ui_set_friend(&g_ui, ae->entity_id, is_fr);
                    }
                }
            }
            ui_end_section();
        }
    }

    /* ====================================================================
     * TAB 1: VISUALS
     * ==================================================================== */
    else if (tab == 1 && g_ui.visuals_subtab == 0) {
        if (ui_begin_section("Master & Filters")) {
            char m_lbl[64];
            ui_fmt_str2(m_lbl, sizeof(m_lbl), "Enable Player ESP (", rr_ui_key_name(g_ui.toggle_esp_key));
            int l = 0; while (m_lbl[l]) l++;
            if (l < 62) { m_lbl[l++] = ')'; m_lbl[l] = 0; }

            ui_begin_row(2);
            if (ui_toggle(m_lbl, &g_ui.esp_enabled,
                          "Master switch for player overlays (rebind key in Settings)", 0))
                g_esp_on = g_ui.esp_enabled;
            ui_toggle("Show Robbers (Red)", &g_ui.role_robber.enabled, 0, 0);
            if (ui_toggle("Show Police (Blue)", &g_ui.role_police.enabled, 0, 0))
                g_ui.show_police = g_ui.role_police.enabled;
            ui_toggle("Show Civilians (Green)", &g_ui.role_civilian.enabled, 0, 0);

            ui_next_col();
            ui_toggle("Show Clan Members (Purple)", &g_ui.show_clan, 0, 0);
            ui_toggle("Robbers Only Mode", &g_ui.only_robbers, 0, 0);
            ui_toggle("Only Visible Players", &g_ui.esp_visible_only, 0, 0);
            ui_toggle("Highlight Visible (Green)", &g_ui.esp_visible_colors, 0, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Box & Skeleton")) {
            ui_begin_row(2);
            if (ui_toggle("Player Box", &g_ui.draw_boxes, 0, 0))
                sync_role_boxes(g_ui.draw_boxes);
            if (g_ui.draw_boxes) {
                ui_toggle("Corner Box Style", &g_ui.corner_boxes, 0, 0);
                ui_toggle("Filled Box Background", &g_ui.draw_box_fill, 0, 0);
                ui_slider_float("Box Line Thickness", &g_ui.box_thickness, 0.5f, 5.0f, "%.1f", 0);
            }

            ui_next_col();
            if (ui_toggle("3D Skeleton", &g_ui.draw_skeleton, 0, 0))
                sync_role_skel(g_ui.draw_skeleton);
            if (g_ui.draw_skeleton)
                ui_slider_float("Skeleton Max Range", &g_ui.skeleton_max_distance, 25.0f, 600.0f, "%.0fm", 0);
            if (ui_toggle("Head Dot Marker", &g_ui.draw_head_marker, 0, 0))
                sync_role_head(g_ui.draw_head_marker);
            if (ui_toggle("View Direction Line", &g_ui.draw_view_fov, 0, 0))
                sync_role_fov(g_ui.draw_view_fov);
            if (ui_toggle("Bottom Snaplines", &g_ui.draw_snaplines, 0, 0))
                sync_role_snap(g_ui.draw_snaplines);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Player Info")) {
            ui_begin_row(2);
            if (ui_toggle("Player Name & Clan", &g_ui.draw_names, 0, 0))
                sync_role_name(g_ui.draw_names);
            if (ui_toggle("Role Badge", &g_ui.draw_roles, "Displays ROBBER / COP / CIV tag", 0))
                sync_role_badge(g_ui.draw_roles);
            if (ui_toggle("Health Bar", &g_ui.draw_health, 0, 0))
                sync_role_hp(g_ui.draw_health);
            if (ui_toggle("Armor Bar", &g_ui.draw_armor, 0, 0))
                sync_role_armor(g_ui.draw_armor);

            ui_next_col();
            if (ui_toggle("Held Weapon", &g_ui.draw_weapons, 0, 0))
                sync_role_wpn(g_ui.draw_weapons);
            if (g_ui.draw_weapons)
                ui_toggle("Weapon Rarity Color", &g_ui.show_weapon_rarity, 0, 0);
            if (ui_toggle("Crouch Indicator", &g_ui.draw_crouch, 0, 0))
                sync_role_crouch(g_ui.draw_crouch);
            if (ui_toggle("Distance", &g_ui.draw_distance, 0, 0))
                sync_role_dist(g_ui.draw_distance);
            ui_slider_float("Max Player Range", &g_ui.max_distance, 25.0f, 1000.0f, "%.0fm", 0);
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 1 && g_ui.visuals_subtab == 1) {
        if (ui_begin_section("Enemy Chams & Glow")) {
            ui_begin_row(2);
            if (ui_toggle("3D Player Chams", &g_ui.player_chams, 0, 0))
                sync_role_chams(g_ui.player_chams);
            if (g_ui.player_chams) {
                static const char* ch_styles[6] = {
                    "3D Body", "Plasma Wave", "Fire Ember",
                    "Frost Ice", "Cyber Prism", "Hologram"
                };
                ui_combo("Chams Style", &g_ui.chams_style, ch_styles, 6, 0);
                ui_slider_float("Chams Opacity", &g_ui.chams_opacity, 0.10f, 0.95f, "%.2f", 0);
            }

            ui_next_col();
            ui_toggle("Neon Glow Effect", &g_ui.glow_enabled, 0, 0);
            if (g_ui.glow_enabled)
                ui_slider_float("Glow Brightness", &g_ui.glow_intensity, 0.0f, 2.0f, "%.2f", 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Local Player & Tracers")) {
            ui_begin_row(2);
            ui_toggle("Local Chams (3rd Person)", &g_ui.local_chams, 0, 0);
            ui_toggle("Local Skeleton (3rd Person)", &g_ui.local_skeleton, 0, 0);
            ui_toggle("Local Box (3rd Person)", &g_ui.local_box, 0, 0);

            ui_next_col();
            ui_toggle("Bullet Shot Tracers", &g_ui.shot_tracers, 0, 0);
            if (g_ui.shot_tracers) {
                ui_slider_float("Tracer Duration", &g_ui.tracer_duration, 150.0f, 5000.0f, "%.0f ms", 0);
                ui_slider_float("Tracer Thickness", &g_ui.tracer_thickness, 0.8f, 6.0f, "%.1f", 0);
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Custom Crosshair")) {
            ui_begin_row(2);
            if (ui_toggle("Enable Custom Crosshair##vis", &g_ui.crosshair_enabled, 0, 0)) {
                if (g_ui.crosshair_enabled) g_ui.crosshair_hide_native = 1;
            }
            ui_toggle("Remove Game Crosshair##vis", &g_ui.crosshair_hide_native, 0, 0);
            if (g_ui.crosshair_enabled) {
                static const char* xh_styles[6] = {
                    "Cyber Shuriken", "Spinning Tactical", "Vortex Dual-Ring",
                    "Trinity Delta", "Helix X-Pulse", "Pro Cross"
                };
                ui_combo("Crosshair Style##vis", &g_ui.crosshair_style, xh_styles, 6, 0);
                ui_toggle("Spin Animation##vis", &g_ui.crosshair_spin, 0, 0);
                if (g_ui.crosshair_spin)
                    ui_slider_float("Spin Speed##vis", &g_ui.crosshair_spin_speed, 0.2f, 6.0f, "%.1fx", 0);
                ui_toggle("Breathing Pulse##vis", &g_ui.crosshair_pulse, 0, 0);
            }

            ui_next_col();
            if (g_ui.crosshair_enabled) {
                ui_slider_float("Crosshair Size##vis", &g_ui.crosshair_size, 4.0f, 35.0f, "%.1f px", 0);
                ui_slider_float("Center Gap##vis", &g_ui.crosshair_gap, 0.0f, 25.0f, "%.1f px", 0);
                ui_slider_float("Line Thickness##vis", &g_ui.crosshair_thickness, 1.0f, 5.0f, "%.1f px", 0);
                ui_toggle("Center Dot##vis", &g_ui.crosshair_dot, 0, 0);
                ui_toggle("Dark Contrast Outline##vis", &g_ui.crosshair_outline, 0, 0);
                ui_toggle("Chroma Rainbow Cycle##vis", &g_ui.crosshair_rainbow, 0, 0);
                if (!g_ui.crosshair_rainbow)
                    ui_color_palette("Crosshair Color##vis", g_ui.crosshair_color);
            }
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 1 && g_ui.visuals_subtab == 2) {
        if (ui_begin_section("Threat Alerts")) {
            ui_begin_row(2);
            ui_toggle("Offscreen Threat Arrows", &g_ui.oof_arrows,
                      "Points toward nearby enemies outside your field of view", 0);
            if (g_ui.oof_arrows) {
                static const char* const arr_styles[3] = { "Chevron", "Stealth Jet", "Triangle" };
                ui_segmented("oof_arrow_styles", &g_ui.oof_style, arr_styles, 3);
                ui_slider_float("Arrow Ring Radius", &g_ui.oof_radius, 40.0f, 500.0f, "%.0f px", 0);
                ui_slider_float("Arrow Size", &g_ui.oof_size, 4.0f, 24.0f, "%.0f px", 0);
            }
            ui_toggle("Last-Seen Markers", &g_ui.last_seen_enabled, 0, 0);
            if (g_ui.last_seen_enabled) {
                ui_slider_float("Marker Lifetime", &g_ui.last_seen_lifetime_sec, 1.0f, 60.0f, "%.1fs", 0);
                ui_color_palette("Marker Color", g_ui.last_seen_color);
            }

            ui_next_col();
            ui_toggle("Aiming At You Warning", &g_ui.aiming_at_you_enabled, 0, 0);
            if (g_ui.aiming_at_you_enabled) {
                ui_toggle("Directional Threat Arrows", &g_ui.aiming_at_you_arrows, 0, 0);
                ui_toggle("HUD Alert Banner", &g_ui.aiming_at_you_banner, 0, 0);
                ui_toggle("Threat Sightline Laser", &g_ui.aiming_at_you_sightline, 0, 0);
                ui_slider_float("Detection Angle", &g_ui.aiming_at_you_angle_deg, 2.0f, 25.0f, "%.0f deg", 0);
                ui_slider_float("Warning Range", &g_ui.aiming_at_you_max_dist, 25.0f, 500.0f, "%.0fm", 0);
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("2D Mini-Radar")) {
            ui_begin_row(2);
            ui_toggle("Enable 2D Radar", &g_ui.radar_enabled, 0, 0);
            if (g_ui.radar_enabled) {
                ui_toggle("Rotate With Camera", &g_ui.radar_rotate, 0, 0);
                ui_toggle("Show Loot & World Dots", &g_ui.radar_world, 0, 0);
                ui_slider_float("Radar Size", &g_ui.radar_size, 80.0f, 400.0f, "%.0f px", 0);
            }

            ui_next_col();
            if (g_ui.radar_enabled) {
                ui_slider_float("Radar Range", &g_ui.radar_range, 25.0f, 500.0f, "%.0fm", 0);
                ui_slider_float("Screen X Position", &g_ui.radar_x, 0.0f, 1600.0f, "%.0f px", 0);
                ui_slider_float("Screen Y Position", &g_ui.radar_y, 0.0f, 1000.0f, "%.0f px", 0);
            }
            ui_end_row();
            ui_end_section();
        }
    }

    /* ====================================================================
     * TAB 2: WORLD
     * ==================================================================== */
    else if (tab == 2 && g_ui.world_subtab == 0) {
        if (ui_begin_section("Loot ESP")) {
            ui_begin_row(2);
            if (ui_toggle("Enable Loot ESP", &g_ui.loot_enabled,
                          "Master switch for ground, cargo, and resource node loot overlays", 0))
                g_loot_on = g_ui.loot_enabled;
            ui_toggle("Show Item Price", &g_ui.loot_show_prices, 0, 0);
            ui_toggle("Show Stack Count", &g_ui.loot_show_counts, 0, 0);
            ui_toggle("Show Rarity Tag", &g_ui.loot_show_rarity, 0, 0);

            ui_next_col();
            static const char* rar_labels[6] = {
                "Common", "Uncommon", "Rare", "Epic", "Legendary", "Exotic"
            };
            static rr_color rar_cols[6];
            for (int r = 0; r < 6; r++) {
                rar_cols[r].r = g_ui.loot_rarity_colors[r][0];
                rar_cols[r].g = g_ui.loot_rarity_colors[r][1];
                rar_cols[r].b = g_ui.loot_rarity_colors[r][2];
                rar_cols[r].a = 1.0f;
            }
            ui_multicombo("Allowed Rarities", rar_labels, 6, &g_ui.loot_rarity_mask, rar_cols,
                          "Filter loot overlays to selected rarity tiers");
            ui_slider_float("Max Loot Range", &g_ui.loot_max_distance, 15.0f, 400.0f, "%.0fm", 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Loot Sources")) {
            ui_begin_row(2);
            ui_toggle("Ground Loot", &g_ui.loot_loose, 0, 0);
            ui_toggle("Cargo", &g_ui.loot_cargo, 0, 0);
            ui_toggle("Resource Nodes", &g_ui.loot_nodes, 0, 0);

            ui_next_col();
            ui_toggle("Lootable Containers", &g_ui.loot_containers, 0, 0);
            ui_toggle("Dropped Player Bags", &g_ui.loot_dropped, 0, 0);
            ui_toggle("Vehicle Trunk Loot", &g_ui.loot_vehicle, 0, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Item Categories")) {
            ui_begin_row(2);
            ui_toggle("Weapons", &g_ui.loot_cat_weapons, 0, 0);
            ui_toggle("Ammo", &g_ui.loot_cat_ammo, 0, 0);
            ui_toggle("Equipment & Armor", &g_ui.loot_cat_equipment, 0, 0);
            ui_toggle("Medical Items", &g_ui.loot_cat_medicine, 0, 0);
            ui_toggle("Grenades & Explosives", &g_ui.loot_cat_grenades, 0, 0);

            ui_next_col();
            ui_toggle("Valuables & Jewelry", &g_ui.loot_cat_valuables, 0, 0);
            ui_toggle("Keys & Lockpicks", &g_ui.loot_cat_tools, 0, 0);
            ui_toggle("Cash Bundles", &g_ui.loot_cat_cash, 0, 0);
            ui_toggle("Other Items", &g_ui.loot_cat_other, 0, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Rarity Colors")) {
            static const char* const rnames[6] = {
                "Common", "Uncommon", "Rare", "Epic", "Legendary", "Exotic"
            };
            ui_begin_row(2);
            for (int r = 0; r < 6; r++) {
                if (r == 3) ui_next_col();
                ui_color_palette(rnames[r], g_ui.loot_rarity_colors[r]);
            }
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 2 && g_ui.world_subtab == 1) {
        if (ui_begin_section("Vehicles")) {
            ui_begin_row(2);
            ui_toggle("Vehicle ESP", &g_ui.vehicle_enabled, 0, 0);
            ui_toggle("Show Occupants", &g_ui.vehicle_occupants, 0, 0);
            ui_next_col();
            ui_toggle("Vehicle 3D Chams", &g_ui.vehicle_chams, 0, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("World Objects & Security")) {
            ui_begin_row(2);
            ui_toggle("Enable World Object ESP", &g_ui.object_enabled, 0, 0);
            ui_toggle("Door Markers", &g_ui.loot_doors, 0, 0);
            ui_toggle("Casino Roulette Number", &g_ui.roulette_enabled, 0, 0);

            ui_next_col();
            ui_toggle("Security Cameras", &g_ui.alarm_cameras, 0, 0);
            ui_toggle("Security Control Panels", &g_ui.security_panels, 0, 0);
            ui_toggle("Show Device Status", &g_ui.loot_show_object_state, 0, 0);
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 2 && g_ui.world_subtab == 2) {
        if (ui_begin_section("Base Inspector")) {
            ui_begin_row(2);
            ui_toggle("Enable Base Inspector", &g_ui.base_enabled, 0, 0);
            if (g_ui.base_enabled) {
                ui_toggle("Nearest Base Only", &g_ui.base_nearest_only, 0, 0);
                ui_slider_float("Max Base Range", &g_ui.base_max_distance, 25.0f, 250.0f, "%.0fm", 0);
            }

            ui_next_col();
            if (g_ui.base_enabled) {
                ui_toggle("Storage Stock Counts", &g_ui.base_show_storage, 0, 0);
                ui_toggle("Cargo Racks & Value", &g_ui.base_show_cargo, 0, 0);
                ui_toggle("Production Workbenches", &g_ui.base_show_farms, 0, 0);
                ui_toggle("Defense & Decoder Info", &g_ui.base_show_defense, 0, 0);
                ui_toggle("Cash & House Totals", &g_ui.base_show_house_totals, 0, 0);
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Services & Financial Stations")) {
            ui_begin_row(2);
            ui_toggle("Sell Stations", &g_ui.station_sell, 0, 0);
            ui_toggle("Cargo Services", &g_ui.station_cargo_services, 0, 0);
            ui_toggle("Barter Traders", &g_ui.station_traders, 0, 0);

            ui_next_col();
            ui_toggle("Banks", &g_ui.station_banks, 0, 0);
            ui_toggle("Cash Withdrawals", &g_ui.station_cash_withdrawal, 0, 0);
            ui_toggle("Character Launderers", &g_ui.station_launderers, 0, 0);
            ui_end_row();
            ui_end_section();
        }
    } else if (tab == 2 && g_ui.world_subtab == 3) {
        if (ui_begin_section("Atmosphere & Weather")) {
            ui_begin_row(2);
            int fog_mode = g_ui.world_custom_fog ? 2 : (g_ui.world_no_fog ? 1 : 0);
            static const char* const fog_modes[3] = { "Default", "No Fog", "Custom" };
            ui_label("Fog Mode", C_TEXT_SEC);
            if (ui_segmented("world_fog_mode", &fog_mode, fog_modes, 3)) {
                g_ui.world_no_fog     = (fog_mode == 1);
                g_ui.world_custom_fog = (fog_mode == 2);
            }
            if (fog_mode == 2) {
                static const char* fog_themes[5] = {
                    "Cyber Purple", "Neon Cyan", "Crimson Night", "Emerald", "Golden Sunset"
                };
                ui_combo("Fog Color Theme", &g_ui.world_fog_theme, fog_themes, 5, 0);
                ui_slider_float("Fog Density", &g_ui.world_fog_density, 0.0f, 100.0f, "%.0f%%", 0);
                ui_slider_float("Fog Start Distance", &g_ui.world_fog_distance, 1.0f, 500.0f, "%.0fm", 0);
            }

            ui_next_col();
            ui_slider_float("Sky Glow Brightness", &g_ui.world_sky_glow, 0.0f, 300.0f, "%.0f%%", 0);
            ui_slider_int("Rain Intensity (%)", &g_ui.world_rain, 0, 100, 0);
            ui_end_row();
            ui_end_section();
        }
    }

    /* ====================================================================
     * TAB 3: UTILITY
     * ==================================================================== */
    else if (tab == 3) {
        if (ui_begin_section("Loot Automation")) {
            ui_begin_row(2);
            ui_toggle("Instant Container Reveal", &g_ui.fast_reveal_enabled,
                      "Instantly reveals all hidden slots when opening containers", 0);
            ui_label_value("Reveal Status:", g_ui.fast_reveal_enabled ? "Armed" : "Idle");

            ui_next_col();
            ui_toggle("Auto Pickup Nearby Loot", &g_ui.loot_vacuum_auto, 0, 0);
            ui_slider_float("Pickup Reach Radius", &g_ui.loot_vacuum_radius, 1.0f, 3.5f, "%.1fm", 0);
            if (ui_button("Pickup Nearest Loot Now")) {
                g_ui.pickup_nearest_now = 1;
                rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Nearest loot pickup requested");
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Survival & Party")) {
            ui_begin_row(2);
            ui_toggle("Auto Heal", &g_ui.auto_heal_enabled, 0, 0);
            if (g_ui.auto_heal_enabled)
                ui_slider_float("Heal Below Health", &g_ui.auto_heal_threshold, 1.0f, 99.0f, "%.0f%%", 0);
            ui_toggle("Auto Armor", &g_ui.auto_armor_enabled, 0, 0);
            if (g_ui.auto_armor_enabled)
                ui_slider_float("Armor Below", &g_ui.auto_armor_threshold, 1.0f, 99.0f, "%.0f%%", 0);

            ui_next_col();
            ui_toggle("Auto Join PD Reinforcements", &g_ui.auto_join_pd, 0, 0);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Camera & Emotes")) {
            ui_begin_row(2);
            ui_toggle("Custom Camera FOV", &g_ui.custom_camera_fov_enabled, 0, 0);
            if (ui_slider_float("Camera FOV Angle", &g_ui.custom_camera_fov, 50.0f, 140.0f, "%.0f deg", 0))
                g_ui.custom_camera_fov_enabled = 1;
            if (ui_button("Local Emote: Shake It Baby"))
                rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Local emote request queued");

            ui_next_col();
            ui_toggle("Enable 3D Freecam", &g_ui.freecam_enabled,
                      "Detach camera and fly freely with WASD / Space / Ctrl", 0);
            char fk_buf[64];
            ui_fmt_str2(fk_buf, sizeof(fk_buf), "Freecam Toggle Key: ",
                        g_ui.binding_freecam_key ? "[Press Key...]" : rr_ui_key_name(g_ui.freecam_key));
            if (ui_button(fk_buf)) g_ui.binding_freecam_key = 1;
            ui_slider_float("Freecam Fly Speed", &g_ui.freecam_speed, 2.0f, 100.0f, "%.0f m/s", 0);
            ui_end_row();
            ui_end_section();
        }
    }

    /* ====================================================================
     * TAB 4: SKIN CHANGER
     * ==================================================================== */
    else if (tab == 4) {
        if (ui_begin_section("Skin Changer")) {
            const char* const* top_labels = rr_ui_skin_top_tab_labels();
            const int* top_vals = rr_ui_skin_top_tab_values();
            int top_dots[12] = { 0 };
            for (int t = 0; t < 12; t++) {
                int v = top_vals[t];
                if (v == 100) {
                    static const int c_cats[9] = { 5, 6, 7, 8, 9, 10, 13, 18, 19 };
                    for (int k = 0; k < 9; k++)
                        if (g_ui.skin_cat_enabled[c_cats[k]]) top_dots[t] = 1;
                } else if (v == 0) {
                    if (g_ui.skin_cat_enabled[0]) top_dots[t] = 1;
                    for (int b = 0; b < RR_WEAPON_BASE_COUNT; b++)
                        if (g_ui.skin_weapon_indices[b] >= 0) top_dots[t] = 1;
                } else if (v >= 0 && v < RR_SKIN_CAT_COUNT) {
                    top_dots[t] = g_ui.skin_cat_enabled[v];
                }
            }

            if (ui_skin_pill_bar("skin_top_tabs", &g_ui.skin_top_tab, top_labels, top_vals, top_dots, 12)) {
                if (g_ui.skin_top_tab == 100)
                    g_ui.skin_selected_cat = g_ui.skin_color_subcat;
                else
                    g_ui.skin_selected_cat = g_ui.skin_top_tab;
            }
            ui_spacing(6.0f);

            if (g_ui.skin_top_tab == 100) {
                static const char* const col_labels[9] = {
                    "Hair", "Hair Extra", "Eyebrows", "Beard", "Beard Extra",
                    "Skin Tone", "Eyes", "Makeup Eye", "Makeup Lip"
                };
                static const int col_vals[9] = { 5, 6, 7, 8, 9, 10, 13, 18, 19 };
                int col_dots[9] = { 0 };
                for (int c = 0; c < 9; c++)
                    col_dots[c] = g_ui.skin_cat_enabled[col_vals[c]];
                if (ui_skin_pill_bar("skin_color_tabs", &g_ui.skin_color_subcat, col_labels, col_vals, col_dots, 9))
                    g_ui.skin_selected_cat = g_ui.skin_color_subcat;
                ui_spacing(6.0f);
            }

            int cat = g_ui.skin_selected_cat;
            if (cat == 0) {
                const char* w_labels[1 + RR_WEAPON_BASE_COUNT];
                int w_vals[1 + RR_WEAPON_BASE_COUNT];
                int w_dots[1 + RR_WEAPON_BASE_COUNT];
                w_labels[0] = "All Weapons";
                w_vals[0]   = 0;
                w_dots[0]   = 0;
                for (int b = 0; b < RR_WEAPON_BASE_COUNT; b++) {
                    w_labels[b + 1] = rr_ui_weapon_base_label(b);
                    w_vals[b + 1]   = b + 1;
                    w_dots[b + 1]   = (g_ui.skin_weapon_indices[b] >= 0) ? 1 : 0;
                }
                ui_skin_pill_bar("skin_weapon_tabs", &g_ui.skin_selected_weapon_base,
                                 w_labels, w_vals, w_dots, 1 + RR_WEAPON_BASE_COUNT);
                ui_spacing(6.0f);
            }

            int equipped_count = 0;
            for (int i = 1; i < RR_SKIN_CAT_COUNT; i++)
                if (g_ui.skin_cat_enabled[i]) equipped_count++;
            for (int b = 0; b < RR_WEAPON_BASE_COUNT; b++)
                if (g_ui.skin_weapon_indices[b] >= 0) equipped_count++;

            ui_begin_row(2);
            char eq_buf[32];
            ui_fmt_int(eq_buf, sizeof(eq_buf), "", equipped_count, " active");
            ui_label_value("Equipped Overrides:", eq_buf);
            ui_next_col();
            if (equipped_count > 0) {
                char rst_buf[48];
                ui_fmt_int(rst_buf, sizeof(rst_buf), "Restore All (", equipped_count, " Active)");
                if (ui_button(rst_buf)) {
                    for (int i = 0; i < RR_SKIN_CAT_COUNT; i++) g_ui.skin_cat_enabled[i] = 0;
                    for (int b = 0; b < RR_WEAPON_BASE_COUNT; b++) g_ui.skin_weapon_indices[b] = -1;
                    rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Restored original cosmetics");
                }
            } else {
                ui_button_disabled("No Active Overrides", 0);
            }
            ui_end_row();
            ui_spacing(4.0f);

            int cur_sel = -1;
            if (cat == 0) {
                int wb = g_ui.skin_selected_weapon_base - 1;
                if (wb >= 0 && wb < RR_WEAPON_BASE_COUNT)
                    cur_sel = g_ui.skin_weapon_indices[wb];
                else if (g_ui.skin_cat_enabled[0])
                    cur_sel = g_ui.skin_cat_indices[0];
            } else if (cat >= 0 && cat < RR_SKIN_CAT_COUNT && g_ui.skin_cat_enabled[cat]) {
                cur_sel = g_ui.skin_cat_indices[cat];
            }

            int clicked = ui_skin_card_grid(cat, cur_sel);
            if (clicked == -1) {
                if (cat == 0) {
                    int wb = g_ui.skin_selected_weapon_base - 1;
                    if (wb >= 0 && wb < RR_WEAPON_BASE_COUNT)
                        g_ui.skin_weapon_indices[wb] = -1;
                    else {
                        for (int b = 0; b < RR_WEAPON_BASE_COUNT; b++) g_ui.skin_weapon_indices[b] = -1;
                        g_ui.skin_cat_enabled[0] = 0;
                    }
                } else if (cat >= 0 && cat < RR_SKIN_CAT_COUNT) {
                    g_ui.skin_cat_enabled[cat] = 0;
                }
            } else if (clicked >= 0) {
                if (cat == 0) {
                    int wb = g_ui.skin_selected_weapon_base - 1;
                    if (wb >= 0 && wb < RR_WEAPON_BASE_COUNT)
                        g_ui.skin_weapon_indices[wb] = clicked;
                    g_ui.skin_cat_enabled[0] = 1;
                    g_ui.skin_cat_indices[0] = clicked;
                } else if (cat >= 0 && cat < RR_SKIN_CAT_COUNT) {
                    g_ui.skin_cat_indices[cat] = clicked;
                    g_ui.skin_cat_enabled[cat] = 1;
                }
            }

            ui_end_section();
        }
    }

    /* ====================================================================
     * TAB 5: SETTINGS
     * ==================================================================== */
    else if (tab == 5) {
        if (ui_begin_section("Config Profiles")) {
            ui_begin_row(2);
            ui_label_value("Active Profile:", g_ui.active_profile_name);
            ui_next_col();
            ui_label_value("Status:", g_ui.config_status);
            ui_end_row();

            const char* prof_ptrs[RR_MAX_PROFILES];
            for (int i = 0; i < g_ui.profile_count; i++)
                prof_ptrs[i] = g_ui.profile_names[i];
            ui_combo("Saved Profiles", &g_ui.selected_profile_idx, prof_ptrs, g_ui.profile_count, 0);

            ui_begin_row(2);
            if (ui_button("Load Selected Profile")) {
                rr_strcopy(g_ui.active_profile_name, sizeof(g_ui.active_profile_name),
                           g_ui.profile_names[g_ui.selected_profile_idx]);
                rr_strcopy(g_ui.config_status, sizeof(g_ui.config_status), "Settings loaded");
                rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, "Profile loaded");
            }
            if (ui_button("Save Active Profile")) {
                rr_strcopy(g_ui.config_status, sizeof(g_ui.config_status), "Settings saved");
                rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, "Active profile saved");
            }
            if (ui_button("Reset To Defaults")) {
                rr_ui_init_defaults(&g_ui);
                g_ui.selected_tab = 5;
                g_esp_on  = g_ui.esp_enabled;
                g_loot_on = g_ui.loot_enabled;
                overlay_rebind_hotkeys();
                rr_strcopy(g_ui.config_status, sizeof(g_ui.config_status), "Defaults restored");
                rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Defaults restored");
            }

            ui_next_col();
            if (ui_button("Save As New Profile...")) {
                if (g_ui.profile_count < RR_MAX_PROFILES) {
                    char np[48];
                    ui_fmt_int(np, sizeof(np), "Profile ", g_ui.profile_count, "");
                    rr_strcopy(g_ui.profile_names[g_ui.profile_count], 48, np);
                    g_ui.selected_profile_idx = g_ui.profile_count;
                    rr_strcopy(g_ui.active_profile_name, sizeof(g_ui.active_profile_name), np);
                    g_ui.profile_count++;
                    rr_strcopy(g_ui.config_status, sizeof(g_ui.config_status), "New profile saved");
                    rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, "Saved new profile");
                }
            }
            if (g_ui.selected_profile_idx > 0) {
                if (ui_button_colored("Delete Selected Profile", C_SECONDARY, -1.0f, 30.0f)) {
                    for (int i = g_ui.selected_profile_idx; i + 1 < g_ui.profile_count; i++)
                        rr_strcopy(g_ui.profile_names[i], 48, g_ui.profile_names[i + 1]);
                    g_ui.profile_count--;
                    g_ui.selected_profile_idx = 0;
                    rr_strcopy(g_ui.config_status, sizeof(g_ui.config_status), "Profile deleted");
                    rr_ui_toast_push(&g_ui, RR_TOAST_INFO, "Profile deleted");
                }
            } else {
                ui_button_disabled("Delete Selected Profile", "Select a named profile to delete");
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Interface & Privacy")) {
            ui_begin_row(2);
            ui_slider_float("Menu Text Size", &g_ui.text_scale, 0.85f, 1.25f, "%.2fx", 0);
            ui_toggle("Menu Text Outline", &g_ui.text_outline,
                      "Adds a subtle dark outline behind menu text for readability", 0);

            ui_next_col();
            ui_toggle("Corner Watermark", &g_ui.draw_watermark, 0, 0);
            if (ui_toggle("Hide Overlay on Discord / OBS", &g_ui.streamer_mode,
                          "Hides the overlay from Discord screen share, OBS, and capture tools", 0)) {
                overlay_sync_streamer_mode();
                rr_ui_toast_push(&g_ui, g_ui.streamer_mode ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                                 g_ui.streamer_mode ? "Discord / OBS Streamer Mode Enabled"
                                                    : "Discord / OBS Streamer Mode Disabled");
            }
            const char* s_btn = g_ui.streamer_mode
                ? "Discord Stream Proof: ACTIVE (Click to Disable)"
                : "Enable Discord Screen Share Hide";
            if (ui_button(s_btn)) {
                g_ui.streamer_mode = !g_ui.streamer_mode;
                overlay_sync_streamer_mode();
                rr_ui_toast_push(&g_ui, g_ui.streamer_mode ? RR_TOAST_SUCCESS : RR_TOAST_INFO,
                                 g_ui.streamer_mode ? "Discord / OBS Streamer Mode Enabled"
                                                    : "Discord / OBS Streamer Mode Disabled");
            }
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Global Hotkeys")) {
            ui_begin_row(2);
            char kb[64];
            ui_fmt_str2(kb, sizeof(kb), "Menu Key: ",
                        g_ui.binding_menu_key ? "[Press Key...]" : rr_ui_key_name(g_ui.toggle_menu_key));
            if (ui_button(kb)) g_ui.binding_menu_key = 1;

            ui_fmt_str2(kb, sizeof(kb), "ESP Toggle Key: ",
                        g_ui.binding_esp_key ? "[Press Key...]" : rr_ui_key_name(g_ui.toggle_esp_key));
            if (ui_button(kb)) g_ui.binding_esp_key = 1;

            ui_next_col();
            ui_fmt_str2(kb, sizeof(kb), "Freecam Toggle Key: ",
                        g_ui.binding_freecam_key ? "[Press Key...]" : rr_ui_key_name(g_ui.freecam_key));
            if (ui_button(kb)) g_ui.binding_freecam_key = 1;
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Live Match Status")) {
            char b[48];
            ui_label_value("Chain Status:", g_ui.diag_chain_status[0] ? g_ui.diag_chain_status : "Initializing...");
            ui_begin_row(2);
            ui_label_value("Camera:", g_ui.diag_camera_valid ? "Ready" : "Waiting");
            ui_fmt_int(b, sizeof(b), "", g_ui.diag_actor_count, "");
            ui_label_value("Players:", b);
            ui_fmt_int(b, sizeof(b), "", g_ui.diag_station_count, "");
            ui_label_value("Stations:", b);

            ui_next_col();
            ui_fmt_int(b, sizeof(b), "", g_ui.diag_loot_count, "");
            ui_label_value("Loot Items:", b);
            ui_fmt_int(b, sizeof(b), "", g_ui.diag_vehicle_count, "");
            ui_label_value("Vehicles:", b);
            ui_fmt_int(b, sizeof(b), "", g_ui.diag_base_count, "");
            ui_label_value("Bases:", b);
            ui_end_row();
            ui_end_section();
        }

        if (ui_begin_section("Physical Memory R/W Backend (AsIO2 + 1 GiB Identity Window)")) {
            char rbuf[48], wbuf[48];
            ui_begin_row(2);
            ui_label_value("Driver Engine:", "AsIO2.sys (0 IOCTL Identity Window)");
            ui_fmt_int(rbuf, sizeof(rbuf), "", (int)g_ui.rw_read_count, " ops");
            ui_label_value("Physical Reads:", rbuf);

            ui_next_col();
            ui_fmt_int(wbuf, sizeof(wbuf), "", (int)g_ui.rw_write_count, " ops");
            ui_label_value("Physical Writes:", wbuf);
            ui_label_value("Self-Test:", g_ui.rw_test_summary);
            ui_end_row();

            if (ui_button("Run Live Physical Read/Write Self-Test")) {
                g_ui.rw_test_requested = 1;
            }
            ui_end_section();
        }
    }

    ui_end_window();
}

static void gui_stage(u8 v) {
    if (g_prm) g_prm->out_dbg[63] = v;
}

static u64 gui_thread(void* unused) {
    (void)unused;
    gui_stage(10);
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER | SDL_INIT_EVENTS) != 0) {
        gui_stage(11);
        return 0;
    }
    gui_stage(20);
    SDL_SetHint(SDL_HINT_RENDER_DRIVER, "software");
    SDL_SetHint(SDL_HINT_WINDOW_NO_ACTIVATION_WHEN_SHOWN, "1");

    overlay_pick_primary_bounds(&g_screen_x, &g_screen_y, &g_screen_w, &g_screen_h);

    SDL_Window* window = SDL_CreateWindow("Menu", g_screen_x,
                                          g_screen_y, g_screen_w, g_screen_h,
                                          SDL_WINDOW_BORDERLESS |
                                          SDL_WINDOW_ALWAYS_ON_TOP |
                                          SDL_WINDOW_SKIP_TASKBAR |
                                          SDL_WINDOW_UTILITY);
    if (!window) {
        gui_stage(21);
        const char* err = SDL_GetError();
        if (g_prm && err) mem_copy((void*)g_prm->out_pattern, err, 40);
        SDL_Quit();
        return 0;
    }
    g_sdl_window = window;
    gui_stage(30);

    rr_ui_init_defaults(&g_ui);
    g_esp_on  = g_ui.esp_enabled;
    g_loot_on = g_ui.loot_enabled;

    if (!overlay_window_setup(window)) {
        gui_stage(22);
        SDL_DestroyWindow(window);
        SDL_Quit();
        return 0;
    }
    SDL_RaiseWindow(window);
    g_renderer = SDL_CreateRenderer(window, -1, SDL_RENDERER_SOFTWARE);
    if (!g_renderer)
        g_renderer = SDL_CreateRenderer(window, -1, 0);
    if (!g_renderer) {
        gui_stage(31);
        SDL_DestroyWindow(window);
        SDL_Quit();
        return 0;
    }
    SDL_ShowCursor(SDL_DISABLE);
    rdr_init_font_texture();
    g_ui.rw_test_requested = 1; /* Auto-verify live target physical R/W on startup */
    rr_ui_toast_push(&g_ui, RR_TOAST_SUCCESS, "ROB RUN Loaded (F5 / Insert: Menu)");
    gui_stage(60);

    int running = 1;
    u32 frame = 0;
    u32 last_ticks = SDL_GetTicks();

    while (running) {
        u32 now_ticks = SDL_GetTicks();
        float dt = (now_ticks >= last_ticks) ? ((float)(now_ticks - last_ticks) * 0.001f) : 0.016f;
        if (dt < 0.001f) dt = 0.001f;
        if (dt > 0.100f) dt = 0.100f;
        last_ticks = now_ticks;

        float wheel_delta = 0.0f;
        SDL_Event e;
        while (SDL_PollEvent(&e)) {
            if (e.type == SDL_QUIT) {
                running = 0;
            } else if (e.type == SDL_MOUSEWHEEL) {
                wheel_delta += (float)e.wheel.y;
            } else if (e.type == SDL_KEYDOWN && !e.key.repeat) {
                SDL_Keycode sym = e.key.keysym.sym;
                if (sym == SDLK_INSERT || sym == SDLK_F5) {
                    overlay_toggle_menu_debounced();
                } else if (sym == SDLK_ESCAPE) {
                    if (g_m.open_combo_id != 0 || g_m.open_pal_id != 0) {
                        g_m.open_combo_id = 0;
                        g_m.open_pal_id = 0;
                    } else {
                        overlay_set_menu_visible(0);
                    }
                }
            }
        }

        poll_key_binding();

        int mx = 0, my = 0;
        u32 mbuttons = SDL_GetMouseState(&mx, &my);
        int lmb_down = (mbuttons & SDL_BUTTON(SDL_BUTTON_LEFT)) != 0;

        /* Refresh camera matrices every render frame for ultra-smooth 240+ Hz ESP & Aimbot;
           run world/actor collection every 2nd frame */
        payload_target_watch(now_ticks);
        if (!g_tgt_cr3) {
            if (!g_overlay_window_hidden) {
                g_m.open_combo_id = 0;
                g_m.open_pal_id = 0;
                overlay_hide_window();
            }
            SDL_Delay(50);
            continue;
        }
        if (g_overlay_window_hidden) {
            overlay_set_menu_visible(g_ui.menu_open);
        }
        feat_refresh_camera();
        if ((frame & 1) == 0) feat_tick();
        if ((frame & 63) == 0) overlay_force_topmost();
        if (g_marker_va && g_marker_size && frame % 60 == 0) {
            if (rr_read(g_tgt_cr3, g_marker_va, g_live, 64) == 0) {
                g_live_ok = 1;
                set_status("marker read ok");
            } else {
                g_live_ok = 0;
            }
        }

        /* Clear background with exact color-key (16, 16, 16) */
        SDL_SetRenderDrawBlendMode(g_renderer, SDL_BLENDMODE_NONE);
        SDL_SetRenderDrawColor(g_renderer, 16, 16, 16, 255);
        SDL_RenderClear(g_renderer);

        /* Render in-game ESP, Loot, Radar, FOV, Crosshair, Watermark */
        f_draw_overlay(g_screen_w, g_screen_h);

        /* Render BlueLock Menu, Popups, Toasts, and Custom Cursor */
        ui_begin_frame((float)mx, (float)my, lmb_down, wheel_delta, dt);
        if (g_ui.menu_open)
            draw_bluelock_menu();
        ui_end_frame();
        ui_draw_toasts(dt);
        if (g_ui.menu_open)
            ui_draw_cursor((float)mx, (float)my);

        SDL_RenderPresent(g_renderer);
        frame++;
        SDL_Delay(1);
    }

    if (g_unregister_hotkey && g_overlay_hwnd) {
        g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_INSERT);
        g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_MENU);
        g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_ESP);
        g_unregister_hotkey(g_overlay_hwnd, RR_HOTKEY_FREECAM);
    }
    SDL_SetWindowsMessageHook(0, 0);
    if (g_font_tex) SDL_DestroyTexture(g_font_tex);
    SDL_DestroyRenderer(g_renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 0;
}

int gui_start(u64 (*fn_export_)(u64, u64), u64 (*fn_fnv_)(const char*)) {
    g_pe_export_by_hash = fn_export_;
    g_fnv = fn_fnv_;
    typedef NTSTATUS (*fn_RtlCreateUserThread)(u64, void*, u8, u32, u64, u64, void*, void*, u64*, void*);
    u64 ntdll = find_module("ntdll.dll");
    fn_RtlCreateUserThread create_th =
        (fn_RtlCreateUserThread)resolve(ntdll, "RtlCreateUserThread");
    if (!create_th) return -1;
    u64 th = 0;
    gui_stage(5);
    NTSTATUS st = create_th(0xFFFFFFFFFFFFFFFFull, 0, 0, 0, 0, 0,
                            (void*)&gui_thread, 0, &th, 0);
    if (st != 0) {
        if (g_prm) g_prm->out_dbg[62] = (u8)st;
        return -1;
    }
    gui_stage(6);
    return 0;
}
