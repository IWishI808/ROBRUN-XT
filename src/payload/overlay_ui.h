#ifndef ROBRUN_OVERLAY_UI_H
#define ROBRUN_OVERLAY_UI_H
/*
 * overlay_ui.h — BlueLock UI state, tabs, Bezier+Noise math, font metrics,
 * skin showcase metadata, and toast ring buffer for ROB RUN External SDL overlay.
 *
 * Pure C, no CRT dependency, host-testable and shared with gui.c / features.c.
 */
#include <stdint.h>
#include "generated_font_c.h"

#define RR_TOAST_INFO    0
#define RR_TOAST_WARNING 1
#define RR_TOAST_ERROR   2
#define RR_TOAST_SUCCESS 3
#define RR_MAX_TOASTS    8

#define RR_SKIN_CAT_COUNT     20
#define RR_WEAPON_BASE_COUNT  17
#define RR_MAX_PROFILES       16
#define RR_MAX_FRIENDS        64

typedef struct rr_color {
    float r, g, b, a;
} rr_color;

typedef struct rr_toast_entry {
    char  message[128];
    int   type;
    float elapsed;
    int   active;
} rr_toast_entry;

typedef struct rr_role_esp_cfg {
    int enabled;
    int chams;
    int box;
    int skeleton;
    int head_marker;
    int name;
    int role_badge;
    int weapon;
    int distance;
    int health;
    int armor;
    int crouch;
    int view_fov;
    int snapline;
    int oof_arrow;
} rr_role_esp_cfg;

typedef struct rr_skin_preview_item {
    const char* name;
    const char* subtitle;
    const char* weapon_base;
    int         rarity;      /* 1..5 */
    int         has_swatch;
    float       sr, sg, sb;
} rr_skin_preview_item;

typedef struct rr_ui_actor_entry {
    int   entity_id;
    int   role;         /* 0=Unknown, 1=Cop, 2=Robber, 3=Citizen, 4=Prisoner, 5=Settler, 6=Clan, 7=Hubber */
    int   is_bot;
    int   is_friend;
    float distance;
    char  name[48];
    char  role_name[24];
} rr_ui_actor_entry;

typedef struct rr_ui_state {
    /* Window & Chrome */
    int   menu_open;
    int   selected_tab;       /* 0=Combat, 1=Visuals, 2=World, 3=Utility, 4=Skins, 5=Settings */
    int   combat_subtab;      /* 0=Aimbot, 1=Triggerbot, 2=Weapon, 3=Friends */
    int   visuals_subtab;     /* 0=Players, 1=Chams & Local, 2=Alerts & Radar */
    int   world_subtab;       /* 0=Loot, 1=Vehicles & Devices, 2=Bases & Stations, 3=Atmosphere */
    float window_x;
    float window_y;
    float window_w;
    float window_h;
    int   collapsed;
    float collapse_t;
    float scroll_y;
    float text_scale;
    int   text_outline;
    char  keybind_hint[32];
    char  footer_text[48];
    int   footer_active;

    /* Per-role configs */
    int             selected_role_tab;
    rr_role_esp_cfg role_robber;
    rr_role_esp_cfg role_police;
    rr_role_esp_cfg role_civilian;

    /* Tab 0: Combat -> Aimbot */
    int   memory_aim_enabled;
    int   silent_aim_enabled;
    int   aim_key;
    int   silent_aim_key;
    float aim_smooth;
    int   aim_silent_hit_chance;
    int   aim_bone;           /* 0=Head, 1=Neck, 2=Chest, 3=Pelvis */
    float aim_max_distance;
    int   aim_visible_only;
    int   aim_skip_knocked;
    int   aim_closest_first;
    int   aim_target_clan;
    int   aim_target_police;
    int   only_robbers;
    int   aim_draw_fov;
    float aim_fov_px;
    int   aim_fov_spin;
    int   aim_fov_fill;

    /* Tab 0: Combat -> Bezier & Human Noise */
    int   aim_bezier_enabled;
    int   aim_bezier_draw_path;
    float aim_bezier_curve_arch;
    float aim_bezier_overshoot;
    float aim_bezier_bias1;
    float aim_bezier_bias2;
    float aim_bezier_speed_profile;
    int   aim_noise_enabled;
    float aim_noise_amplitude;
    float aim_noise_frequency;
    int   aim_noise_octaves;
    float aim_noise_roughness;
    float aim_noise_damping;

    /* Tab 0: Combat -> Triggerbot */
    int   trigger_enabled;
    int   trigger_visible_only;
    int   trigger_key;
    float trigger_max_distance;
    int   trigger_cooldown_ms;

    /* Tab 0: Combat -> Weapon & Crosshair */
    int   no_recoil_enabled;
    int   no_recoil_percent;
    int   no_spread_enabled;
    int   no_spread_percent;
    int   crosshair_enabled;
    int   crosshair_hide_native;
    int   crosshair_style;    /* 0..5 */
    int   crosshair_spin;
    float crosshair_spin_speed;
    int   crosshair_pulse;
    float crosshair_size;
    float crosshair_gap;
    float crosshair_thickness;
    int   crosshair_dot;
    int   crosshair_outline;
    int   crosshair_rainbow;
    float crosshair_color[3];

    /* Tab 0: Combat -> Friends */
    int   friend_ids[RR_MAX_FRIENDS];
    int   friend_count;
    float friend_scroll_y;

    /* Tab 1: Visuals -> Players */
    int   esp_enabled;
    int   show_clan;
    int   show_police;
    int   esp_visible_only;
    int   esp_visible_colors;
    int   draw_boxes;
    int   corner_boxes;
    int   draw_box_fill;
    float box_thickness;
    int   draw_skeleton;
    float skeleton_max_distance;
    int   draw_head_marker;
    int   draw_view_fov;
    int   draw_snaplines;
    int   draw_names;
    int   draw_roles;
    int   draw_health;
    int   draw_armor;
    int   draw_weapons;
    int   show_weapon_rarity;
    int   draw_crouch;
    int   draw_distance;
    float max_distance;

    /* Tab 1: Visuals -> Chams & Local */
    int   player_chams;
    int   chams_style;        /* 0..5 */
    float chams_opacity;
    int   glow_enabled;
    float glow_intensity;
    int   local_chams;
    int   local_skeleton;
    int   local_box;
    int   shot_tracers;
    float tracer_duration;
    float tracer_thickness;

    /* Tab 1: Visuals -> Alerts & Radar */
    int   oof_arrows;
    int   oof_style;          /* 0=Chevron, 1=Stealth Jet, 2=Triangle */
    float oof_radius;
    float oof_size;
    int   last_seen_enabled;
    float last_seen_lifetime_sec;
    float last_seen_color[3];
    int   aiming_at_you_enabled;
    int   aiming_at_you_arrows;
    int   aiming_at_you_banner;
    int   aiming_at_you_sightline;
    float aiming_at_you_angle_deg;
    float aiming_at_you_max_dist;
    int   radar_enabled;
    int   radar_rotate;
    int   radar_world;
    float radar_size;
    float radar_range;
    float radar_x;
    float radar_y;

    /* Tab 2: World -> Loot */
    int      loot_enabled;
    int      loot_show_prices;
    int      loot_show_counts;
    int      loot_show_rarity;
    uint32_t loot_rarity_mask; /* bits 0..5 = Common..Exotic */
    float    loot_max_distance;
    int      loot_loose;
    int      loot_cargo;
    int      loot_nodes;
    int      loot_containers;
    int      loot_dropped;
    int      loot_vehicle;
    int      loot_cat_weapons;
    int      loot_cat_ammo;
    int      loot_cat_equipment;
    int      loot_cat_medicine;
    int      loot_cat_grenades;
    int      loot_cat_valuables;
    int      loot_cat_tools;
    int      loot_cat_cash;
    int      loot_cat_other;
    float    loot_rarity_colors[6][3];

    /* Tab 2: World -> Vehicles & Devices */
    int   vehicle_enabled;
    int   vehicle_occupants;
    int   vehicle_chams;
    int   object_enabled;
    int   loot_doors;
    int   roulette_enabled;
    int   alarm_cameras;
    int   security_panels;
    int   loot_show_object_state;

    /* Tab 2: World -> Bases & Stations */
    int   base_enabled;
    int   base_nearest_only;
    float base_max_distance;
    int   base_show_storage;
    int   base_show_cargo;
    int   base_show_farms;
    int   base_show_defense;
    int   base_show_house_totals;
    int   station_sell;
    int   station_cargo_services;
    int   station_traders;
    int   station_banks;
    int   station_cash_withdrawal;
    int   station_launderers;

    /* Tab 2: World -> Atmosphere */
    int   world_no_fog;
    int   world_custom_fog;
    int   world_fog_theme;    /* 0..4 */
    float world_fog_density;
    float world_fog_distance;
    float world_sky_glow;
    int   world_rain;

    /* Tab 3: Utility */
    int   fast_reveal_enabled;
    int   loot_vacuum_auto;
    float loot_vacuum_radius;
    int   auto_heal_enabled;
    float auto_heal_threshold;
    int   auto_armor_enabled;
    float auto_armor_threshold;
    int   auto_join_pd;
    int   custom_camera_fov_enabled;
    float custom_camera_fov;
    int   freecam_enabled;
    int   freecam_key;
    float freecam_speed;

    /* Tab 4: Skin Changer */
    int   skin_top_tab;       /* 1,3,4,2,11,12,15,16,14,17,100,0 */
    int   skin_color_subcat;  /* 5..10, 13, 18, 19 */
    int   skin_selected_cat;
    int   skin_selected_weapon_base;
    int   skin_cat_enabled[RR_SKIN_CAT_COUNT];
    int   skin_cat_indices[RR_SKIN_CAT_COUNT];
    int   skin_weapon_indices[RR_WEAPON_BASE_COUNT];

    /* Tab 5: Settings */
    int   draw_watermark;
    int   streamer_mode;
    int   toggle_menu_key;
    int   toggle_esp_key;
    int   binding_menu_key;
    int   binding_esp_key;
    int   binding_aim_key;
    int   binding_silent_key;
    int   binding_trigger_key;
    int   binding_freecam_key;
    char  active_profile_name[48];
    char  profile_name_input[48];
    int   selected_profile_idx;
    int   profile_count;
    char  profile_names[RR_MAX_PROFILES][48];
    int   save_profile_popup;
    char  config_status[64];

    /* Live match diagnostics & Physical R/W Backend Telemetry */
    int      diag_camera_valid;
    int      diag_actor_count;
    int      diag_loot_count;
    int      diag_vehicle_count;
    int      diag_station_count;
    int      diag_base_count;
    int      diag_chain_stage;  /* 0=None,1=Modules,2=GOM,3=UnityEntry,4=Game,5=GameModel,6=BattleModel,7=WorldEnt */
    char     diag_chain_status[80];
    int      pickup_nearest_now;
    uint32_t rw_read_count;
    uint32_t rw_write_count;
    uint32_t rw_read_fail;
    uint32_t rw_write_fail;
    uint64_t rw_last_read_va;
    uint64_t rw_last_write_va;
    int      rw_test_requested;
    int      rw_test_status;    /* 0=Idle, 1=PASS, -1=FAIL */
    char     rw_test_summary[96];
    rr_ui_actor_entry live_actors[64];
    int      live_actor_count;

    /* Toasts */
    rr_toast_entry toasts[RR_MAX_TOASTS];
} rr_ui_state;

/* ---- No-CRT string & math helpers ---- */
static inline int rr_streq(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static inline void rr_strcopy(char* dst, int cap, const char* src) {
    if (!dst || cap <= 0) return;
    int i = 0;
    if (src) {
        while (src[i] && i < cap - 1) { dst[i] = src[i]; i++; }
    }
    dst[i] = 0;
}

static inline float rr_clampf(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

static inline float rr_sinf(float x) {
    const float PI = 3.14159265f;
    const float TWO_PI = 6.28318530f;
    x = x - TWO_PI * (float)(int)(x / TWO_PI);
    if (x > PI) x -= TWO_PI;
    if (x < -PI) x += TWO_PI;
    float x2 = x * x;
    float x3 = x2 * x;
    float x5 = x3 * x2;
    float x7 = x5 * x2;
    float x9 = x7 * x2;
    return x - x3 / 6.0f + x5 / 120.0f - x7 / 5040.0f + x9 / 362880.0f;
}

static inline float rr_cosf(float x) {
    const float PI = 3.14159265f;
    const float TWO_PI = 6.28318530f;
    x = x - TWO_PI * (float)(int)(x / TWO_PI);
    if (x > PI) x -= TWO_PI;
    if (x < -PI) x += TWO_PI;
    float x2 = x * x;
    float x4 = x2 * x2;
    float x6 = x4 * x2;
    float x8 = x6 * x2;
    return 1.0f - x2 / 2.0f + x4 / 24.0f - x6 / 720.0f + x8 / 40320.0f;
}

static inline float rr_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float r = x > 1.0f ? x : 1.0f;
    for (int i = 0; i < 16; i++) r = 0.5f * (r + x / r);
    return r;
}

static inline float rr_wrap_pi(float rad) {
    const float PI = 3.14159265f;
    const float TWO_PI = 6.28318530f;
    while (rad >  PI) rad -= TWO_PI;
    while (rad < -PI) rad += TWO_PI;
    return rad;
}

static inline float rr_atanf(float z) {
    int inv = 0, neg = 0;
    if (z < 0.0f) { neg = 1; z = -z; }
    if (z > 1.0f) { inv = 1; z = 1.0f / z; }
    float z2 = z * z;
    float a = z * (0.9998660f + z2 * (-0.3302995f + z2 * (0.1801410f + z2 * (-0.0851330f + z2 * 0.0208351f))));
    if (inv) a = 1.57079632f - a;
    return neg ? -a : a;
}

static inline float rr_atan2f(float y, float x) {
    const float PI = 3.14159265f;
    const float HALF_PI = 1.57079632f;
    if (x > 0.0f) return rr_atanf(y / x);
    if (x < 0.0f) return (y >= 0.0f) ? (rr_atanf(y / x) + PI) : (rr_atanf(y / x) - PI);
    if (y > 0.0f) return HALF_PI;
    if (y < 0.0f) return -HALF_PI;
    return 0.0f;
}

static inline void rr_euler_to_quat(float yaw, float pitch, float roll, float out_q[4]) {
    float sx = rr_sinf(pitch * 0.5f), cx = rr_cosf(pitch * 0.5f);
    float sy = rr_sinf(yaw   * 0.5f), cy = rr_cosf(yaw   * 0.5f);
    float sz = rr_sinf(roll  * 0.5f), cz = rr_cosf(roll  * 0.5f);
    out_q[0] = cx * sy * sz + sx * cy * cz;
    out_q[1] = cx * sy * cz - sx * cy * sz;
    out_q[2] = cx * cy * sz - sx * sy * cz;
    out_q[3] = cx * cy * cz + sx * sy * sz;
}

/* Sample bilinear 4x4 alpha footprint from the 48px-baked font atlas + midtone sharpening */
static inline unsigned char rr_font_sharpen_alpha(unsigned int a) {
    if (a == 0u) return 0;
    if (a >= 250u) return 255;
    float norm = (float)a * (1.0f / 255.0f);
    float curved = norm * (1.28f - 0.28f * norm);
    if (curved > 1.0f) curved = 1.0f;
    unsigned int out = (unsigned int)(curved * 255.0f + 0.5f);
    return (unsigned char)(out > 255u ? 255u : out);
}

static inline unsigned char rr_font_sample_bilinear(float u, float v) {
    float fx = u * (float)RR_FONT_ATLAS_WIDTH  - 0.5f;
    float fy = v * (float)RR_FONT_ATLAS_HEIGHT - 0.5f;
    int x0 = (int)fx;
    int y0 = (int)fy;
    if (fx < 0.0f) x0 = 0;
    if (fy < 0.0f) y0 = 0;
    float tx = fx - (float)x0;
    float ty = fy - (float)y0;
    if (tx < 0.0f) tx = 0.0f;
    if (ty < 0.0f) ty = 0.0f;
    int x1 = x0 + 1;
    int y1 = y0 + 1;
    if (x0 >= RR_FONT_ATLAS_WIDTH)  x0 = RR_FONT_ATLAS_WIDTH - 1;
    if (x1 >= RR_FONT_ATLAS_WIDTH)  x1 = RR_FONT_ATLAS_WIDTH - 1;
    if (y0 >= RR_FONT_ATLAS_HEIGHT) y0 = RR_FONT_ATLAS_HEIGHT - 1;
    if (y1 >= RR_FONT_ATLAS_HEIGHT) y1 = RR_FONT_ATLAS_HEIGHT - 1;

    float a00 = (float)g_rr_font_atlas[y0 * RR_FONT_ATLAS_WIDTH + x0];
    float a10 = (float)g_rr_font_atlas[y0 * RR_FONT_ATLAS_WIDTH + x1];
    float a01 = (float)g_rr_font_atlas[y1 * RR_FONT_ATLAS_WIDTH + x0];
    float a11 = (float)g_rr_font_atlas[y1 * RR_FONT_ATLAS_WIDTH + x1];
    float top = a00 + (a10 - a00) * tx;
    float bot = a01 + (a11 - a01) * tx;
    float val = top + (bot - top) * ty;
    return rr_font_sharpen_alpha((unsigned int)(val + 0.5f));
}

/* ---- Tab & Subtab definitions (exact match with ROBRUN-RINGX) ---- */
static inline int rr_ui_tab_count(void) { return 6; }

static inline const char* rr_ui_tab_title(int idx) {
    static const char* const titles[6] = {
        "Combat", "Visuals", "World", "Utility", "Skin Changer", "Settings"
    };
    return (idx >= 0 && idx < 6) ? titles[idx] : "ROB RUN";
}

static inline const char* rr_ui_tab_sidebar_label(int idx) {
    static const char* const labels[6] = {
        "Combat", "Visuals", "World", "Utility", "Skins", "Settings"
    };
    return (idx >= 0 && idx < 6) ? labels[idx] : "";
}

static inline const char* rr_ui_tab_icon(int idx) {
    static const char* const icons[6] = {
        "fire", "users", "server", "sliders", "shield", "gear"
    };
    return (idx >= 0 && idx < 6) ? icons[idx] : "gear";
}

static inline int rr_ui_subtab_count(int tab) {
    if (tab == 0) return 4;
    if (tab == 1) return 3;
    if (tab == 2) return 4;
    return 0;
}

static inline const char* rr_ui_subtab_title(int tab, int sub) {
    static const char* const combat_subs[4] = {
        "Aimbot", "Triggerbot", "Weapon", "Friends"
    };
    static const char* const visuals_subs[3] = {
        "Players", "Chams & Local", "Alerts & Radar"
    };
    static const char* const world_subs[4] = {
        "Loot", "Vehicles & Devices", "Bases & Stations", "Atmosphere"
    };
    if (tab == 0 && sub >= 0 && sub < 4) return combat_subs[sub];
    if (tab == 1 && sub >= 0 && sub < 3) return visuals_subs[sub];
    if (tab == 2 && sub >= 0 && sub < 4) return world_subs[sub];
    return "";
}

/* ---- Font & Icon Lookup ---- */
static inline int rr_ui_find_icon(const char* name) {
    if (!name) return -1;
    for (int i = 0; i < RR_FONT_NUM_ICONS; i++) {
        if (rr_streq(g_rr_icon_names[i], name))
            return i;
    }
    return -1;
}

static inline float rr_ui_icon_aspect(int index) {
    if (index < 0 || index >= RR_FONT_NUM_ICONS) return 1.0f;
    return g_rr_font_icons[index].aspect;
}

static inline float rr_ui_measure_text(const char* text, float scale) {
    if (!text) return 0.0f;
    float w = 0.0f;
    while (*text) {
        unsigned char c = (unsigned char)*text++;
        if (c < RR_FONT_FIRST_CHAR || c >= RR_FONT_LAST_CHAR) {
            if (c == ' ') w += g_rr_font_glyphs[0].width * scale;
            continue;
        }
        w += g_rr_font_glyphs[c - RR_FONT_FIRST_CHAR].width * scale;
    }
    return w;
}

/* ---- Aimbot Cubic Bezier & Multi-Octave Human Noise Math ---- */
static inline float rr_pow_approx(float base, float exp) {
    base = rr_clampf(base, 0.0f, 1.0f);
    if (base <= 0.0f) return 0.0f;
    if (base >= 1.0f) return 1.0f;
    /* Pade-style rational approximation matching PowApproxAim */
    float num = base;
    float den = exp + (1.0f - exp) * base;
    return (den > 1e-5f) ? rr_clampf(num / den, 0.0f, 1.0f) : 0.0f;
}

static inline void rr_ui_eval_noise(const rr_ui_state* st, float t, float time_sec,
                                    float* out_fwd, float* out_perp) {
    *out_fwd = 0.0f;
    *out_perp = 0.0f;
    if (!st || !st->aim_noise_enabled || st->aim_noise_amplitude <= 0.01f)
        return;
    int octaves = st->aim_noise_octaves < 1 ? 1 : (st->aim_noise_octaves > 4 ? 4 : st->aim_noise_octaves);
    float roughness = rr_clampf(st->aim_noise_roughness, 0.10f, 0.90f);
    float freq = rr_clampf(st->aim_noise_frequency, 0.5f, 15.0f);
    float damping = rr_clampf(st->aim_noise_damping, 0.0f, 1.0f);

    float sum_perp = 0.0f, sum_fwd = 0.0f, amp_sum = 0.0f;
    float cur_amp = 1.0f, cur_freq = freq;
    static const float phase_perp[4] = { 0.37f, 1.91f, 3.53f, 5.17f };
    static const float phase_fwd[4]  = { 1.13f, 2.77f, 4.29f, 5.89f };

    for (int o = 0; o < octaves; o++) {
        float arg_p = (time_sec * cur_freq + t * (1.25f + (float)o * 0.85f)) * 6.2831853f + phase_perp[o];
        float arg_f = (time_sec * cur_freq * 1.23f + t * (1.60f + (float)o * 0.95f)) * 6.2831853f + phase_fwd[o];
        sum_perp += rr_sinf(arg_p) * cur_amp;
        sum_fwd  += rr_cosf(arg_f) * cur_amp * 0.48f;
        amp_sum  += cur_amp;
        cur_amp  *= roughness;
        cur_freq *= 2.07f;
    }
    if (amp_sum > 1e-5f) {
        sum_perp /= amp_sum;
        sum_fwd  /= amp_sum;
    }
    float start_ramp = rr_clampf(t * 4.5f, 0.0f, 1.0f);
    float end_damp   = rr_pow_approx(rr_clampf(1.0f - t, 0.0f, 1.0f), 0.35f + damping * 1.85f);
    float norm_amp   = rr_clampf(st->aim_noise_amplitude, 0.0f, 25.0f) * 0.0115f;
    float env        = start_ramp * end_damp * norm_amp;
    *out_perp = sum_perp * env;
    *out_fwd  = sum_fwd  * env;
}

static inline void rr_ui_eval_bezier(const rr_ui_state* st, float t, float time_sec,
                                     int include_noise, float* out_fwd, float* out_perp) {
    t = rr_clampf(t, 0.0f, 1.0f);
    if (st && st->aim_bezier_enabled) {
        float b1   = rr_clampf(st->aim_bezier_bias1, 0.05f, 0.95f);
        float b2   = rr_clampf(st->aim_bezier_bias2, 0.05f, 0.95f);
        float arch = rr_clampf(st->aim_bezier_curve_arch, -1.0f, 1.0f);
        float over = rr_clampf(st->aim_bezier_overshoot, -1.0f, 1.0f);
        float u  = 1.0f - t;
        float u2 = u * u;
        float t2 = t * t;
        *out_fwd  = 3.0f * u2 * t * b1 + 3.0f * u * t2 * b2 + t2 * t;
        *out_perp = 3.0f * u2 * t * arch + 3.0f * u * t2 * over;
    } else {
        *out_fwd  = t;
        *out_perp = 0.0f;
    }
    if (include_noise && st && st->aim_noise_enabled) {
        float nf = 0.0f, np = 0.0f;
        rr_ui_eval_noise(st, t, time_sec, &nf, &np);
        *out_fwd  += nf;
        *out_perp += np;
    }
}

/* ---- Skin Changer Metadata (12 top categories, 9 color subcats, 17 weapons) ---- */
static inline int rr_ui_skin_top_tab_count(void) { return 12; }

static inline const char* const* rr_ui_skin_top_tab_labels(void) {
    static const char* const labels[12] = {
        "Outfit", "Hair", "Head", "Beard", "Bag", "Mask",
        "Keychain", "Tattoo", "Marks", "Makeup", "Colors", "Weapon"
    };
    return labels;
}

static inline const int* rr_ui_skin_top_tab_values(void) {
    static const int vals[12] = {
        1, 3, 4, 2, 11, 12, 15, 16, 14, 17, 100, 0
    };
    return vals;
}

static inline int rr_ui_weapon_base_count(void) { return RR_WEAPON_BASE_COUNT; }

static inline const char* rr_ui_weapon_base_label(int idx) {
    static const char* const labels[RR_WEAPON_BASE_COUNT] = {
        "MC-10", "JP-7", "DP-9", "KL-545", "CB-45", "Harris 500",
        "RC-556", "STAR-H", "SR Reaper", "PDW-90", "AP Scalar",
        "ORDR-12", "LBR-44", "TAG-12K", "DRM-14", "LMG", "Vulture .50"
    };
    return (idx >= 0 && idx < RR_WEAPON_BASE_COUNT) ? labels[idx] : "Weapon";
}

/* ---- Toast Notification System ---- */
static inline void rr_ui_toast_clear(rr_ui_state* st) {
    if (!st) return;
    for (int i = 0; i < RR_MAX_TOASTS; i++) {
        st->toasts[i].active = 0;
        st->toasts[i].elapsed = 0.0f;
        st->toasts[i].message[0] = 0;
    }
}

static inline void rr_ui_toast_push(rr_ui_state* st, int type, const char* msg) {
    if (!st || !msg) return;
    int slot = -1;
    float oldest = -1.0f;
    int oldest_idx = 0;
    for (int i = 0; i < RR_MAX_TOASTS; i++) {
        if (!st->toasts[i].active) { slot = i; break; }
        if (st->toasts[i].elapsed > oldest) {
            oldest = st->toasts[i].elapsed;
            oldest_idx = i;
        }
    }
    if (slot < 0) slot = oldest_idx;
    st->toasts[slot].type = type;
    st->toasts[slot].elapsed = 0.0f;
    rr_strcopy(st->toasts[slot].message, 128, msg);
    st->toasts[slot].active = 1;
}

static inline void rr_ui_toast_tick(rr_ui_state* st, float dt) {
    if (!st) return;
    const float total_life = 4.3f; /* 0.3 fade_in + 3.0 display + 1.0 fade_out */
    for (int i = 0; i < RR_MAX_TOASTS; i++) {
        if (!st->toasts[i].active) continue;
        st->toasts[i].elapsed += dt;
        if (st->toasts[i].elapsed > total_life)
            st->toasts[i].active = 0;
    }
}

static inline int rr_ui_toast_active_count(const rr_ui_state* st) {
    if (!st) return 0;
    int c = 0;
    for (int i = 0; i < RR_MAX_TOASTS; i++)
        if (st->toasts[i].active) c++;
    return c;
}

/* ---- Bezier trajectory presets (Human S-Flick, Smooth Wrist Arc, High Adrenaline, Clean Default) ---- */
static inline void rr_ui_apply_bezier_preset(rr_ui_state* st, int preset) {
    if (!st) return;
    st->aim_bezier_enabled = 1;
    st->aim_noise_enabled  = 1;
    if (preset == 0) {
        /* Human S-Flick */
        st->aim_bezier_curve_arch    = 0.34f;
        st->aim_bezier_overshoot     = -0.16f;
        st->aim_bezier_bias1         = 0.26f;
        st->aim_bezier_bias2         = 0.74f;
        st->aim_bezier_speed_profile = 1.40f;
        st->aim_noise_amplitude      = 4.8f;
        st->aim_noise_frequency      = 4.2f;
        st->aim_noise_octaves        = 3;
        st->aim_noise_roughness      = 0.52f;
        st->aim_noise_damping        = 0.85f;
    } else if (preset == 1) {
        /* Smooth Wrist Arc */
        st->aim_bezier_curve_arch    = 0.46f;
        st->aim_bezier_overshoot     = 0.22f;
        st->aim_bezier_bias1         = 0.32f;
        st->aim_bezier_bias2         = 0.68f;
        st->aim_bezier_speed_profile = 1.20f;
        st->aim_noise_amplitude      = 2.6f;
        st->aim_noise_frequency      = 3.0f;
        st->aim_noise_octaves        = 2;
        st->aim_noise_roughness      = 0.42f;
        st->aim_noise_damping        = 0.92f;
    } else if (preset == 2) {
        /* High Adrenaline Jitter */
        st->aim_bezier_curve_arch    = 0.24f;
        st->aim_bezier_overshoot     = -0.28f;
        st->aim_bezier_bias1         = 0.20f;
        st->aim_bezier_bias2         = 0.80f;
        st->aim_bezier_speed_profile = 1.75f;
        st->aim_noise_amplitude      = 9.5f;
        st->aim_noise_frequency      = 7.8f;
        st->aim_noise_octaves        = 4;
        st->aim_noise_roughness      = 0.65f;
        st->aim_noise_damping        = 0.75f;
    } else {
        /* Reset: Clean Default */
        st->aim_bezier_curve_arch    = 0.32f;
        st->aim_bezier_overshoot     = -0.14f;
        st->aim_bezier_bias1         = 0.28f;
        st->aim_bezier_bias2         = 0.74f;
        st->aim_bezier_speed_profile = 1.35f;
        st->aim_noise_amplitude      = 4.5f;
        st->aim_noise_frequency      = 4.2f;
        st->aim_noise_octaves        = 3;
        st->aim_noise_roughness      = 0.52f;
        st->aim_noise_damping        = 0.85f;
    }
}

/* ---- Friends list helpers ---- */
static inline int rr_ui_is_friend(const rr_ui_state* st, int entity_id) {
    if (!st || entity_id <= 0) return 0;
    for (int i = 0; i < st->friend_count; i++)
        if (st->friend_ids[i] == entity_id) return 1;
    return 0;
}

static inline void rr_ui_set_friend(rr_ui_state* st, int entity_id, int is_friend) {
    if (!st || entity_id <= 0) return;
    for (int i = 0; i < st->friend_count; i++) {
        if (st->friend_ids[i] == entity_id) {
            if (!is_friend) {
                st->friend_ids[i] = st->friend_ids[st->friend_count - 1];
                st->friend_count--;
            }
            return;
        }
    }
    if (is_friend && st->friend_count < RR_MAX_FRIENDS) {
        st->friend_ids[st->friend_count++] = entity_id;
    }
}

/* ---- Virtual-key display name lookup (matches menu::GetKeyName) ---- */
static inline const char* rr_ui_key_name(int vk) {
    switch (vk) {
    case 0x01: return "LMB";
    case 0x02: return "RMB";
    case 0x04: return "MMB";
    case 0x05: return "Mouse 4";
    case 0x06: return "Mouse 5";
    case 0x08: return "Backspace";
    case 0x09: return "Tab";
    case 0x0D: return "Enter";
    case 0x10: return "Shift";
    case 0xA0: return "LShift";
    case 0xA1: return "RShift";
    case 0x11: return "Ctrl";
    case 0xA2: return "LCtrl";
    case 0xA3: return "RCtrl";
    case 0x12: return "Alt";
    case 0xA4: return "LAlt";
    case 0xA5: return "RAlt";
    case 0x14: return "CapsLock";
    case 0x1B: return "Esc";
    case 0x20: return "Space";
    case 0x21: return "PgUp";
    case 0x22: return "PgDn";
    case 0x23: return "End";
    case 0x24: return "Home";
    case 0x25: return "Left";
    case 0x26: return "Up";
    case 0x27: return "Right";
    case 0x28: return "Down";
    case 0x2D: return "Insert";
    case 0x2E: return "Delete";
    case 0x70: return "F1";
    case 0x71: return "F2";
    case 0x72: return "F3";
    case 0x73: return "F4";
    case 0x74: return "F5";
    case 0x75: return "F6";
    case 0x76: return "F7";
    case 0x77: return "F8";
    case 0x78: return "F9";
    case 0x79: return "F10";
    case 0x7A: return "F11";
    case 0x7B: return "F12";
    default: break;
    }
    if (vk >= 'A' && vk <= 'Z') {
        static char lbuf[26][2];
        int idx = vk - 'A';
        lbuf[idx][0] = (char)vk;
        lbuf[idx][1] = 0;
        return lbuf[idx];
    }
    if (vk >= '0' && vk <= '9') {
        static char dbuf[10][2];
        int idx = vk - '0';
        dbuf[idx][0] = (char)vk;
        dbuf[idx][1] = 0;
        return dbuf[idx];
    }
    return "?";
}

/* ---- Default initialization matching ApplyDefaultSettings in overlay.cpp ---- */
static inline void rr_ui_init_defaults(rr_ui_state* st) {
    if (!st) return;
    unsigned char* p = (unsigned char*)st;
    for (unsigned long i = 0; i < sizeof(*st); i++) p[i] = 0;

    st->menu_open    = 1;
    st->selected_tab = 0;
    st->window_x     = 50.0f;
    st->window_y     = 50.0f;
    st->window_w     = 920.0f;
    st->window_h     = 640.0f;
    st->text_scale   = 1.05f;
    st->text_outline = 0;
    rr_strcopy(st->keybind_hint, sizeof(st->keybind_hint), "F5 / INS");
    rr_strcopy(st->footer_text, sizeof(st->footer_text), "IN LOBBY  |  v2.0");
    st->footer_active = 0;

    rr_role_esp_cfg def_role = { 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0 };
    st->role_robber   = def_role;
    st->role_police   = def_role;
    st->role_civilian = def_role;

    /* Combat */
    st->memory_aim_enabled       = 1;
    st->silent_aim_enabled       = 1;
    st->aim_key                  = 0x01; /* VK_LBUTTON */
    st->silent_aim_key           = 0x02; /* VK_RBUTTON */
    st->aim_smooth               = 5.0f;
    st->aim_silent_hit_chance    = 100;
    st->aim_bone                 = 0;
    st->aim_max_distance         = 200.0f;
    st->aim_visible_only         = 0;
    st->aim_skip_knocked         = 1;
    st->aim_closest_first        = 0;
    st->aim_target_clan          = 0;
    st->aim_target_police        = 0;
    st->only_robbers             = 0;
    st->aim_draw_fov             = 1;
    st->aim_fov_px               = 150.0f;
    st->aim_fov_spin             = 0;
    st->aim_fov_fill             = 0;

    st->aim_bezier_enabled       = 1;
    st->aim_bezier_draw_path     = 1;
    st->aim_bezier_curve_arch    = 0.32f;
    st->aim_bezier_overshoot     = -0.14f;
    st->aim_bezier_bias1         = 0.28f;
    st->aim_bezier_bias2         = 0.74f;
    st->aim_bezier_speed_profile = 1.35f;
    st->aim_noise_enabled        = 1;
    st->aim_noise_amplitude      = 4.5f;
    st->aim_noise_frequency      = 4.2f;
    st->aim_noise_octaves        = 3;
    st->aim_noise_roughness      = 0.52f;
    st->aim_noise_damping        = 0.85f;

    st->trigger_enabled          = 0;
    st->trigger_visible_only     = 1;
    st->trigger_key              = 0x05; /* VK_XBUTTON1 */
    st->trigger_max_distance     = 200.0f;
    st->trigger_cooldown_ms      = 180;

    st->no_recoil_enabled        = 0;
    st->no_recoil_percent        = 100;
    st->no_spread_enabled        = 0;
    st->no_spread_percent        = 100;

    st->crosshair_enabled        = 0;
    st->crosshair_hide_native    = 0;
    st->crosshair_style          = 0;
    st->crosshair_spin           = 1;
    st->crosshair_spin_speed     = 1.8f;
    st->crosshair_pulse          = 0;
    st->crosshair_size           = 11.0f;
    st->crosshair_gap            = 4.5f;
    st->crosshair_thickness      = 1.8f;
    st->crosshair_dot            = 1;
    st->crosshair_outline        = 1;
    st->crosshair_rainbow        = 0;
    st->crosshair_color[0]       = 0.13f;
    st->crosshair_color[1]       = 0.92f;
    st->crosshair_color[2]       = 0.98f;

    /* Visuals */
    st->esp_enabled              = 1;
    st->show_clan                = 1;
    st->show_police              = 1;
    st->esp_visible_only         = 0;
    st->esp_visible_colors       = 0;
    st->draw_boxes               = 1;
    st->corner_boxes             = 1;
    st->draw_box_fill            = 0;
    st->box_thickness            = 1.5f;
    st->draw_skeleton            = 1;
    st->skeleton_max_distance    = 350.0f;
    st->draw_head_marker         = 0;
    st->draw_view_fov            = 0;
    st->draw_snaplines           = 0;
    st->draw_names               = 1;
    st->draw_roles               = 1;
    st->draw_health              = 1;
    st->draw_armor               = 0;
    st->draw_weapons             = 1;
    st->show_weapon_rarity       = 0;
    st->draw_crouch              = 0;
    st->draw_distance            = 1;
    st->max_distance             = 350.0f;

    st->player_chams             = 0;
    st->chams_style              = 0;
    st->chams_opacity            = 0.55f;
    st->glow_enabled             = 0;
    st->glow_intensity           = 0.85f;
    st->local_chams              = 0;
    st->local_skeleton           = 0;
    st->local_box                = 0;
    st->shot_tracers             = 0;
    st->tracer_duration          = 1200.0f;
    st->tracer_thickness         = 1.8f;

    st->oof_arrows               = 0;
    st->oof_style                = 0;
    st->oof_radius               = 185.0f;
    st->oof_size                 = 10.0f;
    st->last_seen_enabled        = 0;
    st->last_seen_lifetime_sec   = 8.0f;
    st->last_seen_color[0]       = 1.0f;
    st->last_seen_color[1]       = 0.35f;
    st->last_seen_color[2]       = 0.20f;
    st->aiming_at_you_enabled    = 0;
    st->aiming_at_you_arrows     = 1;
    st->aiming_at_you_banner     = 1;
    st->aiming_at_you_sightline  = 1;
    st->aiming_at_you_angle_deg  = 8.0f;
    st->aiming_at_you_max_dist   = 200.0f;

    st->radar_enabled            = 0;
    st->radar_rotate             = 1;
    st->radar_world              = 1;
    st->radar_size               = 190.0f;
    st->radar_range              = 150.0f;
    st->radar_x                  = 28.0f;
    st->radar_y                  = 28.0f;

    /* World -> Loot */
    st->loot_enabled             = 1;
    st->loot_show_prices         = 1;
    st->loot_show_counts         = 1;
    st->loot_show_rarity         = 1;
    st->loot_rarity_mask         = 0x3Fu; /* all 6 rarities */
    st->loot_max_distance        = 150.0f;
    st->loot_loose               = 1;
    st->loot_cargo               = 1;
    st->loot_nodes               = 1;
    st->loot_containers          = 0;
    st->loot_dropped             = 1;
    st->loot_vehicle             = 1;
    st->loot_cat_weapons         = 1;
    st->loot_cat_ammo            = 1;
    st->loot_cat_equipment       = 1;
    st->loot_cat_medicine        = 1;
    st->loot_cat_grenades        = 1;
    st->loot_cat_valuables       = 1;
    st->loot_cat_tools           = 1;
    st->loot_cat_cash            = 1;
    st->loot_cat_other           = 1;

    static const float rar_def[6][3] = {
        { 0.902f, 0.902f, 0.902f }, { 0.435f, 0.910f, 0.569f },
        { 0.412f, 0.698f, 1.000f }, { 0.827f, 0.608f, 1.000f },
        { 1.000f, 0.745f, 0.361f }, { 1.000f, 0.443f, 0.584f }
    };
    for (int r = 0; r < 6; r++)
        for (int c = 0; c < 3; c++)
            st->loot_rarity_colors[r][c] = rar_def[r][c];

    /* World -> Vehicles & Devices */
    st->vehicle_enabled          = 0;
    st->vehicle_occupants        = 1;
    st->vehicle_chams            = 0;
    st->object_enabled           = 0;
    st->loot_doors               = 0;
    st->roulette_enabled         = 0;
    st->alarm_cameras            = 0;
    st->security_panels          = 0;
    st->loot_show_object_state   = 1;

    /* World -> Bases & Stations */
    st->base_enabled             = 0;
    st->base_nearest_only        = 1;
    st->base_max_distance        = 150.0f;
    st->base_show_storage        = 1;
    st->base_show_cargo          = 1;
    st->base_show_farms          = 1;
    st->base_show_defense        = 1;
    st->base_show_house_totals   = 1;

    /* World -> Atmosphere */
    st->world_no_fog             = 0;
    st->world_custom_fog         = 0;
    st->world_fog_theme          = 0;
    st->world_fog_density        = 25.0f;
    st->world_fog_distance       = 30.0f;
    st->world_sky_glow           = 0.0f;
    st->world_rain               = 0;

    /* Utility */
    st->fast_reveal_enabled      = 1;
    st->loot_vacuum_auto         = 0;
    st->loot_vacuum_radius       = 3.5f;
    st->auto_heal_enabled        = 0;
    st->auto_heal_threshold      = 60.0f;
    st->auto_armor_enabled       = 0;
    st->auto_armor_threshold     = 75.0f;
    st->auto_join_pd             = 0;
    st->custom_camera_fov_enabled = 0;
    st->custom_camera_fov        = 90.0f;
    st->freecam_enabled          = 0;
    st->freecam_key              = 0x75; /* VK_F6 */
    st->freecam_speed            = 18.0f;

    /* Skin Changer */
    st->skin_top_tab             = 1;
    st->skin_color_subcat        = 5;
    st->skin_selected_cat        = 1;
    st->skin_selected_weapon_base = 0;
    for (int i = 0; i < RR_WEAPON_BASE_COUNT; i++)
        st->skin_weapon_indices[i] = -1;

    /* Settings */
    st->draw_watermark           = 0;
    st->streamer_mode            = 0;
    st->toggle_menu_key          = 0x74; /* VK_F5 */
    st->toggle_esp_key           = 0x78; /* VK_F9 */
    rr_strcopy(st->active_profile_name, sizeof(st->active_profile_name), "default (legacy)");
    rr_strcopy(st->profile_names[0], sizeof(st->profile_names[0]), "default (legacy)");
    rr_strcopy(st->profile_names[1], sizeof(st->profile_names[1]), "Legit Ranked");
    rr_strcopy(st->profile_names[2], sizeof(st->profile_names[2]), "Raid & Loot");
    st->profile_count            = 3;
    st->selected_profile_idx     = 0;
    rr_strcopy(st->config_status, sizeof(st->config_status), "Defaults active");
    rr_strcopy(st->rw_test_summary, sizeof(st->rw_test_summary), "Ready (0 IOCTLs / 1 GiB Identity Window)");
}

#endif /* ROBRUN_OVERLAY_UI_H */
