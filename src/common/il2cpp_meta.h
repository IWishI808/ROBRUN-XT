#ifndef ROBRUN_IL2CPP_META_H
#define ROBRUN_IL2CPP_META_H
/*
 * il2cpp_meta.h — Offline IL2CPP v39 global-metadata.dat TypeDefinitionIndex
 * parser and GameAssembly.dll s_TypeInfoDefinitionTable RVA resolver.
 *
 * Pure C, host-testable (buffer APIs have no OS dependencies).
 */
#include <stddef.h>
#include <stdint.h>

#define RR_KLASS_COUNT 14

typedef enum rr_klass_id {
    RR_K_UNITY_ENTRY = 0,
    RR_K_GAME,
    RR_K_GAME_MODEL,
    RR_K_BATTLE_MODEL,
    RR_K_BATTLE_ENTITIES_MODEL,
    RR_K_WORLD_ENTITIES_MODEL,
    RR_K_BATTLE_UPDATER,
    RR_K_BATTLE_ENTITIES_UPDATER,
    RR_K_PLAYER_ROT_INPUT,
    RR_K_BATTLE_INPUT,
    RR_K_BATTLE_CAMERA,
    RR_K_PLAYER_ENTITY_MODEL,
    RR_K_BATTLE_CHAR_MODEL,
    RR_K_HEALTH_MODEL
} rr_klass_id;

/*
 * Parse an in-memory global-metadata.dat buffer (IL2CPP v39 triple header).
 * Populates out_idx[0..RR_KLASS_COUNT-1] with each class's TypeDefinitionIndex
 * (-1 if not found). Returns number of resolved classes (>= 0), or -1 on error.
 */
int rr_il2cpp_parse_metadata_buf(const uint8_t* buf, size_t len,
                                 uint32_t* out_version,
                                 int32_t out_idx[RR_KLASS_COUNT]);

/*
 * Parse an in-memory GameAssembly.dll PE32+ image and dynamically locate the
 * RVA of s_TypeInfoDefinitionTable by walking the il2cpp_image_get_class export
 * into MetadataCache::GetTypeInfoFromTypeDefinitionIndex.
 * Returns the RVA on success, or 0 on failure.
 */
uint32_t rr_il2cpp_find_type_info_table_rva_buf(const uint8_t* pe, size_t len);

#ifdef _WIN32
/*
 * Locate the target process's game directory from target_pid, read
 * <GameDir>\ROB RUN_Data\il2cpp_data\Metadata\global-metadata.dat and
 * <GameDir>\GameAssembly.dll, and populate the metadata outputs.
 * Returns number of resolved classes (>= 0), or -1 on failure.
 */
int rr_il2cpp_resolve_from_pid(uint32_t target_pid,
                               uint32_t* out_version,
                               uint32_t* out_table_rva,
                               int32_t out_idx[RR_KLASS_COUNT]);
#endif

#endif /* ROBRUN_IL2CPP_META_H */
