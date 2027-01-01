#include "cmm_integration.h"

#include <Windows.h>

#include <atomic>
#include <cstring>

// Both the C API header and the C++ SDK header are included; API negotiation
// is performed by the SDK's crimson::v1::LoadApi function.
#include <crimson_mod_menu_api.h>
#include <crimson_mod_menu.hpp>

#include "core/log.h"
#include "core/paths.h"
#include "version.h"

// Bounty Teleportation's Crimson Mod Menu integration; the code lives in this
// file.
//
// The "mod owned INI" pattern: CMM only edits; persistence still writes back to the
// mod's own BountyTeleportation.ini ([settings] KeepCatch / KeepCarried), preserving
// the file's comments and its external-editing contract. Host-managed persistence
// (enable_host_persistence) is not used.
//
// Both settings are restart-required: the mod reads the INI once at startup, so
// edits in CMM only update the working copy and are written to disk on save; the
// running session is never affected.

namespace bp::cmm
{
namespace
{
    // Stable identifiers, key names and author for registration. Item keys match
    // the keys in the INI.
    constexpr char kModId[]           = "BountyTeleportation";
    constexpr char kTabKey[]          = "settings";
    constexpr char kSectionKey[]      = "settings";
    constexpr char kItemKeepCatch[]   = "KeepCatch";
    constexpr char kItemKeepCarried[] = "KeepCarried";
    constexpr char kAuthor[]          = "Seth";

    crimson::v1::ModHostSession g_session;

    // Working copy (values being edited in the menu) and saved copy (values last
    // written to the INI).
    std::atomic<bool> g_keepCatch{true};
    std::atomic<bool> g_keepCarried{true};
    std::atomic<bool> g_savedKeepCatch{true};
    std::atomic<bool> g_savedKeepCarried{true};

    // Same section, keys and defaults as mod.cpp's ReadSettings.
    void LoadFromIni()
    {
        const std::wstring path = bp::Paths::File(BT_INI);
        g_keepCatch.store(GetPrivateProfileIntW(L"settings", L"KeepCatch", 1, path.c_str()) != 0);
        g_keepCarried.store(GetPrivateProfileIntW(L"settings", L"KeepCarried", 1, path.c_str()) != 0);
        g_savedKeepCatch.store(g_keepCatch.load());
        g_savedKeepCarried.store(g_keepCarried.load());
    }

    // The write point of the "mod owned INI" pattern: writes back to the mod's own
    // INI; comments and everything else in the file are preserved.
    void SaveToIni()
    {
        const std::wstring path = bp::Paths::File(BT_INI);
        WritePrivateProfileStringW(L"settings", L"KeepCatch", g_keepCatch.load() ? L"1" : L"0", path.c_str());
        WritePrivateProfileStringW(L"settings", L"KeepCarried", g_keepCarried.load() ? L"1" : L"0", path.c_str());
        g_savedKeepCatch.store(g_keepCatch.load());
        g_savedKeepCarried.store(g_keepCarried.load());
    }

    // English UI text matching the labels in BountyTeleportation.ini.
    struct Labels
    {
        const char* code;
        const char* tab;
        const char* section;
        const char* keepCatchTitle;
        const char* keepCatchDesc;
        const char* keepCarriedTitle;
        const char* keepCarriedDesc;
    };

    constexpr Labels kLabels[] =
    {
        { "eng", "Settings", "Settings",
          "Keep the catch",
          "Keep hold of the caught bounty target through a map teleport. Takes effect after a game restart.",
          "Keep the carried man",
          "Keep the carried bounty target when leaving a field. Takes effect after a game restart." },
    };

    const Labels& Lookup(const char*)
    {
        return kLabels[0];
    }

    bool IsOurTab(const char* tabKey)
    {
        return tabKey && std::strcmp(tabKey, kTabKey) == 0;
    }

    // host callbacks ----

    int GetTabs(const char* lang, CrimsonModTabList* out, void*)
    {
        if (!out) return 0;
        const Labels& l = Lookup(lang);
        CrimsonModTabDescriptor tab{ kTabKey, l.tab };
        // the host deep-copies strings and
        // structs before the callback returns, so a stack temporary is sufficient.
        *out = CrimsonModTabList{ &tab, 1 };
        return 1;
    }

    int GetTabContent(const char* tabKey, const char* lang, CrimsonModTabContent* out, void*)
    {
        if (!out || !IsOurTab(tabKey)) return 0;
        const Labels& l = Lookup(lang);

        CrimsonModSettingItem items[2] = {};

        // Both settings are restart-required, so mark requires_restart; the host
        // shows a restart notice after saving.
        items[0].key           = kItemKeepCatch;
        items[0].title         = l.keepCatchTitle;
        items[0].description   = l.keepCatchDesc;
        items[0].control_type  = CRIMSON_CONTROL_TOGGLE;
        items[0].default_value = crimson::Value(true);
        items[0].current_value = crimson::Value(g_keepCatch.load());
        items[0].requires_restart = 1;

        items[1].key           = kItemKeepCarried;
        items[1].title         = l.keepCarriedTitle;
        items[1].description   = l.keepCarriedDesc;
        items[1].control_type  = CRIMSON_CONTROL_TOGGLE;
        items[1].default_value = crimson::Value(true);
        items[1].current_value = crimson::Value(g_keepCarried.load());
        items[1].requires_restart = 1;

        CrimsonModSection section{};
        section.key        = kSectionKey;
        section.title      = l.section;
        section.items      = items;
        section.item_count = 2;

        *out = CrimsonModTabContent{ &section, 1 };
        return 1;
    }

    // A single edit only updates the working copy; writing to disk is up to
    // saving (on_save_config).
    void OnSettingChanged(const char* tabKey, const char* itemKey, const CrimsonSettingValue* value, void*)
    {
        if (!IsOurTab(tabKey) || !itemKey || !value || value->type != CRIMSON_VALUE_BOOL) return;
        const bool v = value->bool_val != 0;
        if (std::strcmp(itemKey, kItemKeepCatch) == 0) g_keepCatch.store(v);
        else if (std::strcmp(itemKey, kItemKeepCarried) == 0) g_keepCarried.store(v);
    }

    void OnResetDefaults(const char* tabKey, void*)
    {
        if (tabKey && !IsOurTab(tabKey)) return;
        g_keepCatch.store(true);
        g_keepCarried.store(true);
    }

    // The save point of the "mod owned INI" pattern: merge the snapshot into the
    // working copy, then write back to the mod's own INI.
    void OnSaveConfig(const CrimsonModConfigEntry* entries, uint32_t count, void*)
    {
        try
        {
            if (entries)
                for (uint32_t i = 0; i < count; ++i)
                {
                    const CrimsonModConfigEntry& e = entries[i];
                    if (!IsOurTab(e.tab_key) || !e.item_key || e.value.type != CRIMSON_VALUE_BOOL) continue;
                    const bool v = e.value.bool_val != 0;
                    if (std::strcmp(e.item_key, kItemKeepCatch) == 0) g_keepCatch.store(v);
                    else if (std::strcmp(e.item_key, kItemKeepCarried) == 0) g_keepCarried.store(v);
                }
            SaveToIni();
            LOG_OK("[cmm] saved KeepCatch=%d KeepCarried=%d to the mod's own INI",
                   g_keepCatch.load() ? 1 : 0, g_keepCarried.load() ? 1 : 0);
        }
        catch (...)
        {
            // no exception may escape the ABI boundary
            LOG_ERR("[cmm] saving to the mod's own INI failed");
        }
    }

    // Discard changes: roll back to the saved copy. This callback runs on the render
    // thread and must not do file I/O, so it rolls back in memory only.
    int OnDiscardChanges(const char* const*, uint32_t, void*)
    {
        g_keepCatch.store(g_savedKeepCatch.load());
        g_keepCarried.store(g_savedKeepCarried.load());
        return 1;
    }
}

void Initialize()
{
    if (!GetModuleHandleW(L"CrimsonModMenu.asi"))
    {
        LOG("[cmm] CrimsonModMenu.asi not found; running standalone");
        return;
    }

    LoadFromIni();

    CrimsonModRegistration reg{};
    reg.abi_version   = CRIMSON_MOD_SETTINGS_ABI_VERSION;
    reg.struct_size   = sizeof(reg);
    reg.mod_id        = kModId;
    reg.fallback_name = BT_NAME;
    reg.mod_version   = BT_VERSION;
    reg.mod_author    = kAuthor;
    reg.get_tabs           = &GetTabs;
    reg.get_tab_content    = &GetTabContent;
    reg.on_setting_changed = &OnSettingChanged;
    reg.reset_defaults     = &OnResetDefaults;
    reg.on_save_config     = &OnSaveConfig;

    if (!g_session.Register(reg))
    {
        LOG_ERR("[cmm] Crimson Mod Menu registration failed; running standalone");
        return;
    }

    if (CRIMSON_API_HAS(g_session.Api(), set_discard_callback))
        g_session.Api().set_discard_callback(kModId, &OnDiscardChanges, nullptr);

    LOG_OK("[cmm] registered as '%s' (author %s); KeepCatch and KeepCarried are editable in Crimson Mod Menu and save to the mod's own INI",
           kModId, kAuthor);
}

void Shutdown(bool processExiting)
{
    if (!g_session.IsRegistered()) return;
    g_session.Unregister(processExiting);
    LOG("[cmm] unregistered from Crimson Mod Menu");
}

} // namespace bp::cmm
