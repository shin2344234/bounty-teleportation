#pragma once

// Crimson Mod Menu (CMM) integration entry points for Bounty Teleportation.
//
// Runtime detection of CrimsonModMenu.asi determines whether the integration
// activates: when the host is detected this mod is registered; otherwise the
// functions below do nothing and the plugin runs standalone. Either way,
// settings stay in the mod's own BountyTeleportation.ini.

namespace bp::cmm
{
    // Called once in the game process (from bp::Mod::Initialize; never from DllMain
    // or under the loader lock). If CrimsonModMenu.asi is found, registers this mod
    // through the C API (crimson_mod_menu_api.h) and maps the existing KeepCatch /
    // KeepCarried settings to CMM toggles; otherwise does nothing.
    void Initialize();

    // Called before the plugin unloads (from bp::Mod::Shutdown) to unregister from
    // the host so no callback into unloaded code remains. Skipped when the process
    // is exiting.
    void Shutdown(bool processExiting);
}
