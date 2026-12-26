r"""Check every address Bounty Teleportation writes to, straight off the exe on
disk, for each game build the plugin knows.

The probe has SitesTest for its hooking core; the lean plugin has no logic of
its own worth a harness, only a table of addresses, and this is what checks
that table. `py -3 verify_carry.py`, exit 0 when the installed game matches
one of the builds. `py -3 verify_carry.py <path to CrimsonDesert.exe>` checks
another copy, such as one kept under patch-baseline.

When a game patch moves everything, as 1.0.0.2949 did on 21 September 2026
and 1.0.0.2976 did on 23 September, `derive_2949.py` finds the new addresses
and `derive_2976b.py` names the class behind each vtable and picks out the
sweep's call. The DLC build 1.0.0.3392 of 29 October moved the character
control release from vtable slot 0x200 to 0x1F8 and changed the teleport
handler's prologue; patch-dlc\work\bounty-teleportation\3392 has the scripts
that found its addresses. The 1.0.0.3424 hotfix of 30 October moved them all
again; patch-dlc\work\bounty-teleportation\3424\compare.py pairs each
function with its 3392 counterpart. 1.0.0.3446 moved them again and calls
the holder check straight from the sweep, with no thunk in between, so its
thunk is None; patch-dlc\work\bounty-teleportation\3446 has the scripts.
The 31 October patch to 1.0.0.3460 moved them all once more and changed
none of the code; patch-dlc\work\bounty-teleportation\3460 has the scripts.
The 1 November patch to 1.0.0.3462 moved the server and client releases, the
sweep and the teleport handler, again with the same code;
patch-dlc\work\bounty-teleportation\3462 has the scripts. 1.0.0.3479, later
that day, moved the client release by 0x8FC80 and nearly everything else
back by 0x50, with the same code;
patch-dlc\work\bounty-teleportation\3479 has the scripts. The 4 November
patch to 1.0.0.3527 moved everything by uneven amounts and grew the sweep's
stack frame, with the patched blocks unchanged;
patch-dlc\work\bounty-teleportation\3527 has the scripts. 1.0.0.3549, the
next day, moved only the client release, to +0x94B7660, with the same code;
the thunk in its vtable slot stayed at +0x946330 and now jumps there.
The 6 November patch to 1.0.0.3576 moved everything again with the code
unchanged; patch-dlc\work\bounty-teleportation\3576 has the scripts.
The 13 November patch to 1.0.0.3663 moved everything again. Its addresses
are what carry\src\finder.cpp finds on that exe, and the patched blocks,
the catch tick and the holder check kept their code. catch_update moved
most of its body into a callee and kept its arguments.
1.0.0.3732, installed on 19 November, moved everything again. Its row is
what the finder returns on that exe, and the patched blocks, the catch tick,
the holder check and the teleport handler's prologue kept their code;
patch-dlc\work\bounty-teleportation\3732 has the scripts.
1.0.0.3840, game version 2.06.00 of 26 November, moved everything again and
changed the teleport handler: it has a new prologue (TELEPORT_HEAD_3840) and
releases through slot 0x200 again, where 3392 to 3732 had 0x1F8. Its row is
what the finder returns on that exe; patch-dlc\work\bounty-teleportation\3840
has the scripts.
1.0.0.3850, game version 2.06.01 of 30 November, moved everything again and
changed one instruction in the client release: its catch check reads the
zero from memory, so that release's guard is TELEPORT_GUARD_B. Its row is
what the finder returns on that exe; patch-dlc\work\bounty-teleportation\3850
has the scripts.
1.0.0.3999, game version 2.07.00 of 10 December, moved everything again and
stripped the RTTI type names, so no vtable can be told by its class. Its row
is what the finder returns on that exe, and the client release reads
TELEPORT_GUARD again. patch-dlc\work\bounty-teleportation\3999 has the
scripts.
1.0.0.4014, game version 2.07.01 of 11 December, moved everything by 0xD0 and
the client release further. Its row is what the finder returns on that exe;
patch-dlc\work\bounty-teleportation\4014 has the output.
1.0.0.4090 moved everything by 0x2650 to 0x28E0 and the client release
further. Its row is what 1.0.28's finder returned on that exe in a player's
log of 25 December, and FinderTest reads the same from the baseline copy.
"""
import sys, struct
sys.path.insert(0, r"C:\working\cd mods\No more flight restrictions\private\research")
from cdimage import load_image

BASE, img, pe = load_image(*sys.argv[1:2])
b = bytes(img)

TELEPORT_GUARD = "83 79 38 00 74 04 B3 01 EB 07 83 79 28 00 0F 95"
TELEPORT_GUARD_B = "39 41 38 74 04 B3 01 EB 07 83 79 28 00 0F 95"
WATCHDOG_GUARD = "85 FF 75 04 85 DB 74 3E"
HOLDER_HEAD    = "48 89 5C 24 08 44 8B 41 1C"
TELEPORT_HEAD  = "48 8B C4 48 89 58 10 48 89 70 18 48 89 78 20"
TELEPORT_HEAD_3392 = "48 89 5C 24 10 4C 89 44 24 18 48 89 4C 24 08"
TELEPORT_HEAD_3840 = "48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20"
TICK_HEAD      = "48 89 5C 24 08 48 89 6C 24 18 48 89 74 24 20 57 41 56 41 57 48 83 EC 40 48 8B F1"

# Each build: catch_update, then the four releases as
# (label, patch rva, orig, guard, guard shape, call, vtable, slot target, thunk to),
# then the holder check, its thunk and the sweep's call, then the teleport
# handler and its two callers, then the catch component's tick, which holds
# the watchdog release and is where 1.0.8 makes a skipped release again, then
# the vtable slot the release is in and the handler's first 15 bytes.
BUILDS = {
    "1.0.0.4090": dict(
        catch_update=0x23CA9D0,
        releases=[
            ("keepcatch",          0x2690FE4, "74 22", 0x2690FC4, TELEPORT_GUARD, 0x2691003, 0x60E25F0, 0x2690F90, None),
            ("keepcatch_client",   0x9415D74, "74 22", 0x9415D54, TELEPORT_GUARD, 0x9415D93, 0x5BA18A8, 0x9CD490, 0x9415D20),
            ("keepcatch_state",    0x1896A8D, "74 20", 0x1896A6B, TELEPORT_GUARD, 0x1896AAA, None, None, None),
            ("keepcatch_watchdog", 0x23CAF38, "85 FF", 0x23CAF38, WATCHDOG_GUARD, 0x23CAF79, None, None, None),
        ],
        holder=0x22814D0, thunk=None, sweep=0x2C0B799,
        teleport=0x303F1B0, calls=(0x303FD4B, 0x304024E),
        tick=0x23CAEB0, slot=0x200, teleport_head=TELEPORT_HEAD_3840,
    ),
    "1.0.0.4014": dict(
        catch_update=0x23C8210,
        releases=[
            ("keepcatch",          0x268E834, "74 22", 0x268E814, TELEPORT_GUARD, 0x268E853, 0x60DE988, 0x268E7E0, None),
            ("keepcatch_client",   0x935C1A4, "74 22", 0x935C184, TELEPORT_GUARD, 0x935C1C3, 0x5B9E7E0, 0x9CCDA0, 0x935C150),
            ("keepcatch_state",    0x189443D, "74 20", 0x189441B, TELEPORT_GUARD, 0x189445A, None, None, None),
            ("keepcatch_watchdog", 0x23C8778, "85 FF", 0x23C8778, WATCHDOG_GUARD, 0x23C87B9, None, None, None),
        ],
        holder=0x227ED30, thunk=None, sweep=0x2C08ED9,
        teleport=0x303C8D0, calls=(0x303D46B, 0x303D96E),
        tick=0x23C86F0, slot=0x200, teleport_head=TELEPORT_HEAD_3840,
    ),
    "1.0.0.3999": dict(
        catch_update=0x23C8140,
        releases=[
            ("keepcatch",          0x268E764, "74 22", 0x268E744, TELEPORT_GUARD, 0x268E783, 0x60DE988, 0x268E710, None),
            ("keepcatch_client",   0x941F434, "74 22", 0x941F414, TELEPORT_GUARD, 0x941F453, 0x5B9E7E0, 0x9CCDA0, 0x941F3E0),
            ("keepcatch_state",    0x189436D, "74 20", 0x189434B, TELEPORT_GUARD, 0x189438A, None, None, None),
            ("keepcatch_watchdog", 0x23C86A8, "85 FF", 0x23C86A8, WATCHDOG_GUARD, 0x23C86E9, None, None, None),
        ],
        holder=0x227EC60, thunk=None, sweep=0x2C08E09,
        teleport=0x303C800, calls=(0x303D39B, 0x303D89E),
        tick=0x23C8620, slot=0x200, teleport_head=TELEPORT_HEAD_3840,
    ),
    "1.0.0.3850": dict(
        catch_update=0x23AC740,
        releases=[
            ("keepcatch",          0x2670544, "74 22", 0x2670524, TELEPORT_GUARD, 0x2670563, 0x60FA350, 0x26704F0, None),
            ("keepcatch_client",   0x9831DFE, "74 22", 0x9831DDF, TELEPORT_GUARD_B, 0x9831E1D, 0x5B54D90, 0x9B1960, 0x9831DA0),
            ("keepcatch_state",    0x1870B7D, "74 20", 0x1870B5B, TELEPORT_GUARD, 0x1870B9A, None, None, None),
            ("keepcatch_watchdog", 0x23ACC88, "85 FF", 0x23ACC88, WATCHDOG_GUARD, 0x23ACCC9, None, None, None),
        ],
        holder=0x226A590, thunk=None, sweep=0x2BECEAB,
        teleport=0x301FCE0, calls=(0x3020874, 0x3020D6E),
        tick=0x23ACC00, slot=0x200, teleport_head=TELEPORT_HEAD_3840,
    ),
    "1.0.0.3840": dict(
        catch_update=0x23AC850,
        releases=[
            ("keepcatch",          0x2670654, "74 22", 0x2670634, TELEPORT_GUARD, 0x2670673, 0x60FA460, 0x2670600, None),
            ("keepcatch_client",   0x96100E4, "74 22", 0x96100C4, TELEPORT_GUARD, 0x9610103, 0x5B54DA0, 0x9B1960, 0x9610090),
            ("keepcatch_state",    0x1870C8D, "74 20", 0x1870C6B, TELEPORT_GUARD, 0x1870CAA, None, None, None),
            ("keepcatch_watchdog", 0x23ACD98, "85 FF", 0x23ACD98, WATCHDOG_GUARD, 0x23ACDD9, None, None, None),
        ],
        holder=0x226A6A0, thunk=None, sweep=0x2BECF9B,
        teleport=0x301FDD0, calls=(0x3020964, 0x3020E5E),
        tick=0x23ACD10, slot=0x200, teleport_head=TELEPORT_HEAD_3840,
    ),
    "1.0.0.3732": dict(
        catch_update=0x22E1BC0,
        releases=[
            ("keepcatch",          0x258E4F4, "74 22", 0x258E4D4, TELEPORT_GUARD, 0x258E513, 0x5F6DB48, 0x258E4A0, None),
            ("keepcatch_client",   0x944F1A4, "74 22", 0x944F184, TELEPORT_GUARD, 0x944F1C3, 0x59C6748, 0x9745A0, 0x944F150),
            ("keepcatch_state",    0x17F665D, "74 20", 0x17F663B, TELEPORT_GUARD, 0x17F667A, None, None, None),
            ("keepcatch_watchdog", 0x22E2108, "85 FF", 0x22E2108, WATCHDOG_GUARD, 0x22E2149, None, None, None),
        ],
        holder=0x21AEEC0, thunk=None, sweep=0x2AC364B,
        teleport=0x2EDA790, calls=(0x2EDB538, 0x2EDBB09),
        tick=0x22E2080, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3663": dict(
        catch_update=0x22DFFA0,
        releases=[
            ("keepcatch",          0x258C064, "74 22", 0x258C044, TELEPORT_GUARD, 0x258C083, 0x5F687C8, 0x258C010, None),
            ("keepcatch_client",   0x96E0E04, "74 22", 0x96E0DE4, TELEPORT_GUARD, 0x96E0E23, 0x59C1660, 0x973E80, 0x96E0DB0),
            ("keepcatch_state",    0x17F4A6D, "74 20", 0x17F4A4B, TELEPORT_GUARD, 0x17F4A8A, None, None, None),
            ("keepcatch_watchdog", 0x22E04E8, "85 FF", 0x22E04E8, WATCHDOG_GUARD, 0x22E0529, None, None, None),
        ],
        holder=0x21AD2A0, thunk=None, sweep=0x2AC0EFB,
        teleport=0x2ED6240, calls=(0x2ED6FE8, 0x2ED75B9),
        tick=0x22E0460, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3576": dict(
        catch_update=0x226E700,
        releases=[
            ("keepcatch",          0x251A6E4, "74 22", 0x251A6C4, TELEPORT_GUARD, 0x251A703, 0x5EEEB68, 0x251A690, None),
            ("keepcatch_client",   0x959F814, "74 22", 0x959F7F4, TELEPORT_GUARD, 0x959F833, 0x59459F0, 0x9466A0, 0x959F7C0),
            ("keepcatch_state",    0x178A5BD, "74 20", 0x178A59B, TELEPORT_GUARD, 0x178A5DA, None, None, None),
            ("keepcatch_watchdog", 0x226F928, "85 FF", 0x226F928, WATCHDOG_GUARD, 0x226F969, None, None, None),
        ],
        holder=0x213F490, thunk=None, sweep=0x2A5D472,
        teleport=0x2E6E210, calls=(0x2E6EFBA, 0x2E6F58C),
        tick=0x226F8A0, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3549": dict(
        catch_update=0x226DAC0,
        releases=[
            ("keepcatch",          0x2519914, "74 22", 0x25198F4, TELEPORT_GUARD, 0x2519933, 0x5EEC968, 0x25198C0, None),
            ("keepcatch_client",   0x94B76B4, "74 22", 0x94B7694, TELEPORT_GUARD, 0x94B76D3, 0x59438F0, 0x946330, 0x94B7660),
            ("keepcatch_state",    0x1789C5D, "74 20", 0x1789C3B, TELEPORT_GUARD, 0x1789C7A, None, None, None),
            ("keepcatch_watchdog", 0x226ECE8, "85 FF", 0x226ECE8, WATCHDOG_GUARD, 0x226ED29, None, None, None),
        ],
        holder=0x213E850, thunk=None, sweep=0x2A5C822,
        teleport=0x2E6D5A0, calls=(0x2E6E34A, 0x2E6E91C),
        tick=0x226EC60, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3527": dict(
        catch_update=0x226DAC0,
        releases=[
            ("keepcatch",          0x2519914, "74 22", 0x25198F4, TELEPORT_GUARD, 0x2519933, 0x5EEC968, 0x25198C0, None),
            ("keepcatch_client",   0x94FCC54, "74 22", 0x94FCC34, TELEPORT_GUARD, 0x94FCC73, 0x59438F0, 0x946330, 0x94FCC00),
            ("keepcatch_state",    0x1789C5D, "74 20", 0x1789C3B, TELEPORT_GUARD, 0x1789C7A, None, None, None),
            ("keepcatch_watchdog", 0x226ECE8, "85 FF", 0x226ECE8, WATCHDOG_GUARD, 0x226ED29, None, None, None),
        ],
        holder=0x213E850, thunk=None, sweep=0x2A5C822,
        teleport=0x2E6D5A0, calls=(0x2E6E34A, 0x2E6E91C),
        tick=0x226EC60, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3479": dict(
        catch_update=0x226AE10,
        releases=[
            ("keepcatch",          0x2515C54, "74 22", 0x2515C34, TELEPORT_GUARD, 0x2515C73, 0x5EE6718, 0x2515C00, None),
            ("keepcatch_client",   0x96487D4, "74 22", 0x96487B4, TELEPORT_GUARD, 0x96487F3, 0x593D8E0, 0x945540, 0x9648780),
            ("keepcatch_state",    0x17886DD, "74 20", 0x17886BB, TELEPORT_GUARD, 0x17886FA, None, None, None),
            ("keepcatch_watchdog", 0x226C038, "85 FF", 0x226C038, WATCHDOG_GUARD, 0x226C079, None, None, None),
        ],
        holder=0x213BC30, thunk=None, sweep=0x2A5895C,
        teleport=0x2E67C30, calls=(0x2E689DA, 0x2E68FAC),
        tick=0x226BFB0, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3462": dict(
        catch_update=0x226AE60,
        releases=[
            ("keepcatch",          0x2515CA4, "74 22", 0x2515C84, TELEPORT_GUARD, 0x2515CC3, 0x5EE6718, 0x2515C50, None),
            ("keepcatch_client",   0x95B8B54, "74 22", 0x95B8B34, TELEPORT_GUARD, 0x95B8B73, 0x593D8E0, 0x945570, 0x95B8B00),
            ("keepcatch_state",    0x178872D, "74 20", 0x178870B, TELEPORT_GUARD, 0x178874A, None, None, None),
            ("keepcatch_watchdog", 0x226C088, "85 FF", 0x226C088, WATCHDOG_GUARD, 0x226C0C9, None, None, None),
        ],
        holder=0x213BC80, thunk=None, sweep=0x2A589AC,
        teleport=0x2E67C80, calls=(0x2E68A2A, 0x2E68FFC),
        tick=0x226C000, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3460": dict(
        catch_update=0x226AE60,
        releases=[
            ("keepcatch",          0x2515994, "74 22", 0x2515974, TELEPORT_GUARD, 0x25159B3, 0x5EE57C8, 0x2515940, None),
            ("keepcatch_client",   0x94CE5A4, "74 22", 0x94CE584, TELEPORT_GUARD, 0x94CE5C3, 0x593C8E0, 0x945570, 0x94CE550),
            ("keepcatch_state",    0x178872D, "74 20", 0x178870B, TELEPORT_GUARD, 0x178874A, None, None, None),
            ("keepcatch_watchdog", 0x226C088, "85 FF", 0x226C088, WATCHDOG_GUARD, 0x226C0C9, None, None, None),
        ],
        holder=0x213BC80, thunk=None, sweep=0x2A5867C,
        teleport=0x2E67940, calls=(0x2E686EA, 0x2E68CBC),
        tick=0x226C000, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3446": dict(
        catch_update=0x2267AA0,
        releases=[
            ("keepcatch",          0x2512214, "74 22", 0x25121F4, TELEPORT_GUARD, 0x2512233, 0x5EE15C8, 0x25121C0, None),
            ("keepcatch_client",   0x9536C44, "74 22", 0x9536C24, TELEPORT_GUARD, 0x9536C63, 0x59388D0, 0x944A30, 0x9536BF0),
            ("keepcatch_state",    0x178561D, "74 20", 0x17855FB, TELEPORT_GUARD, 0x178563A, None, None, None),
            ("keepcatch_watchdog", 0x2268CC8, "85 FF", 0x2268CC8, WATCHDOG_GUARD, 0x2268D09, None, None, None),
        ],
        holder=0x21388B0, thunk=None, sweep=0x2A5505C,
        teleport=0x2E63DF0, calls=(0x2E64B9A, 0x2E6516C),
        tick=0x2268C40, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3424": dict(
        catch_update=0x22668F0,
        releases=[
            ("keepcatch",          0x2511064, "74 22", 0x2511044, TELEPORT_GUARD, 0x2511083, 0x5EDF4C8, 0x2511010, None),
            ("keepcatch_client",   0x97BF134, "74 22", 0x97BF114, TELEPORT_GUARD, 0x97BF153, 0x5936838, 0x944A00, 0x97BF0E0),
            ("keepcatch_state",    0x1784A6D, "74 20", 0x1784A4B, TELEPORT_GUARD, 0x1784A8A, None, None, None),
            ("keepcatch_watchdog", 0x2267B18, "85 FF", 0x2267B18, WATCHDOG_GUARD, 0x2267B59, None, None, None),
        ],
        holder=0xC9F4A10, thunk=0x2137880, sweep=0x2A539DC,
        teleport=0x2E624A0, calls=(0x2E6324A, 0x2E6381C),
        tick=0x2267A90, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.3392": dict(
        catch_update=0x22656B0,
        releases=[
            ("keepcatch",          0x250FDD4, "74 22", 0x250FDB4, TELEPORT_GUARD, 0x250FDF3, 0x5EDD4B8, 0x250FD80, None),
            ("keepcatch_client",   0x967143F, "74 22", 0x967141F, TELEPORT_GUARD, 0x967145E, 0x5934850, 0x9441D0, 0x96713E0),
            ("keepcatch_state",    0x178393D, "74 20", 0x178391B, TELEPORT_GUARD, 0x178395A, None, None, None),
            ("keepcatch_watchdog", 0x22668D8, "85 FF", 0x22668D8, WATCHDOG_GUARD, 0x2266919, None, None, None),
        ],
        holder=0xC91E0F0, thunk=0x2136620, sweep=0x2A5274C,
        teleport=0x2E60CA0, calls=(0x2E61A4A, 0x2E6201C),
        tick=0x2266850, slot=0x1F8, teleport_head=TELEPORT_HEAD_3392,
    ),
    "1.0.0.2976": dict(
        catch_update=0x20AD400,
        releases=[
            ("keepcatch",          0x2329184, "74 22", 0x2329164, TELEPORT_GUARD, 0x23291A3, 0x5B25468, 0x2329130, None),
            ("keepcatch_client",   0x9857044, "74 22", 0x9857024, TELEPORT_GUARD, 0x9857063, 0x55B5460, 0x860FF0, 0x9856FF0),
            ("keepcatch_state",    0x156F1CD, "74 20", 0x156F1AB, TELEPORT_GUARD, 0x156F1EA, None, None, None),
            ("keepcatch_watchdog", 0x20AE628, "85 FF", 0x20AE628, WATCHDOG_GUARD, 0x20AE669, None, None, None),
        ],
        holder=0xDD9D1E0, thunk=0x1F53D50, sweep=0x28181E0,
        teleport=0x2BC96C0, calls=(0x2BCA5DD, 0x2BCAB80),
        tick=0x20AE5A0, slot=0x200, teleport_head=TELEPORT_HEAD,
    ),
    "1.0.0.2949": dict(
        catch_update=0x20AD3B0,
        releases=[
            ("keepcatch",          0x2329134, "74 22", 0x2329114, TELEPORT_GUARD, 0x2329153, 0x5B25260, 0x23290E0, None),
            ("keepcatch_client",   0x983EDC4, "74 22", 0x983EDA4, TELEPORT_GUARD, 0x983EDE3, 0x55B53C8, 0x860F90, 0x983ED70),
            ("keepcatch_state",    0x156F25D, "74 20", 0x156F23B, TELEPORT_GUARD, 0x156F27A, None, None, None),
            ("keepcatch_watchdog", 0x20AE5D8, "85 FF", 0x20AE5D8, WATCHDOG_GUARD, 0x20AE619, None, None, None),
        ],
        holder=0xDD526C0, thunk=0x1F53D20, sweep=0x2818170,
        teleport=0x2BC9650, calls=(0x2BCA56D, 0x2BCAB10),
        tick=0x20AE550, slot=0x200, teleport_head=TELEPORT_HEAD,
    ),
    "1.0.0.2944": dict(
        catch_update=0x20AD3A0,
        releases=[
            ("keepcatch",          0x2329124, "74 22", 0x2329104, TELEPORT_GUARD, 0x2329143, 0x5B25260, 0x23290D0, None),
            ("keepcatch_client",   0x99B6D0F, "74 22", 0x99B6CEF, TELEPORT_GUARD, 0x99B6D2E, 0x55B53C8, 0x860F90, 0x99B6CB0),
            ("keepcatch_state",    0x156F24D, "74 20", 0x156F22B, TELEPORT_GUARD, 0x156F26A, None, None, None),
            ("keepcatch_watchdog", 0x20AE5C8, "85 FF", 0x20AE5C8, WATCHDOG_GUARD, 0x20AE609, None, None, None),
        ],
        holder=0xE1478D0, thunk=0x1F53D10, sweep=0x2818160,
        teleport=0x2BC9640, calls=(0x2BCA55D, 0x2BCAB00),
        tick=0x20AE540, slot=0x200, teleport_head=TELEPORT_HEAD,
    ),
}


def hexs(rva, n):
    return " ".join(f"{x:02X}" for x in b[rva:rva + n])


def rel32(rva, op):
    if rva + 5 > len(b) or b[rva] != op:
        return None
    return rva + 5 + struct.unpack_from("<i", b, rva + 1)[0]


def qword(rva):
    return struct.unpack_from("<Q", b, rva)[0]


def check_build(name, spec, loud):
    bad = []

    def want(label, got, expect):
        if got != expect:
            bad.append(f"{label}: {got}, expected {expect}")

    for (label, at, orig, guard, shape, call, vt, slot, thunk) in spec["releases"]:
        want(f"{label} patch bytes", hexs(at, len(orig.split())), orig)
        want(f"{label} guard", hexs(guard, len(shape.split())), shape)
        t = rel32(call, 0xE8)
        want(f"{label} call target", f"+0x{t:X}" if t else "not a call",
             f"+0x{spec['catch_update']:X}")
        if vt is not None:
            want(f"{label} vtable slot 0x{spec['slot']:X}", f"0x{qword(vt + spec['slot']):X}", f"0x{BASE + slot:X}")
        if thunk is not None:
            t = rel32(slot, 0xE9)
            want(f"{label} thunk", f"+0x{t:X}" if t else "not a jmp", f"+0x{thunk:X}")

    want("holder check prologue", hexs(spec["holder"], 9), HOLDER_HEAD)
    if spec["thunk"] is not None:
        t = rel32(spec["thunk"], 0xE9)
        want("thunk jumps to the check", f"+0x{t:X}" if t else "not a jmp", f"+0x{spec['holder']:X}")
    via = spec["thunk"] if spec["thunk"] is not None else spec["holder"]
    t = rel32(spec["sweep"], 0xE8)
    want("sweep calls the thunk" if spec["thunk"] is not None else "sweep calls the check",
         f"+0x{t:X}" if t else "not a call", f"+0x{via:X}")

    want("teleport prologue", hexs(spec["teleport"], 15), spec["teleport_head"])
    for c in spec["calls"]:
        t = rel32(c, 0xE8)
        want(f"caller +0x{c:X}", f"+0x{t:X}" if t else "not a call", f"+0x{spec['teleport']:X}")

    want("catch tick prologue", hexs(spec["tick"], 27), TICK_HEAD)
    # The watchdog's guard sits 0x88 into the tick on every build.
    want("watchdog inside the tick", f"+0x{spec['releases'][3][1] - 0x88:X}", f"+0x{spec['tick']:X}")

    if loud:
        print(f"\n{name}: {'every address matches' if not bad else str(len(bad)) + ' mismatched'}")
        for line in bad:
            print(f"  BAD  {line}")
    return not bad


print(f"image base 0x{BASE:X}, SizeOfImage {pe.OPTIONAL_HEADER.SizeOfImage}")
matched = [n for n, s in BUILDS.items() if check_build(n, s, False)]
for name, spec in BUILDS.items():
    check_build(name, spec, True)

print()
if len(matched) == 1:
    print(f"ALL MATCH for {matched[0]}, which is " + (sys.argv[1] if len(sys.argv) > 1 else "the installed game"))
    sys.exit(0)
if not matched:
    print("NO BUILD MATCHES the installed game. Run derive_2949.py to find the new addresses.")
    sys.exit(1)
print("MORE THAN ONE BUILD MATCHES, which should be impossible: " + ", ".join(matched))
sys.exit(1)
