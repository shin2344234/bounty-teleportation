# Bounty Teleportation

Fast travel while carrying a bounty target in Crimson Desert. He rides along
on your back and is still worth turning in at the other end. Works on 2.03.00
exe 1.0.0.2944, on the 1.0.0.2949 and 1.0.0.2976 patches, on 1.0.0.3392,
the DLC update of 29 October 2026, on 1.0.0.3424 and 1.0.0.3446, the two
hotfixes of 30 October, on 1.0.0.3460, the patch of 31 October, and on
1.0.0.3462 and 1.0.0.3479, the two patches of 1 November, on 1.0.0.3527,
the patch of 4 November, on 1.0.0.3549, the next day's, on 1.0.0.3576,
game version 2.04.08, the patch of 6 November, on 1.0.0.3663, game
game version 2.05.00, the patch of 13 November, on 1.0.0.3732, installed on
19 November, on 1.0.0.3840, game version 2.06.00, the patch of 26
November, on 1.0.0.3850, game version 2.06.01, the hotfix of 30
November, on 1.0.0.3999, game version 2.07.00, on 1.0.0.4014, game
version 2.07.01, and on 1.0.0.4090, game versions 2.07.02 and 2.07.03. Before
release, Seth carried an outlaw through a map
teleport with 1.0.3 and with 1.0.4 on 1.0.0.2976, did it again with the 3392
table on 1.0.0.3392, with 1.0.10 on 1.0.0.3424, and with a 1.0.11 test build
on 1.0.0.3446. 1.0.5 went out untested and a player confirmed it the same
day. The fix in 1.0.6 went to one player as a test build
first, and they carried their bounty through with it. 1.0.1, 1.0.2, 1.0.7,
1.0.8 and 1.0.9 went out untested. 1.0.12, the first with the 3460 table,
was never played on 3460. On 1 November Seth carried an outlaw through a
teleport on 1.0.0.3462 with the build that became 1.0.13, and again on
1.0.0.3479 that morning with the build that became 1.0.14. 1.0.16, the
first with the 3527 table, went out untested. Seth played 1.0.17 on
1.0.0.3549 before it went out. On 6 November he carried a captive through a
map teleport on 1.0.0.3576 with a 1.0.19 test build, which is 1.0.18 under
another number. On 13 November he carried an outlaw through a map teleport
on 1.0.0.3663 with a test build that differs from 1.0.19 only in its version
string. The pattern finder new in 1.0.18 has only been run on the archived
exes, never in the game, since 3576 and 3663 are both in the table. The set
for 3732 is what that finder returns on the 3732 exe, and nobody has played
it on 3732 yet.

1.0.23 is the release that adds 3840. It has a set for that build, and the
finder knows the new teleport prologue. On 26 November Seth loaded and
unloaded a bounty on Broomy on 3840 with the 1.0.22 code plus that port, and
the log said every address checked out. The 1.0.23 build itself is not tested
in play.

1.0.24 adds 3850, the 30 November hotfix. The hotfix changed one instruction
in the client's copy of the catch check, so 1.0.23 stops on it. 1.0.24 has a
set for 3850 and a finder that reads the new form. It is not tested in play.

1.0.25 keeps the bounty when the client's copy of a character with its own
body lets go just before the map teleport (#42). It is not tested in play.

1.0.26 plays the same as 1.0.25. The plugin in the 1.0.24 download was built
before the version bump and logs itself as 1.0.23, so a 1.0.23 log on 3850 is
really 1.0.24. The release scripts now refuse to package a plugin whose
version string doesn't match the source or that was linked before a source
file last changed (#43). It is not tested in play.

1.0.27 adds 3999, game version 2.07.00. That update took the class names out
of the exe, and the plugin told the release vtables and the catch component
apart by those names. It finds them by vtable now. The first 3999 build still
lost the outlaw at the teleport, because the check for who is carrying him
asked for the name too. On 10 December Seth carried an outlaw through a map
teleport on 3999 with the build that became 1.0.27.

1.0.28 adds 4014, game version 2.07.01. The addresses moved and the code around
them did not, so the finder in 1.0.27 comes up with the same set on the 4014
exe. 1.0.28 has that set in its table and no longer has to search. It is not
tested in play. If you play it on 4014, please say how it went, working or not.

1.0.29 keeps the bounty through the first map teleport of a session as Damiane
or Oongka (#47). The plugin learned which body you were playing from a map
teleport, so on the first one it didn't know yet and let the game drop him. It
now holds on until the teleport says whose body moved. It also adds 4090, game
versions 2.07.02 and 2.07.03, to its table. ihatharrived reported it. It is not
tested in play.

Without it the teleport goes through and the outlaw does not. Two separate
things remove him during the confirm: the teleport releases the catch, and
leaving a field tears down every actor the session spawned in it. This turns
off the first and answers the second.

## Layout

    carry\        the plugin that ships, BountyTeleportation.asi
    mod\          Bounty Probe, the research plugin that found the addresses
    research\     scripts that read the game executable
    FEASIBILITY.md  the working, oldest reading first

`carry` is 225 KB of plugin that writes about twenty lines a session. `mod` is
what it took to get there and writes half a gigabyte a minute. They patch the
same bytes and hook the same function, so only one of them is ever loaded.

## Building

    carry\build.bat

MSVC Build Tools 2022 with the CMake and Ninja they bundle, called by full
quoted path from PowerShell. MinHook is fetched at configure time for its
HDE64 length decoder, which is all the hook installer uses it for. Five of the
plugin's source files are compiled out of `mod\src` rather than copied, so a
fix to the log, the memory reads or the hook engine lands in both plugins.

`carry\build\FinderTest.exe` runs the pattern finder over every exe kept
under `patch-baseline` as if none of them were listed, and fails unless it
returns each build's own row field by field:

    carry\build\FinderTest.exe "C:\working\cd mods\patch-baseline"

`carry\scripts\sign.ps1` signs the plugin and `carry\scripts\package.ps1` then
checks the eight addresses against the game, builds the two archives and prints
their checksums.

## What it patches

Eight addresses, each checked against the bytes that should be there before
anything is written, and all of it put back if the plugin is unloaded. A game
update moves them, as the 21 September 2026 patch to exe 1.0.0.2949 moved
every one, the 23 September patch to 1.0.0.2976 moved them again, the DLC
update of 29 October to 1.0.0.3392 moved them a third time, and the two
hotfixes the next day, 1.0.0.3424 and 1.0.0.3446, moved them twice more, and
the 31 October patch to 1.0.0.3460 moved them again. The plugin holds a table per game build and uses the one whose addresses all check
out. Matching none, it writes nothing and names the newest build's failed
check in its log.

`research\derive_2949.py` finds each address from a byte pattern or from a
reference to something already found, never from an offset against the old
build, and it found both later tables unchanged. `derive_2949b.py` confirmed
the 2949 table by its vtables and thunk, which had not moved. On 2976 they had,
so `derive_2976b.py` reads the class name behind each vtable instead and picks
the sweep's call out of the holder thunk's eleven callers by its offset inside
its function. Those scripts are the starting point for the next patch.
`find_2949.py` was the first pass over the 2949 executable and only counts
pattern hits.

The four catch releases are only written during a teleport carry. 1.0.0 wrote
them for the whole session, and they turned out to be how the game also ends
petting an animal, putting a note away and an interrupted grab, so players got
stuck in all three. 1.0.1 hooks the map teleport handler at `+0x2BC9640`,
which has two callers, both in the teleport's message handler, and which moves
the player before calling the first release at `+0x2BC9928`. If the player is
holding something when it starts, the carry is armed there, and it ends when
the sweep keeps nobody within five seconds, when the kept outlaw is no longer
carried, or when the player is no longer holding anything.

The watchdog release is the exception. It is skipped only for the first 60
seconds after an arm, and after that the hook passes it to the game (or, with
the patches, its patch comes out). Up to 1.0.20 it was skipped for the whole
carry. Big Apollo's log of 15 November 2026 on exe 1.0.0.3663 has it asking
every two seconds for 208 seconds from a loading screen that never ended,
where Seth's own carry has it ask three times in the first six seconds and
stop.

Up to 1.0.6 arming wrote the four patches, which skip each release for every
catch in the game, NPCs' included. Since 1.0.7 the `catch_update` hook does the
skipping instead, and only for the player's catch, the outlaw's, and a client
catch holding the outlaw. Each patch jumps from its guard to the instruction
after the call, over a block that only loads the call's arguments, so
returning from the hook without calling through is the same thing for one
catch. The patches are still written if the hook cannot go in. An actor's
handle is the dword at `+0x60`, before its component table, and a component's
actor is at its `+8`; the player-tagged actor is `0xA0100001`.

Addresses below are the 1.0.0.2944 ones. Carrying an actor is a catch, and
`catch_update` at `+0x20AD3A0` ends one.
Four callers reach it. Three are on the teleport path: the server's character
control at `+0x23290D0`, the client's copy through a thunk at `+0x860F90`, and
a client state transition at `+0x156EF40`. The fourth, `+0x20AE540`, runs on
the catch component several times a second and drops a catch the carry
animation no longer backs, which a teleport is enough to trip.

The departure sweep asks whether anyone else holds an actor through a thunk at
`+0x1F53D10` into `+0xE1478D0`, and on no it removes it. The plugin hooks that
check and answers yes for an actor whose catch component names a carrier.

The seventh is `catch_update` itself. Besides the skipping above, every call on a
catch that is holding or carried something is remembered with the address it
returns to, and the log lists the recent ones when a carry ends and when a map
teleport starts with nothing held. On 24 September 2026 two players found
the KLIFF TELEPORT patch of Even Faster Vanilla Animations Trimmer leaving the
bounty behind, and no log could say which release had let go.

The eighth is the catch component's tick, `+0x20AE5A0` on 2976, the function
the watchdog release sits in. Since 1.0.8 a release that an early hold skipped
is made again there when no teleport follows, so it runs on the thread and side
it was meant for. `catch_update` picks the server's actors or the client's from
a thread-local flag, which is why the plugin's own thread cannot make that call.

`research\verify_carry.py` reads all eight out of the executable and checks
them, which is the test to run first if an update breaks the mod.

## Known conflict

Even Faster Vanilla Animations Trimmer by kuiye123, part of Skip All Loading
Scene, left the bounty behind up to 1.0.4. Its KLIFF TELEPORT category cuts
the start and end of Kliff's teleport sequence to almost nothing, and the game
then let go of the bounty about 60 ms before this mod started holding the
carry. 1.0.5 starts holding at that earlier moment, so the trimmer can stay on.
zx3691 played 1.0.5 with KLIFF TELEPORT on the day it came out and the bounty
came through, and their log shows the early hold taking effect 60 ms before the
teleport handler. zx3691 found the conflict, hansdepaula narrowed it to that
category, and zx3691's logs named the release and confirmed the fix.

## Crashes in 1.0.6

Five players reported crashes on 1.0.6, four in quest cutscenes, among them
Chapter 6 when Yann enters and "Find William in Ivynook". gamniac's crash dump
is a stack overflow on the game's main thread: `+0x141A900`, which numbers a
graph by depth, called itself 347,922 times, the way it does when the graph
has a loop. Their DMM history crashed with this plugin as the only ASI. 1.0.6
armed early on any catch that let go through a teleport release, an NPC's in a
cutscene included, then skipped the releases for every catch in the game and
let the sweep keep any carried actor. 1.0.7 arms early only on the player's own
catch, skips releases only for the player's carry, and keeps only an actor the
player carries. It went out without a play test.

1.0.5 only started early when the client's state transition let go first.
thatswedishdad's log on 27 September 2026 had the client's character control
letting go 78 ms before the teleport handler instead, with no trimmer named,
and the bounty stayed behind. 1.0.6 starts early from any of the three
teleport releases. thatswedishdad ran it as a test build and the bounty came
through.

## Stuck carries after cutscenes in 1.0.7

wanjia1234566 reported on 10 October 2026 that on 1.0.7 a carried actor stays
stuck to Kliff once a quest cutscene starts: the sheep brought back to the
child who lost it, and the man carried out of the burning house. The scene ends
the player's catch through a client release, and 1.0.7 took that for a
shortened teleport, held the catch and skipped the release. With no teleport
coming, it disarmed a second later, but nothing made the skipped release
again, so the catch stayed on.

1.0.8 keeps every release it skips while an early hold waits for its teleport.
If no teleport handler runs within 500 ms, it makes each one again at that
catch's next tick, provided the catch still holds the same actor. The early
hold now starts only from the two client releases. The server's character
control is called by the teleport handler after it arms, so it never comes
first in a teleport, and 1.0.6 and 1.0.7 were wrong to start from it. 1.0.8
went out without a play test, and wanjia1234566 sent no log, so the cause is
read from the code rather than seen in a log.

## The early hold as Damiane or Oongka

kuodo20's logs from 24 September 2026 show the carried outlaw held by
`0xB0100002`, where every log from a Kliff player says `0xA0100001`. Playing
Damiane or Oongka, the body on screen is its own `0xB0` actor, and the catch
belongs to that body. The early hold, the one the trimmer's KLIFF TELEPORT
depends on, only accepted `0xA0100001` since 1.0.7, so for those two characters
a trimmed teleport left the bounty behind again.

1.0.9 notes the actor and handle that every map teleport moves, and accepts an
early release from that same actor object as well as from `0xA0100001`. A
teleport as Kliff, or the Kliff identity seen holding someone, forgets it, so
after switching back an NPC's catch is never held the way 1.0.6 held them. The
first trimmed teleport of a session as Damiane or Oongka still has nothing
learned and can lose the bounty. The log says which body it learned and its
class.

That character has two actors under one handle, the server's and the
client's. The teleport moves the server's, so that is the one the mod learns,
and a release on the client's was turned down. A log from 2 December 2026 on
3850 shows one 138 ms before the teleport, and the bounty stayed behind.
1.0.25 accepts the client's actor too, when the body the last teleport moved
is holding the same outlaw.

Two smaller changes came with it. When the four release patches are only
partly written because one is refused, the written ones go back, and a failed
write-back when a carry ends is logged. 1.0.9 builds and went out without a
play test.

## The DLC update

Exe 1.0.0.3392 moved all eight addresses, so 1.0.9 matches none of its builds
there and does nothing. 1.0.10 adds a table for it. Two things changed besides
the addresses. The character control release moved from vtable slot 0x200 to
0x1F8, and 0x200 is now a stub that returns 0, so each build names the slot it
reads. The map teleport handler starts with different bytes too, so each
build names the 15 bytes it checks there. `research\verify_carry.py` checks
both per build and takes the path of an exe to read.

The DLC also added a client docking release, at return address +0x227A2B8 on
3392, +0x227B4F8 on 3424, +0x227C6A8 on 3446 and +0x227FA68 on 3460. The
plugin never skips it.
What triggers it in play is not known yet, and a `[release]` line naming it is worth a report.

Seth played the 3392 table on 29 October 2026 as Kliff. An outlaw came through
a map teleport, the departure sweep kept him, asked from +0x2A52751, and the
four releases went back to the game's own when the carry ended 35 seconds
later. Damiane and Oongka, the trimmer's KLIFF TELEPORT, and petting, notes
and broken grabs have not been played on 3392.

The hotfix of 30 October, exe 1.0.0.3424, moved every address again, by
0x1130 to 0x14DD00 depending on where in the exe it sits. The release slot is
still 0x1F8 and the teleport handler still starts with the 3392 bytes.
`patch-dlc\work\bounty-teleportation\3424\compare.py` pairs each function the
plugin touches with its 3392 counterpart. Eleven of the thirteen are the same
code moved. The client release and the holder check each load one constant
differently. The client release's 8 is read from a table on 3392 and written
inline on 3424, and the holder check's 0xFFFFFFFF goes the other way. The
blocks the plugin patches or hooks in those two are byte for byte the same.

Seth played the signed 1.0.10 on 3424 on 30 October as Kliff. The sweep kept
the outlaw, asked from +0x2A539E1, and the releases went back to the game's
own 24 seconds later. The same things are unplayed on 3424 as on 3392.

A second hotfix came out at midday on 30 October, exe 1.0.0.3446, and moved
every address once more. Most moved by 0xBB0 to 0x1950. The client release
moved 0x2884F0 lower, still behind a thunk in vtable slot 0x1F8. The holder
check changed more. On 3392 and 3424 the sweep called a thunk that jumped to
the check far up the exe, at +0xC9F4A10 on 3424. Now the sweep calls the
check directly, at +0x21388B0, near where the thunk used to be. So a build's
thunk can be 0, and for such a build the plugin makes sure the sweep's call
lands on the check itself. `patch-dlc\work\bounty-teleportation\3446\compare.py` pairs each
function with its 3424 counterpart. Eight are the same code moved. In four of
the other five only a jump table at the end differs, and every entry in it
moved by the function's own shift. The fifth is the holder check, which writes
its 0xFFFFFFFF inline where 3424 loaded it from a global, and is otherwise
the same. Seth played the 1.0.11 test build on 3446 that afternoon as Kliff.
The sweep kept the outlaw, asked from +0x2A55061, and the releases went back to
the game's own 14 seconds later.

The patch of 31 October, exe 1.0.0.3460, moved every address again. Most moved
up by 0x3110 to 0x3B50, and the client release moved 0x686A0 lower, still
behind a thunk in vtable slot 0x1F8. The sweep still calls the holder check
directly, the release slot is still 0x1F8, and the teleport handler still
starts with the 3392 bytes. `patch-dlc\work\bounty-teleportation\3460\compare.py`
pairs each function with its 3446 counterpart. Nine of the thirteen are the
same code moved. In the other four, the catch update, the state release, the
release in +0x227F550 and the docking release, only a jump table differs, and
every entry in it moved by the function's own shift. 1.0.12 carries the 3460
table and has not been played. On 3460 the sweep should ask from +0x2A58681.

The patch of 1 November, exe 1.0.0.3462, moved the server and client
releases, the sweep and the teleport handler, and left the rest where 3460
had it, again with the same code. `patch-dlc\work\bounty-teleportation\3462`
has the scripts. Seth played it that morning as Kliff. The sweep kept the
outlaw through the teleport, and the releases went back to the game's own
79 seconds later, when he was no longer carried.

The second patch of 1 November, exe 1.0.0.3479, moved every address back by
0x50 except the client release, which went forward by 0x8FC80, and changed
none of the code. `patch-dlc\work\bounty-teleportation\3479` has the
scripts. Seth played 1.0.14's code on it the same morning, and the outlaw
came through the teleport. The releases went back to the game's own 39
seconds later.

The patch of 4 November, exe 1.0.0.3527, moved every address again, by
different amounts for different functions. The departure sweep grew its
stack frame, and its call to the holder check is still a direct call. No
other function the plugin reads changed its code.
`patch-dlc\work\bounty-teleportation\3527` has the scripts.

The patch of 5 November, exe 1.0.0.3549, moved only the client release, to
+0x94B7660, and left its code alone. The thunk in its vtable slot stayed at
+0x946330 and now jumps there. Every other address is where 3527 had it.
`patch-dlc\work\bounty-teleportation\3549` has the scripts.

The patch of 6 November, exe 1.0.0.3576, moved every address again, by
different amounts, and changed none of the code behind them.
`patch-dlc\work\bounty-teleportation\3576` has the scripts.

The patch of 13 November, exe 1.0.0.3663 and game version 2.05.00, moved
every address again. It also rewrote catch_update from 932 instructions to
140 and moved most of its body into a callee at +0x22DE530. The hook still
fits, because the function takes the same arguments in the same registers
and the reason byte is still the fifth. The four blocks this mod patches,
the catch tick and the holder check kept their code, and the teleport
handler and the sweep changed only registers and stack slots. 1.0.19 adds
the set for 3663, taken from what the 1.0.18 finder resolves on that exe and
checked byte for byte by `research\verify_carry.py`.

Exe 1.0.0.3732, installed on 19 November, moved every address again. The
four patched blocks, the catch tick, the holder check and the teleport
handler's prologue kept their code. catch_update has a new prologue and
still takes the catch component in rcx, the out dword in rdx and the force
byte in r8b. The set for 3732 is what the finder resolves on that exe,
checked by `research\verify_carry.py`. `patch-dlc\work\bounty-teleportation\3732`
has the scripts.

Exe 1.0.0.3840, game version 2.06.00 of 26 November, moved every address
again. The four patched blocks, the catch tick and the holder check kept
their code. The map teleport handler did not: it has a new prologue, and it
releases through vtable slot 0x200 again, where 3392 to 3732 had 0x1F8. The
actor is still its third argument, and the hook still passes all eight
arguments on. The finder needed the new prologue to recognise the handler and
nothing else. The set for 3840 is what the finder resolves on that exe,
checked by `research\verify_carry.py`. `patch-dlc\work\bounty-teleportation\3840`
has the scripts.

Exe 1.0.0.3850, game version 2.06.01 of 30 November, moved every address
again and changed one instruction of the four patched blocks. In the client's
copy of the release, `cmp dword [rcx+0x38],0` became `mov eax,0` / `add
eax,[rip+x]` / `cmp [rcx+0x38],eax`, so the 16 byte catch check that the
other three copies still have is in six places and not seven. The finder
reads that copy by its own 15 byte form (`kTeleportGuardB`) and the 3850 set
records it. The patched `je` and everything it jumps over are the same. The
set for 3850 is what the finder resolves on that exe, checked by
`research\verify_carry.py`. `patch-dlc\work\bounty-teleportation\3850` has the
scripts.

## The crash with KeepCarried

Justin and SoHermes reported the game crashing five to ten seconds after
starting with both settings on, kuodo20 a crash on a teleport after
delivering a carried bounty, and KarlusPrime a crash when teleporting while
holding one. Justin's minidump faults at `+0xE97881C` reading `0x87`, with
`r11` at `0xFFFFFFFFFFFFFFFF`. The function at `+0xE9787A0` calls the holder
check at `+0xE9787DD` and keeps its argument in `r11` across the call, then
reads `[r11+0x88]` when the answer is no. The game's own check writes only
`rax`, `r8`, `r9` and `r10`. The plugin's hook was compiled code built with
`/guard:cf`, and the control flow guard dispatch behind its two indirect calls
leaves `r11` holding a bitmap word, which is all ones for the trampoline's
page. While a bounty is carried the hook answers yes and that read never runs,
so the crash came when the game's own answer was no, as after a delivery.
Only KeepCarried installs this hook, which is why
the crash needed it on. The same function is `+0xE33B110` on 3576 and
`+0x10396BB0` on exe 1.0.0.2976, which is where KarlusPrime's log ended.

1.0.20 enters the hook through a machine code stub that saves `rcx`, `rdx`,
`r8` to `r11` and `xmm0` to `xmm5`, calls the detour and restores all of them.
The log names the stub at install and each calling site the first time it
asks. `SitesTest` has a machine code holder check and a caller that keeps
`r11`, `rcx`, `dl` and `xmm5` across it, run unarmed and with an actor kept,
and a copy of the 2976 routine's bytes run four ways. It is built with
`/guard:cf` so its process takes the same dispatch that broke `r11` in the
game. The crash never happened on Seth's machine, so none of this was played.
Only a player who had the crash can say it is gone.

Earlier notes said 1.0.7 fixed KarlusPrime's crash by narrowing which
releases are skipped. It did not. The cause was this hook.

## The loading screen that never ended

Big Apollo's log of 15 November 2026, from 1.0.20 on exe 1.0.0.3663 with
nothing else installed, has a map teleport arm with a carried actor held and
then a loading screen that did not end until the game was closed 208 seconds
later. The catch watchdog on the catch's own tick asked to let go of the
player's server and client catches every two seconds for all of it, and every
ask was skipped. It is the one release that is not the teleport's own, and it
is skipped because the arrival trips it. Seth's carry on 13 November has it
ask three times in the first six seconds and stop, so the skip only has to
cover the start.

1.0.21 skips the watchdog for the first 60 seconds after an arm and passes it
to the game after that. With the `catch_update` hook that is the hook's own
decision. Without the hook the watchdog's patch comes out at the same point
and the other three stay until the carry ends. The log says when the minute
runs out and, when the carry ends, how often the watchdog was kept from it and
how often it went through. Seth's play of this code on 15 November, which still
reported itself as 1.0.20, logged six skips in a 13 second carry and none let
through. Nobody has run a carry past a minute, so the branch that lets the
watchdog through has not been seen firing.

## Smaller fixes in 1.0.21

The log's rotation locked its own mutex twice when the last session's log
could not be renamed, which happens on a quick restart while the old game
process still holds it. The runtime aborts on that, so the game crashed while
the plugin loaded. Both places that wrote an error there now write through
the locked path, and `SitesTest` claims a log that another handle holds open
and checks that the claim returns. The old code ends that test with
`0xC0000409`.

The carry check reads the early arm's age, the time since the arm and the end
strikes without the arm lock, then calls `Disarm`. A map teleport that armed
in between had its carry ended by a decision about the one before. `Disarm`
now takes the arm count the check read and leaves a newer arm alone, and the
log says it did.

KeepCarried no longer hooks the holder check when nothing can arm, which is
the case with `KeepCatch=0` or when the releases or the teleport hook fail to
install. The hook could only pass every call through, on a function ten places
in the game call. The log says why it is not installed.

The text of `BountyTeleportation.ini`, which the plugin writes on a first run,
stopped at exe 1.0.0.3527 and said an unlisted build gets nothing written. It
names every build in the table now and says an unlisted build is searched for
by its code first. BountyProbe, which is not shipped, takes its entry hooks out
when it is unloaded, and the holdwatch case of `SitesTest` no longer sets a
flag past the end of its fake actor.

## Builds it doesn't know

RawUnderwear's 1.0.17 log of 5 November showed an exe of 332,021,760 bytes,
which matches none of the ten archived builds, and the plugin stopped the way
it should on an unknown build. Every patch since 1.0.0.2944 has moved the
addresses and left the code behind them alone, so from 1.0.18 the plugin
finds them itself when no row in `carry\src\builds.h` fits.

RawUnderwear plays the Xbox PC Store copy, which is a different binary from
Steam's even on the same version. Their 1.0.18 log of 7 November, on the
Store's 1.0.0.3576, had the finder stop because it found no client release
in vtable slot 0x1F8. The 1.0.18 scan dropped a whole section when any page
of it couldn't be read in the running game, and on Steam the client release
is the one patch site in the second code section. 1.0.19 scans around pages
it can't read and follows a vtable slot through jmp chains and thunks to the
function at the end. That is the likeliest cause, but nobody has run 1.0.19
on a Store exe yet, so the finder there is still untested in play.

1.0.20 widens the finder further, for layouts nobody here has. When the exact
watchdog guard bytes are not in one place, it tries the same guard with any
`je` displacement and keeps a hit only if it passes every other check. When
the sections the header marks executable yield nothing, a second pass also
reads pieces whose pages are executable now or whose header says code, since
a protector can leave the header flags behind. Every scan logs the section
headers. A refused scan logs every region with its protection and every hit of
every pattern with the bytes around it, and the plugin searches again 30, 90
and 300 seconds after a failed first search. `FinderTest` adds a decoy guard,
a different `je` displacement, code with its header flags cleared and code
marked as data. This is aimed at RawUnderwear's Store copy and at MayoFaro's
older build, and neither is confirmed fixed. If the finder still refuses, the
log now says where each site went.

1.0.21 changes nothing in the finder. The Store copy, RawUnderwear's report,
is still open and the 1.0.20 logging is all there is to work from. A log
from that copy is what is needed.

`carry\src\finder.cpp` follows the rules the rows were derived by. The
watchdog guard is in one place, its je lands past the call to catch_update,
and the function it is in is the catch tick. The teleport handler is the one
function that starts with a known prologue and calls the character control
release through slot 0x200 or 0x1F8, and its two callers are the only calls
to it. Five releases sit behind the teleport guard. The server's is in that
slot of the vtable whose RTTI names ServerCharacterControlActorComponent, and
the client's is reached through a jmp in ClientCharacterControlActorComponent's.
The client state release is the remaining one that passes reason 9 over a
short block. The holder check is the one function starting with its first
nine bytes, and the sweep is the one place that loads `[rsi+68]`, `[r14+30]`
and `[rcx+B0]` before calling it or a jmp to it. The name in the log comes
from the exe's version resource.

A pattern found in more or fewer places than it should be stops the plugin,
and the log names it. A found row still goes through the same `BuildChecks`
as a listed one before anything is written. The scan reads the image in
memory and takes about a second on the mod thread. `FinderTest` proves the
rules on all twelve archived exes, 1.0.0.2976 to 1.0.0.3840, and on copies
of them with unreadable pages cut into the scanned sections. What it can't prove
offline is the running game's memory, where another plugin's hooks could put
a second match somewhere the file on disk has none.

## Antivirus

DeepInstinct is back on 1.0.29, alone and with the same bare MALICIOUS, at
1/69 for the loose plugin, 1/68 for the DMM archive and 1/60 for the full one.
1.0.28 is clean on all three files, 0/69 for the loose plugin and 0/66 for
each archive.
1.0.27 came back with the same three counts as 1.0.26.
1.0.26 is clean on all three files, 0/69 for the loose plugin, 0/67 for the
DMM archive and 0/66 for the full one.
1.0.25 is clean on all three files, 0/69 for the loose plugin and 0/67 for
each archive.
DeepInstinct flagged 1.0.24's loose plugin at 1/68, its DMM archive at 1/67
and its full archive at 1/65, with the same bare MALICIOUS and no other
engine joining it.
1.0.23 was clean on all three files, 0/70 for the loose plugin, 0/66 for the
DMM archive and 0/66 for the full one, and so was 1.0.22, at 0/71, 0/66 and
0/67.
VirusTotal counts 1.0.21's loose plugin at 1/69, its DMM archive at 1/67 and
its full archive at 1/65. The one is DeepInstinct each time, which reports the
word MALICIOUS and names nothing it found, and no other engine flagged any of
the three files. 1.0.20's loose plugin read 1/71, flagged by APEX, which also
reports only the word Malicious, and both of its archives read 0/68, so 1.0.21
is the first release whose archives are flagged too. The plugin read 0/70 for 1.0.0, 0/71 for 1.0.1, 0/71 for each of 1.0.3 to
1.0.15, 0/70 for 1.0.16, 0/70 for 1.0.17, 0/71 for 1.0.18 and 0/71 for
1.0.19. 1.0.2's read 1/70, the one being Microsoft's
Trojan:Win32/Wacatac.B!ml, the label it gives a file its model dislikes rather
than one it recognises. Desktop Defender found nothing in that file, and
Microsoft passed the same plugin inside both 1.0.2 archives. Every release
from 1.0.3 to 1.0.19 was clean, 1.0.4 to 1.0.7 with a third hook in them and 1.0.8
with a fourth. 1.0.9 came back clean as well, and so did 1.0.10 to 1.0.12
with their tables for the DLC, its hotfixes and the 31 October patch.
1.0.13, built for the 1 November patch, is clean too, and so are 1.0.14 for
the second patch that day and 1.0.15. 1.0.16, for the 4 November patch,
is clean as well, and so is 1.0.17 for the next day's. 1.0.18, for the 6
November patch and with the pattern finder for builds it doesn't list, is
clean too. So is 1.0.19, for the 13 November patch.

The plugin imports kernel32 and nothing else, reads and writes no registry key
and no game file, and is signed under Microsoft's identity-verified chain as
Seth Walker. A model looking at a DLL that writes jumps over four of a game's
own functions has something to object to. Every line of it is here so you can
check the objection yourself.

## Licence

MIT. Third party notices are in THIRD_PARTY_NOTICES.md.
