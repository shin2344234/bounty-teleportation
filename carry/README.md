# Bounty Teleportation

Fast travel while carrying a bounty target. He rides along on your back and is
still worth turning in at the other end. For Crimson Desert exe 1.0.0.2944,
1.0.0.2949, 1.0.0.2976, 1.0.0.3392, 1.0.0.3424, 1.0.0.3446, 1.0.0.3460,
1.0.0.3462, 1.0.0.3479, 1.0.0.3527, 1.0.0.3549, 1.0.0.3576, 1.0.0.3663,
1.0.0.3732, 1.0.0.3840, 1.0.0.3850, 1.0.0.3999, 1.0.0.4014 or 1.0.0.4090.
3392 is the DLC update and 3424 and 3446 its hotfixes. 3460 came out on 31
October, 3462 and 3479 on 1 November, 3527 on 4 November, 3549 on 5
November, 3576, game version 2.04.08, on 6 November and 3663, game version
2.05.00, on 13 November. 3732 was installed on 19 November and 3840, game
version 2.06.00, came out on 26 November. 3850, game version 2.06.01, is the
hotfix of 30 November, 3999 is game version 2.07.00, 4014 is 2.07.01 and 4090
is 2.07.02 and 2.07.03.

New in 1.0.29: the bounty stays with you on the first map teleport of a
session as Damiane or Oongka, where 1.0.28 left him behind. The set for 4090
is in the table too. Reported by ihatharrived. It is not tested in play.

New in 1.0.28: the set for 4014. 1.0.27 finds the same addresses there by
pattern, and 1.0.28 has them in its table. It is not tested in play. If you
play it on 4014, please say how it went, working or not.

New in 1.0.27: the set for 3999. That build has no class names in it, so the
plugin finds the release vtables and the catch component by vtable, and the
outlaw stays on your back through a map teleport there. Played on 3999 by the
author.

New in 1.0.26: nothing changes in the game. The 1.0.24 download held a
plugin built before the version bump, so it logged itself as 1.0.23. The
release now refuses a plugin whose version string or build time doesn't match
its source. It is not tested in play.

New in 1.0.25: the bounty should stay with a character that has its own body,
such as Damiane or Oongka, when the game lets go of him just before a map
teleport. It is not tested in play.

New in 1.0.24: the set for 3850, and a finder that knows the one instruction
the hotfix changed in the client's copy of the catch check. 1.0.23 stops on
3850, so use 1.0.24 there. It is not tested in play.

In the unmodded game the teleport happens and he does not. You arrive alone.

## Install

1. Ultimate ASI Loader in `bin64`, next to CrimsonDesert.exe. If it is named
   version.dll and nothing loads, rename it to winmm.dll.
2. With the game closed, copy `BountyTeleportation.asi` into bin64. The
   first time the game starts with it, it writes `BountyTeleportation.ini`
   beside itself with both settings on. An ini from an earlier version is
   kept as it is.

Uninstalling is deleting the BountyTeleportation files from bin64.

## Settings

Both are on out of the box and neither normally needs touching. The ini is
read once, when the game starts.

- **KeepCatch** (1) Keeps hold of the catch through the teleport. Four places
  let go of one and all four are skipped, but only from the moment a map
  teleport starts with you holding someone until that carry ends, and only
  for you and the one you carry. Everyone else, and you the rest of the time,
  lets go of things exactly as the game always has. The fourth place is the
  game's check for a carry that no animation backs any more, and that one is
  skipped only for the first minute after the teleport starts. Up to 1.0.20
  it was skipped for the whole carry, which could leave the loading screen
  running until the game was closed.
- **KeepCarried** (1) Keeps the man himself. Leaving a field removes every
  actor spawned in it unless something says it still holds him, and this says
  so. On its own it does nothing, because the release runs first and clears
  the flag it reads.

## Stuck carrying something

1.0.0 skipped the four releases for the whole session. They are also how the
game finishes petting an animal, puts away a note you have read and drops a
bounty when a grab is interrupted, so players got frozen over dogs, stuck
holding notes they had stored, and wearing half-grabbed outlaws. 1.0.1 only
skips them during a teleport carry.

If you are ever stuck anyway, set `KeepCatch=0`, start the game once, and it
clears. Then send the log.

## If something is wrong, send the log

Nothing can be fixed without it. `BountyTeleportation.log` is written beside
the plugin in bin64 and is a few dozen lines, so attach the whole file. It
says every time a teleport armed the four releases and every time they came
back out, and if a problem happened with no teleport line near it, that shows
this mod was not involved. When a carry ends, and when you teleport holding
nothing, it also lists which of the game's releases let go of whatever was
being carried, which is how a conflict with another mod gets pinned down.

The log from the session before is `BountyTeleportation.01.log`, and older
ones go up to `.05`, so if you have already restarted the game, attach the one
from the session where it happened. Post it on the bugs tab or as a GitHub
issue.

Eight addresses are written or hooked and each is checked against the bytes
that should be there first. The plugin carries a set of them for each game
build it knows, 1.0.0.2944, 1.0.0.2949, 1.0.0.2976, 1.0.0.3392, 1.0.0.3424,
1.0.0.3446, 1.0.0.3460, 1.0.0.3462, 1.0.0.3479, 1.0.0.3527, 1.0.0.3549,
1.0.0.3576, 1.0.0.3663, 1.0.0.3732, 1.0.0.3840, 1.0.0.3850, 1.0.0.3999 and
1.0.0.4014, and uses whichever the game matches. On a build matching none of
them, it looks for every address by the code around it, using the same
patterns each set was read from. It uses what it finds only if every pattern
turns up in exactly one place and the found set passes the same checks as a
listed one. Otherwise it writes nothing, hooks nothing, and the log names the
pattern that didn't fit. Everything it wrote is put back if it is unloaded.

The 21 September 2026 game patch moved every one of those addresses, which is
why 1.0.0 and 1.0.1 stopped doing anything on it. The 23 September patch moved
them again, and 1.0.2 stops the same way on it. The DLC update of 29 October,
exe 1.0.0.3392, moved them all once more, and 1.0.9 stops on that one. The
hotfix of 30 October, exe 1.0.0.3424, moved them again, and a second hotfix
the same day, exe 1.0.0.3446, moved them once more. 1.0.10 has a set for 3392
and 3424 and stops on 3446. 1.0.11 adds a set for 3446. The patch of 31
October, exe 1.0.0.3460, moved them all again without changing the code
behind them. 1.0.11 stops on it, and 1.0.12 adds a set for 3460. The patch
of 1 November, exe 1.0.0.3462, moved four of them. 1.0.12 stops on it, and
1.0.13 adds a set for 3462. The second patch that day, exe 1.0.0.3479,
moved all of them again. 1.0.13 stops on it, and 1.0.14 adds a set for 3479.
The patch of 4 November, exe 1.0.0.3527, moved all of them once more.
1.0.15 stops on it, and 1.0.16 adds a set for 3527. The patch of 5
November, exe 1.0.0.3549, moved one of them. 1.0.16 stops on it, and 1.0.17
adds a set for 3549. The patch of 6 November, exe 1.0.0.3576, moved all of
them again. 1.0.17 stops on it, and 1.0.18 adds a set for 3576. The patch
of 13 November, exe 1.0.0.3663, moved all of them once more, and 1.0.19
adds a set for 3663. Exe 1.0.0.3732, installed on 19 November, moved all of
them again. 1.0.21 finds them by pattern, and 1.0.22 adds a set for 3732.
Exe 1.0.0.3840, the 26 November patch, moved all of them once more and gave
the map teleport handler a new prologue, so the pattern finder of 1.0.22
refuses it. 1.0.23 knows that prologue and adds a set for 3840. Exe
1.0.0.3850, the 30 November hotfix, moved them again and changed how the
client's copy of the catch check compares the handle, so 1.0.23 stops on it.
1.0.24 knows that form and adds a set for 3850. Exe 1.0.0.3999, game
version 2.07.00, moved them all again and dropped the class names the plugin
used, and 1.0.27 adds a set for it. Exe 1.0.0.4014, game version 2.07.01, moved
them without changing the code around them, and 1.0.28 adds a set for it. Exe
1.0.0.4090, game versions 2.07.02 and 2.07.03, moved them once more. 1.0.28
finds them by pattern, and 1.0.29 adds a set for it.

RawUnderwear's log on 5 November came from an exe of 332,021,760 bytes, which
is none of the builds above, and 1.0.17 stopped on it. 1.0.18 is the first
version that finds the addresses itself on a build it doesn't know, so the
next patch that only moves code around shouldn't stop it. That copy is the
Xbox PC Store's, and 1.0.18 still stopped on it, because it gave up on a
whole stretch of code when one page of it couldn't be read. 1.0.19 reads
around such pages and follows the jumps from a vtable to the function they
lead to. It hasn't been run on a Store copy yet, so if it stops on yours,
send the log.

1.0.20 goes further for layouts nobody here has. It accepts the same guard
with a different jump distance when the usual one isn't found, reads code
whose header flags were cleared, and searches again 30, 90 and 300 seconds
after a failed first search. When it still refuses, the log lists every
section and every candidate it saw, so one log is enough to see where it went
wrong. MayoFaro's older build and RawUnderwear's Store copy are what this is
for, and neither is confirmed fixed.

Do not run this alongside Bounty Probe, the research plugin it came out of.
They patch the same bytes and hook the same function, and the second one
loaded refuses and says so.

## Stuck in a loading screen after a teleport, on 1.0.20 and before

Big Apollo's log had a map teleport with a carried bounty followed by a
loading screen that never ended. The game's check for a carry that no
animation backs any more kept being skipped, every two seconds, until the game
was closed. 1.0.21 skips it for the first minute after the teleport starts and
lets the game have it after that. If a loading screen still hangs, send the
log from that session.

## Other changes in 1.0.21

The log no longer locks itself twice when the last session's log cannot be
renamed. That could crash the game while the plugin loaded, after a quick
restart. A teleport that starts while the carry check is deciding to end the
last one keeps its carry. KeepCarried leaves the game's holder check alone
when nothing can arm, such as with `KeepCatch=0`. The ini the plugin writes
on a first run now lists every build in the table.

1.0.21 does not change the address search. The Xbox PC Store copy is still
not confirmed working, and a log from it is welcome.

## Known conflict

Even Faster Vanilla Animations Trimmer by kuiye123, part of Skip All Loading
Scene, left the bounty behind up to 1.0.4. Its KLIFF TELEPORT category cuts
the start and end of Kliff's teleport sequence to almost nothing, and the game
then let go of the bounty about 60 ms before this mod started holding the
carry. 1.0.5 starts holding at that earlier moment, so the trimmer can stay on.
zx3691 played it with KLIFF TELEPORT on and the bounty came through. zx3691
found the conflict, hansdepaula narrowed it to that category, and zx3691's
logs named the release and confirmed the fix.

A different part of the game can let go early too. thatswedishdad's log had
the client's character control doing it, where 1.0.5 only watched the state
transition. 1.0.6 starts holding early from either one, and thatswedishdad
carried their bounty through with it. If the bounty is left behind, send the
log.

## Crashes on 1.0.6

1.0.6 could crash the game in quest cutscenes, such as Chapter 6 when Yann
enters or "Find William in Ivynook". It mistook an NPC letting go of someone
for the start of a teleport and kept that grip on, and while a bounty was
being carried it held every character's grip in the game along with yours.
1.0.7 reacts only to your own character and the one you carry.

## Stuck carries after cutscenes on 1.0.7

On 1.0.7, carrying someone into a quest cutscene could leave them stuck to
Kliff, such as the sheep you bring back to the child or the man you carry out
of the burning house. The scene lets go of them the way a shortened teleport
does, and 1.0.7 held on and never let go when no teleport came. 1.0.8 lets go
the way the game asked if no teleport follows within half a second. If someone
is still stuck to you, send the log.

## Crashes with KeepCarried on, up to 1.0.19

Justin and SoHermes had the game crash five to ten seconds after starting,
kuodo20 on a teleport after delivering a bounty, and KarlusPrime when
teleporting while holding one. The hook behind KeepCarried changed a register
that the game's own code still needed after the call, and the game then read
from a bad address. 1.0.20 puts every register back. It was not played, since
the crash never happened on the author's machine, so if it still crashes with
KeepCarried on, send the log. Setting `KeepCarried=0` avoids the hook, at the
cost of the bounty not coming through a teleport.

Earlier notes said 1.0.7 fixed KarlusPrime's crash. It did not, and 1.0.20 is
the fix.

## The bounty as Damiane or Oongka

kuodo20's logs showed the bounty being left behind when the trimmer's KLIFF
TELEPORT was on and the character was Damiane or Oongka. Those two have their
own body in the world, and the early hold only recognised Kliff's. 1.0.9
learns the body from each map teleport and holds for it too. The first trimmed
teleport of a session as Damiane or Oongka can still lose the bounty, since
nothing has been learned yet. If it is left behind, send the log. 1.0.9 was not
tested in play.

## The DLC update

1.0.11 runs on the DLC update, exe 1.0.0.3392, and on both of its hotfixes,
1.0.0.3424 and 1.0.0.3446. Seth carried an outlaw through a map teleport as
Kliff on each. 1.0.12 adds the 31 October patch, 1.0.0.3460, and was not
tested in play on it. The DLC also added a new way for the game to let go of
a carry, which this mod leaves alone. If your log has a `[release]` line
returning to +0x227A2B8, +0x227B4F8, +0x227C6A8 or +0x227FA68, send it,
because what sets that one off is not known yet.

## Antivirus

The VirusTotal results for each release are on the Nexus page, with links to
the reports. They are not here because this file travels inside one of the
archives it would be reporting on, and quoting a count here changes the
archive it describes.

A scanner may still flag `BountyTeleportation.asi` one day, because the shape
of what it does looks like a trainer to a model: it is a DLL loaded into the
game that writes jumps over four of the game's own functions and hooks four
more. It imports kernel32 and nothing else, so there is no network code and
no window in it, and it reads and writes no registry key and no game file. It
is code signed, and Properties, Digital Signatures shows Seth Walker under
Microsoft's identity-verified chain.

## Licence

MIT. See LICENSE, and THIRD_PARTY_NOTICES.md for MinHook.

Source and the full account of how it was found:
https://github.com/shin2344234/bounty-teleportation
