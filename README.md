# rove-kernel 🪲

the **kernel-driver side** of a Windows Roblox executor i've been building. this
is the part that actually gets code running past the anti-cheat.

the trick (short version):
- map a tiny driver into the kernel (BYOVD / kdmapper style)
- from the kernel, do a **read-only scan** of the game's lua globals table to find
  the real engine function pointers (no disassembly, no touching protected code)
- hook one global function's pointer so it jumps into a **code cave** inside a
  module the anti-cheat doesn't integrity-check
- that cave runs on a real script thread with a valid lua state → we can call the
  engine's own `print` (and more)

it's a pure **data write**, so the anti-cheat's code-integrity checks never trip.
that's what landed the first `print` in the Roblox log 🎉

## files (`src/`)

the drivers are numbered by how the idea evolved:

- `rove_krn_vmfind.cpp` — the main one: the gt-scan + wait-hook cave that works
- `rove_krn_dump.cpp` — dumps the live (decrypted) game image for RE
- `rove_krn_v5_kapc.cpp` → `v11_kernelhook.cpp` — the earlier attempts, each
  learning why the last one got caught
- `rove_krn_cave.cpp`, `rove_krn_kill.cpp` — cave-exec + a kernel process kill
- `rove_stomp.cpp`, `rove_mmap.cpp`, `rove_inject.cpp`, `rove_win_min.cpp` — the
  usermode experiments from before i went kernel
- `win_exec_snapshot.hpp` — engine offset notes for the build i targeted

## heads up

- offsets are specific to one Roblox build, so they go stale fast
- you need a driver mapper (kdmapper etc.) — not included, grab it yourself
- for **research / learning on stuff you own**. don't be a jerk.

## license

MIT — don't blame me if it breaks 🙏
