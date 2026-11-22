# override / level00 — bobby (flag00)

Write-up for level00 of the `override` wargame. Privilege escalation `level00 → flag00`.

- **Target host:** `ssh level00@172.20.10.2 -p 4242` (pw: `level00`)
- **Challenge binary:** `/opt/override/bobby` (`-rwx------ flag00`, cannot be read directly)
- **Service:** systemd `override-bobby.service`, `User=flag00`, `ExecStart=/opt/override/bobby`, `Restart=always`
- **Listening port:** `127.0.0.1:4243` (forking server, one child fork per connection)

---

## 1. Result (TL;DR)

| Item | Value |
|---|---|
| Vulnerability | 72-byte stack buffer overflow + stack canary (behaves NON-PIE — see §1.1 caveat) |
| buffer offset | `72` |
| canary (parent PID 691) | `00c7cad941b43dec` |
| saved RBP | `+8` (offset 80) |
| saved RIP | `+16` (offset 88), original value `0x401483` |
| **win gadget (shell)** | **`0x40137b`** |
| final payload | `b'A'*72 + canary + b'B'*8 + p64(0x40137b)` |
| **flag00 password** | **`lo81wzpwryp6ttti84lxp15rdl8rj5w3`** (`/home/flag00/.pass`) |

On trigger, bobby keeps the socket wired to stdio and `exec`s a shell → flag00 shell over the same socket.

### 1.1. Caveat — declared PIE vs. observed behavior
The subject (42 project spec) specifies PIE for every level. However, during blind testing,
fixed low code addresses (`0x40xxxx`) remained exploitable across service restarts — this
conflicts with the expected behavior of an ASLR-enabled PIE executable. The exact ELF type
could not be independently verified because the target binary was unreadable.

Working hypothesis: for exploitation purposes the binary behaves as (or effectively is)
**non-PIE at base `0x400000`** — whether because PIE was not actually applied, was disabled/
ineffective, or the loader placed it at a fixed base. Every address in this write-up
(`0x401483`, `0x4014e0`, `0x40137b`, …) is used **only because it was empirically stable across
restarts**, not because the declared ELF type was confirmed.

**Our method barely depends on this, though.** We never "knew" or leaked an image base and never
computed an address from one — `0x40137b` was *discovered behaviorally* by `scanwin`, and the
offset/canary were leaked. The reason the attack works at all is **fork inheritance**: ASLR
(PIE base, libc, stack) is randomized once per `execve`; `fork()` clones the address space
verbatim, so within a single parent lifetime every child shares the **same base and the same
canary**. That makes the canary leak and `scanwin` valid **even if the binary is PIE** — PIE
re-randomizes only on a service restart (parent re-exec), not per connection.

So the only thing that is actually PIE-sensitive is **reusing a hardcoded absolute address across
restarts**. We saw the same absolute `0x401483`/`0x4014e0` hold across different parent PIDs
(34680 / 881 / 691) — that cross-restart survival is the real evidence of non-PIE behavior.
If the binary were genuinely PIE, `0x40137b` would simply stop working after a restart, and the
fix would be to **re-run `scanwin` once per parent lifetime** (no base leak needed) — not to
"re-derive constants from a leaked image base".

---

## 2. Thought process (actual order of work)

### (1) Recon
- `/home` has users `flag00..flag10` and `level00..level10`. The goal is `flag00`.
- `/opt/override/{bobby,fsop,wintermute}` = the level00/07/10 challenges, each owned by a flag user with `rwx------`.
- `ss -tlnp` → `4243/4244/4245` listening. Mapped via the (world-readable) systemd units:
  - 4243 = bobby (flag00) ← **level00 target**
  - 4244 = fsop (flag07), 4245 = wintermute (flag10)
- `~/override/` held a large pile of BROP artifacts from previous sessions (M1_canary / M4E / M5A / M5D / RIP*). Since the binary cannot be read, this is a **blind attack**.

### (2) Protocol analysis (direct socket probing)
The server forks per connection and loops:
```
print prompt → read input → print "[BOBBY] Input received." → return → (loop)
```
Measured overflow boundary:
- 72 bytes → ALIVE (re-prompt received, canary intact)
- 80 bytes (canary's 8 bytes overwritten) → prints "Input received", then **dies immediately** (`__stack_chk_fail`)
- **Only the child dies; the parent (PID 691) survives** → the canary is stable across connections → byte-by-byte brute force is possible.

### (3) Re-leaking the canary ★ decisive
All previous-session data was based on **PID 34680/881**. But because of `Restart=always`, the service had **restarted today as PID 691** → the canary was re-randomized → every old canary and ROP chain was void.
- After confirming the current parent, re-leak the canary byte-by-byte with the oracle.
- Oracle: send `A*72 + guessed bytes`; a re-prompt means ALIVE (correct), a socket close means DEAD.
- Result: `offset=72`, `canary=00c7cad941b43dec`.
- Gadget addresses (`0x401483` etc.) were **empirically unchanged across restarts** → reusable (consistent with non-PIE behavior; see §1.1 caveat — the ELF type was not independently verified).

### (4) Finding the win path ★ decisive
- Tried classic BROP (memory dump via the `__libc_csu_init` universal gadget) → scanning 0x401500–0x401590 for the 6-pop gadget **found nothing (`hits=[]`)**.
- Reason: on modern glibc (2.34+), `__libc_csu_init` has been **removed** → that gadget simply does not exist.
- Pivot: **brute-force the saved RIP across the whole `.text` (0x401000–0x402000)**, testing a single question: "did a shell spawn?"
  - For each candidate, overwrite RIP, then send `id;echo ...`; if the reply contains `uid=` → SHELL.
  - Sped up with a 2-pass scheme (fast DEAD filter → shell-test only the survivors).
- **`RIP=0x40137b` → `uid=1012(flag00)`**: hit bobby's built-in win (shell) path.

### (5) Getting the flag
- Got a flag00 shell via the win path → `cat /home/flag00/.pass` →
  `lo81wzpwryp6ttti84lxp15rdl8rj5w3`.

---

## 3. What previous sessions missed (lessons)

1. **The canary was already dead due to a target restart.** They even wrote a `signature` (pid/started) check, yet never acted on it by **re-leaking the canary after it changed**. Every subsequent validation was built on a rotten value.
2. **Clinging to a textbook method that this environment makes impossible.** glibc 2.34+ has no `__libc_csu_init`, yet they kept attempting csu-based BROP → stuck forever at "argument control UNPROVEN".
3. **Skipping the cheapest answer (a full win-function scan).** They poked the RIP with only a few bytes and concluded "unproven". A single step — exhaustively brute-forcing `.text` — would have ended it.

> Takeaway: before committing to a method you believe is "the textbook way", first check ① whether your base data is still valid (target restart), ② whether that method even holds in this environment (glibc / mitigations), and ③ whether a cheaper win condition (win / ret2win) exists.

---

## 4. Scripts (`scripts/`)

| File | Role |
|---|---|
| `sshrun.py` | Uses pexpect to auto-enter the password for `level00@:4242` and runs the shell command from stdin, passed safely as base64. The wrapper for every remote execution. |
| `leak_canary.py` | Runs on the box. Leaks the canary byte-by-byte (ALIVE = re-prompt). Saves the result to `~/override/run/canary_691.json`. |
| `rop.py` | BROP toolkit. `verify` (gadget sanity) / `findg1` (csu 6-pop scan) / `scanwin` (exhaustive RIP brute → shell detection) / `findputs` (puts@plt + pop rdi fallback). Reads `canary_691.json`. |
| `pwn_shell.py` | Runs on the box. Fires the final payload to trigger `0x40137b`, then sends commands to the flag00 shell and reads the response (dumps `.pass`). |

### Reproduction
```bash
# 1) canary_691.json must exist on the box (created by leak_canary.py, offset=72)
#    {"offset":72,"canary":"00c7cad941b43dec"}
# 2) run via the remote-exec wrapper from local:
{ echo "python3 - <<'PYEOF'"; cat scripts/pwn_shell.py; echo "PYEOF"; } \
  | python3 scripts/sshrun.py level00 level00 40
```
> The canary changes whenever the service restarts, so before reproducing you **must re-leak against the current parent** with `leak_canary.py`. `0x40137b` and `offset=72` are binary-invariant, so they can be reused as-is.

---

## 5. Environment notes
- This directory (`~/projects/override/level00/`) is the attacker-side (local) record. Box-side artifacts live in `~level00/override/run/`.
- Next level: level01 = `/opt/override/fsop` (flag07? → port 4244). NB: by binary name / port, level01+ do NOT map 1:1 to the flag numbers.

---

## 6. Script usage order

`sshrun.py` is not a tool you "run" directly — it is the **courier** that ships the other three to the box and runs them.
Heavy work (canary leak, exhaustive scan) must run on the box against `localhost:4243` to be fast and stable,
so everything runs detached (`nohup`) on the box and we poll the result file.

```
[local]  sshrun.py  ──SSH(auto pw, :4242)──▶  [level00 box]  ──TCP :4243──▶  bobby (flag00)
                                                    │
                        leak_canary.py / rop.py / pwn_shell.py run on the box
                        (all share ~/override/run/canary_691.json)

  sshrun.py ─▶ leak_canary.py ─▶ rop.py: verify → findg1 → scanwin ─▶ pwn_shell.py
  (courier)     (get canary)     (sanity) (no csu) (win=0x40137b)      (shell · flag)
                     │                                                      ▲
                     └──────── canary_691.json ─────────────────────────────┘
```

| Step | Command | Output / check |
|---|---|---|
| 0 | `echo '<cmd>' \| python3 sshrun.py level00 level00` | courier for all remote execution |
| 1 | run `leak_canary.py` on the box (detached) | creates `canary_691.json` (`offset=72`, canary) |
| 2a | `python3 rop.py verify` | STOP/POP1/canary sanity (ALIVE/DEAD match) |
| 2b | `python3 rop.py findg1` | scan for the csu 6-pop gadget → **`hits=[]`** (confirms it's absent) |
| 2c | `python3 rop.py scanwin 0x401000 0x402000` (detached) | finds **`win=0x40137b`** ★ |
| 2d | `python3 rop.py findputs` | (fallback) puts@plt + pop rdi search if scanwin fails — not needed here |
| 3 | run `pwn_shell.py` on the box | trigger `0x40137b` → flag00 shell → dump `.pass` |

**The one dependency is `canary_691.json`** (created in step 1, consumed in steps 2 & 3).
If the service restarts the canary changes, so just **start again from step 1**;
`offset=72` and `win=0x40137b` are binary-invariant and reused as-is.

### Reproduce (from local)
```bash
# 1) re-leak the canary (required whenever the parent changed)
B64=$(base64 -w0 scripts/leak_canary.py)
printf 'echo %s | base64 -d > ~/override/run/leak.py\ncd ~/override/run && nohup python3 -u leak.py > leak.out 2>&1 &\n' "$B64" \
  | python3 scripts/sshrun.py level00 level00
echo 'cat ~/override/run/leak.out' | python3 scripts/sshrun.py level00 level00   # poll

# 2) final exploit
{ echo "python3 - <<'PYEOF'"; cat scripts/pwn_shell.py; echo "PYEOF"; } \
  | python3 scripts/sshrun.py level00 level00 40
```

---

## 7. How the win gadget (0x40137b) was found — `rop.py scanwin` in detail

### Two premises
1. **We fully control the saved RIP.** Having leaked the canary, `A*72 + canary + B*8 + p64(X)`
   lets us set the function's return address to **any address X** (the original value is `0x401483`).
2. **bobby keeps the socket as stdio.** Prompts arrive over the socket and our input is read from it,
   so the accepted fd is wired to stdin/stdout (0/1) via dup2. Therefore **any path that execs a shell
   makes that shell's I/O our TCP connection** → we can type commands and read output.

### The idea
Instead of grinding on "we can't read the binary, so dump memory" (BROP),
**treat every address in `.text` as a return-target candidate and ask it one question:**
> "If I jump here, do I eventually land in a shell?"
The only address that answers yes is the win path.

### The decision oracle (per address A)
Send `payload = A*72 + canary + B*8 + p64(A)` → after printing "Input received", the vulnerable
function returns and **jumps to A**. Three observable outcomes over the socket:

| Observation | Meaning |
|---|---|
| **DEAD** | A is mid-instruction / invalid → immediate crash (SIGSEGV) → child dies, only the ACK comes back and the socket closes |
| **ALIVE** | A cleanly returns into the accept/read loop → the MATRIX banner + prompt is **printed again** |
| **HANG** | A neither crashes nor re-prompts and **blocks waiting for more input** → socket stays open, no banner |

A shell (`sh`) waits for a command, so it **looks exactly like HANG**. So for HANG/ALIVE candidates only,
we additionally send a **shell probe `id;echo ZZEND`** and inspect the reply:
- if the reply contains **`uid=`** → `/usr/bin/id` actually ran → **that A is a shell** (WIN).
- a normal loop merely ACKs `id` as ordinary input and re-prompts; it can never emit `uid=`.

`uid=` is a **perfect discriminator**. No normal code path in bobby ever prints `uid=`;
only a successful shell/`id` exec can push those bytes onto the socket.

### 2-pass speedup
- Range `0x401000–0x402000` = 4096 addresses. Shell-probing all of them (1.2s each) ≈ 80 minutes.
- **pass 1**: a short 0.4s window to bucket each as DEAD/ALIVE/HANG. Crashers (the vast majority) are filtered instantly by the socket close.
- **pass 2**: a 1.2s shell probe only on the few survivors (HANG/ALIVE). → cut to a few minutes.

### Safety
A smash kills **only the child** (fork per connection). We **never touch the parent (PID 691)** that
holds the canary, so the canary is never re-randomized during the scan and stays valid to the end.
(Had we crashed the parent, the scan would have been invalidated mid-run.)

### The hit
`0x40137b` → `uid=1012(flag00)`. This is a **deliberately planted win (backdoor) path** inside bobby,
a stub that internally calls something like `system("/bin/sh")` / `execve`.
- **We did not need to know what it calls** — the behavioral oracle (`uid=` appearing) proves it.
- `0x40137b` need not be a function entry point. Because the scan steps byte-by-byte, it hits regardless of alignment.

> This is exactly the point where previous sessions, in `RIP_entry`, poked only a few bytes
> (0x00/0x83/0x84) and stalled at "original RIP unproven" — pushed one step further with an
> **exhaustive brute force + `uid=` discriminator**.
