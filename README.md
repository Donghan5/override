# Override

Write-ups and exploit scripts for the 11 levels of Override (version 5), a reverse engineering and binary exploitation project at 42. The targets are 64-bit Linux programs, and most levels focus on the glibc heap.

> The write-ups contain full solutions, including passwords.

## Levels

| Level | Target | Vulnerability | Technique |
|---|---|---|---|
| [00](level00/walkthrough.md) | bobby | Stack buffer overflow | Stack canary leak, then ROP |
| [01](level01/walkthrough.md) | turner | Stack buffer overflow | ret2libc |
| [02](level02/walkthrough.md) | finn | Stack buffer overflow through `gets` | libc address leak, then ret2libc |
| [03](level03/walkthrough.md) | virek | Heap corruption | tcache poisoning with safe-linking (glibc 2.39) |
| [04](level04/walkthrough.md) | marly | Heap overflow | Overwriting the next object's function pointer |
| [05](level05/walkthrough.md) | angie | Unrestricted write into an object | Direct function pointer overwrite |
| [06](level06/walkthrough.md) | legba | Arbitrary free | Forged chunk, then allocation over a global pointer |
| [07](level07/walkthrough.md) | fsop | Heap overflow in a TCP server | Fake vtable |
| [08](level08/walkthrough.md) | husk | Use-after-free | Reusing the freed chunk to control a function pointer |
| [09](level09/walkthrough.md) | 3jane | Information leak and use-after-free | tcache poisoning |
| [10](level10/walkthrough.md) | wintermute | Heap corruption in a TCP service with no readable binary | Blind tcache poisoning, brute-forcing offsets from crash behaviour |

## Structure

Each `levelXX` directory contains:

- `walkthrough.md`: analysis and explanation of the exploit
- `exploit.py`: exploit script (level 00 has a `scripts/` directory instead)
- `flag`: password obtained at the end of the level

Most scripts use Python with [pwntools](https://github.com/Gallopsled/pwntools) and expect access to the project's virtual machine.
