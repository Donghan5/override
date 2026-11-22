#!/usr/bin/env python3
import sys, base64, pexpect

host, port = "172.20.10.2", "4242"
user, password = sys.argv[1], sys.argv[2]

# command comes from stdin (raw), base64-encoded to avoid any quoting issues
raw = sys.stdin.buffer.read()
b64 = base64.b64encode(raw).decode()
remote = f"echo {b64} | base64 -d | bash"
cmd = f"ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p {port} {user}@{host} \"{remote}\""

timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 60
child = pexpect.spawn(cmd, timeout=timeout, encoding="utf-8")
i = child.expect(["[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
if i == 0:
    child.sendline(password)
    try:
        child.expect(pexpect.EOF)
    except pexpect.TIMEOUT:
        pass
print(child.before)
