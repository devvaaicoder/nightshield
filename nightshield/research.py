"""Offline evidence adapters inspired by YesWeHack's seven-tool guide.
These parse already-collected, authorized evidence. No network, capture or
target enumeration; no binary is executed or loaded into another program.
"""
import collections
import csv
import hashlib
import io
import ipaddress
import json
import pathlib
import re
from urllib.parse import urlsplit
from .importers import read_bytes, MAX_ROWS

def caido_csv(path):
    raw=read_bytes(path)
    try: text=raw.decode("utf-8-sig")
    except UnicodeError:raise ValueError("Caido CSV must be UTF-8.") from None
    reader=csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:raise ValueError("Expected Caido traffic CSV headers.")
    normalize=lambda x:re.sub(r"[^a-z0-9]","",x.lower())
    # Explicit alias support; never guess if export schema has no status column.
    aliases={"status","statuscode","responsestatus","responsestatuscode"}
    keys=[k for k in reader.fieldnames if normalize(k) in aliases]
    if len(keys)!=1:raise ValueError("Expected one status-code column; check export schema.")
    counts=collections.Counter();total=0
    try:
        for row in reader:
            total+=1
            if total>MAX_ROWS:raise ValueError("CSV row limit exceeded.")
            st=(row.get(keys[0]) or "").strip()
            counts["caido.http."+ (st[0]+"xx" if re.fullmatch(r"[1-5][0-9]{2}",st) else "unknown")]+=1
    except csv.Error:raise ValueError("Malformed or oversized CSV row.") from None
    return {"counts":dict(counts),"entries":total,"processed":total,"scope_verified":False,
            "note":"Status-class counts only from existing Caido traffic CSV. No raw requests, responses, paths, tokens or hosts retained; export scope is not independently verified."}

def domain(value):
    if not isinstance(value,str):return None
    value=value.strip().lower().rstrip(".")
    if len(value)>253 or "." not in value:return None
    try:ipaddress.ip_address(value);return None
    except ValueError:pass
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in value.split(".")):return None
    return value

def subfinder_inventory(path,target,fmt):
    scope=domain(urlsplit(target).hostname if target else None)
    if not scope:raise ValueError("Set a domain-based authorized profile target first (exact intended domain, not an IP).")
    unique=set();outside=invalid=duplicate=total=0
    for raw in read_bytes(path).splitlines():
        if not raw.strip():continue
        total+=1
        if total>MAX_ROWS or len(raw)>65536:raise ValueError("Inventory row limit exceeded.")
        try:
            if fmt=="subfinder-jsonl":
                rec=json.loads(raw);host=domain(rec.get("host")) if isinstance(rec,dict) else None
            else:host=domain(raw.decode("ascii"))
        except (ValueError,UnicodeError):host=None
        if not host:invalid+=1;continue
        if host!=scope and not host.endswith("."+scope):outside+=1;continue
        if host in unique:duplicate+=1;continue
        unique.add(host)
    return {"counts":{"subfinder.in_scope_unique":len(unique),"subfinder.out_of_scope":outside,
                      "subfinder.invalid":invalid,"subfinder.duplicate":duplicate},
            "entries":total,"processed":len(unique),"scope_verified":True,
            "scope_sha256":hashlib.sha256(scope.encode()).hexdigest(),
            "note":"Offline prior inventory filtered to the selected exact domain and its subdomains. No DNS query or live discovery; hostnames discarded."}

PROTO={"eth","ip","ipv6","tcp","udp","dns","tls","http","http2","http3","quic","arp","icmp","icmpv6","websocket"}
def wireshark_json(path):
    try:data=json.loads(read_bytes(path))
    except (ValueError,UnicodeError,RecursionError):raise ValueError("Invalid Wireshark JSON.") from None
    if not isinstance(data,list) or len(data)>MAX_ROWS:raise ValueError("Expected bounded Wireshark packet JSON array.")
    counts=collections.Counter();processed=0
    for pkt in data:
        if not isinstance(pkt,dict):continue
        src=pkt.get("_source")
        layers=src.get("layers") if isinstance(src,dict) else None
        if not isinstance(layers,dict):continue
        found=set(layers)&PROTO
        for proto in found:counts["wireshark.protocol."+proto]+=1
        if not found:counts["wireshark.protocol.other"]+=1
        processed+=1
    if data and not processed:raise ValueError("No supported Wireshark packet layer objects.")
    return {"counts":dict(counts),"entries":len(data),"processed":processed,"scope_verified":False,
            "note":"Offline protocol presence counts only (one count per protocol per packet). No payload, capture, address, credential, or other packet fields retained."}

def artifact(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError("Select a regular local artifact.")
    h=hashlib.sha256();total=0;prefix=b""
    with open(p,"rb") as f:
        for data in iter(lambda:f.read(1024*1024),b""):
            if not total:prefix=data[:8]
            total+=len(data)
            if total>128*1024*1024:raise ValueError("Artifact exceeds 128 MiB.")
            h.update(data)
    kind="unknown"
    if prefix.startswith(b"\x7fELF"):kind="ELF signature"
    elif prefix.startswith(b"MZ"):kind="PE-family signature"
    elif prefix[:4] in (b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xce"):kind="Mach-O signature"
    elif prefix.startswith(b"PK\x03\x04"):kind="ZIP signature"
    return {"kind":"artifact","format_signature":kind,"bytes":total,"sha256":h.hexdigest(),
            "note":"File-type hint and checksum only. No execution, disassembly, decompilation, extraction or upload."}
