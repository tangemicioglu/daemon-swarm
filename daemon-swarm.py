#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# MIT License
#
# Copyright (c) 2026 Tan Gemicioglu
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
"""Daemon Swarm 1.15 | A local, read-only, live process map.

Run with Python 3.9+ on Windows, Linux or macOS. No packages required.
    Windows: py daemon-swarm.py
    macOS / Linux: python3 daemon-swarm.py
    With uv: uv run --no-project daemon-swarm.py
The browser opens automatically. Background tabs keep the server running.
Closing the last viewer normally stops the server after five seconds.
Press Ctrl+C to stop it manually if the browser exits without notifying it.
Use --no-browser for a manual URL. Keep the printed session URL private.

Distribution: share this file intact. No installer, pip packages, build
step or hosted service needed. Use a recent Chrome, Edge, Safari or Firefox.
Press ? for controls. The page uses a random port on IPv4 loopback only.
No telemetry, command line arguments of monitored programs, or saved logs.
Sampling is best effort at available permissions. Some system processes are
restricted. Parent relationships are inferred from snapshots, not IPC.
Colors distinguish process families. Fine gray links show shared parentage.
Dot area above a fixed minimum is proportional to resident memory.
Hollow dots have unknown memory. CPU is relative to one core.
Local TCP history is held in memory for at most 30 minutes. Only visible
established connections between two different local processes are paired.
Sampling can miss short connections. No payloads are read.
Linux uses procfs and local socket diagnostics, plus X11/XScreenSaver
where available. Wayland support depends on the compositor. macOS uses
libproc, sysctl, Quartz and AppKit. If socket counters are restricted,
one streaming nettop process can supply them. No pip install or sudo required.
Use --check on Linux or macOS to test local channels, TCP and the desktop.
On Linux and macOS, traffic arrows use receive-counter changes between
samples. Both endpoints must be identifiable and local.
On 64-bit Windows a separate helper samples pipes and named sections in
your session and attempts real-time ALPC and local network event matching.
Run from a standard terminal. Add --admin for a UAC prompt for the helper
only. Declining falls back to normal rights. No debug privilege is enabled.
Process tree shows lineage. Channels shows available connections and
window owners. Traffic shows matched transfers and foreground input estimates.
All retains the combined view. Windows desktop activity uses only foreground
ownership and input timestamps. No window titles or input contents are saved.
Use the layer names to toggle links. Clustering adjusts the attraction
between communicating processes without changing the memory scale.
Dense traffic uses thinner lines. Expand past shows individual historical PIDs.
Display refresh defaults to 5 seconds. Select 1, 3, 5 or 10 seconds in the toolbar.
Live combines current snapshots with the last five seconds of events (ten at 10s refresh).
Traffic coverage is partial and depends on the operating system. Object links
show possible channels, not traffic. See Coverage for actual access.
"""
import argparse
import ctypes as C
import http.server
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

# Every reader yields pid, parent pid, executable name, creation stamp,
# cumulative CPU seconds, resident bytes. Unknown fields stay unknown.
def windows_reader():
    from ctypes import wintypes as W
    D, S, H = W.DWORD, C.c_size_t, W.HANDLE
    U = C.c_ulonglong
    kernel = C.WinDLL("kernel32", use_last_error=True)

    class Entry(C.Structure):
        _fields_ = [("size", D), ("refs", D), ("pid", D), ("heap", S),
                    ("module", D), ("threads", D), ("parent", D),
                    ("priority", W.LONG), ("flags", D), ("name", W.WCHAR * 260)]

    class Counters(C.Structure):
        _fields_ = [("size", D), ("faults", D), ("peak", S), ("rss", S),
                    ("other", S * 6)]

    def fn(name, result, *args):
        f = getattr(kernel, name)
        f.restype, f.argtypes = result, list(args)
        return f

    snapshot = fn("CreateToolhelp32Snapshot", H, D, D)
    first = fn("Process32FirstW", W.BOOL, H, C.POINTER(Entry))
    advance = fn("Process32NextW", W.BOOL, H, C.POINTER(Entry))
    openproc = fn("OpenProcess", H, D, W.BOOL, D)
    close = fn("CloseHandle", W.BOOL, H)
    times = fn("GetProcessTimes", W.BOOL, H, *([C.POINTER(U)] * 4))
    memory = fn("K32GetProcessMemoryInfo", W.BOOL, H, C.POINTER(Counters), D)

    def read():
        snap = snapshot(2, 0)  # TH32CS_SNAPPROCESS
        if snap == H(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            row = Entry()
            row.size = C.sizeof(row)
            if not first(snap, C.byref(row)):
                raise C.WinError(C.get_last_error())
            while True:
                if row.pid:  # omit the idle pseudo-process
                    start = cpu = rss = None
                    handle = openproc(0x1000, False, row.pid)  # limited query
                    if handle:
                        try:
                            a, b, k, u = U(), U(), U(), U()
                            if times(handle, a, b, k, u):
                                start, cpu = a.value, (k.value + u.value) / 1e7
                            mem = Counters()
                            mem.size = C.sizeof(mem)
                            if memory(handle, mem, mem.size):
                                rss = mem.rss
                        finally:
                            close(handle)
                    yield row.pid, row.parent, row.name, start, cpu, rss
                if not advance(snap, C.byref(row)):
                    break
        finally:
            close(snap)
    return read


def linux_row(raw, hz, page):
    lhs, _, tail = raw.rpartition(")")
    pid, _, name = lhs.partition("(")
    f = tail.split()
    return (int(pid), int(f[1]), name, int(f[19]),
            (int(f[11]) + int(f[12])) / hz, max(0, int(f[21])) * page)


def linux_reader():
    hz, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    for item in Path("/proc").iterdir():
        if item.name.isdecimal():
            try:
                yield linux_row((item / "stat").read_text(errors="replace"), hz, page)
            except (OSError, ValueError, IndexError):
                continue  # already exited or hidden


def mac_sysctl(name,limit=32*1024*1024):
    # sysctl tables can grow between sizing and reading. Never parse a
    # truncated snapshot or allocate an unbounded buffer.
    call=mac_api()[3]
    size=C.c_size_t()
    for _ in range(2):
        if call(name,None,C.byref(size),None,0) or not 0<size.value<=limit:
            raise OSError("No macOS system data")
        buf=C.create_string_buffer(size.value)
        if not call(name,buf,C.byref(size),None,0) and 0<size.value<=len(buf):
            return buf[:size.value]
    raise OSError("Incomplete macOS system data")


def mac_process(pid,info,buf,hz):
    # LP64 proc_taskallinfo starts with a 136-byte proc_bsdinfo.
    # Protected processes can still expose basic identity without task data.
    n=info(pid,2,0,buf,232)
    if n!=232:
        n=info(pid,3,0,buf,136)
        if n!=136:
            if info(pid,13,0,buf,64)!=64:return None
            found,parent=struct.unpack_from("=II",buf)
            if found!=pid:return None
            return pid,parent,os.fsdecode(buf[16:32].split(b"\0",1)[0]),None,None,None
    found,parent=struct.unpack_from("=II",buf,12)
    if found!=pid:return None
    name=buf[64:96].split(b"\0",1)[0] or buf[48:64].split(b"\0",1)[0]
    secs,usecs=struct.unpack_from("=QQ",buf,120)
    rss=cpu=None
    if n==232:
        rss,user,system=struct.unpack_from("=QQQ",buf,144)
        if hz:cpu=(user+system)/hz
    return pid,parent,os.fsdecode(name),secs*1000000+usecs,cpu,rss


def mac_reader():
    listing,info,_,_=mac_api()
    hz=mac_frequency()
    capacity=2048
    while capacity<=131072:
        ids=(C.c_int*capacity)()
        used=listing(1,0,ids,C.sizeof(ids))
        if used<=0 or used%4:raise OSError("Cannot enumerate macOS processes")
        if used<C.sizeof(ids):break
        capacity*=2
    else:raise OSError("macOS process list too large")
    buf=C.create_string_buffer(232)
    for pid in ids[:used//4]:
        if pid>0:
            row=mac_process(pid,info,buf,hz)
            if row:yield row


def system_reader():
    if sys.platform == "win32":
        return windows_reader()
    if sys.platform.startswith("linux"):
        return linux_reader
    if sys.platform == "darwin":
        return mac_reader
    raise SystemExit("Supported platforms are Windows, Linux and macOS.")


class Sampler:
    def __init__(self, reader):
        self.reader = reader
        self.last = {}
        self.when = None
        self.cache = None
        self.lock = threading.Lock()

    def sample(self, parsed=False):
        with self.lock:
            now = time.monotonic()
            if self.when is not None and now - self.when < .9:
                return self.rows if parsed else self.cache
            rows = list(self.reader())
            if not rows:
                raise RuntimeError("No processes visible")
            born = {pid: start for pid, _, _, start, _, _ in rows}
            state, out = {}, []
            for pid, parent, name, start, cpu, rss in rows:
                if (parent == pid or parent not in born or
                    (start is not None and born[parent] is not None and born[parent] > start)):
                    parent = None
                name = "".join(c if c.isprintable() else " " for c in name)[:260] or "Unknown"
                key = f"{pid}.{start}" if start is not None else f"{pid}.{name}"
                old = self.last.get(key)
                usage = None
                if cpu is not None and old is not None and cpu >= old:
                    usage = round(100 * (cpu - old) / (now - self.when), 1)
                state[key] = cpu
                out.append([key, pid, parent, name, usage, rss])
            self.rows = out
            self.cache = json.dumps(out, separators=(",", ":")).encode("ascii")
            self.last, self.when = state, now
            return self.rows if parsed else self.cache


# Local connection metadata only. Read established TCP endpoints and match both
# directions. Never store an address or a port in the history sent to the UI.
import socket
import struct
from collections import deque


def address(raw):
    if len(raw) == 16 and raw[:12] == b"\0"*10 + b"\xff\xff":
        return raw[-4:]
    return raw


def win_tcp(_pids):
    api = C.WinDLL("iphlpapi").GetExtendedTcpTable
    api.argtypes = (C.c_void_p, C.POINTER(C.c_uint32), C.c_int,
                    C.c_uint32, C.c_int, C.c_uint32)
    api.restype = C.c_uint32
    for af, fmt in ((socket.AF_INET, "<I4s4s4s4sI"), (socket.AF_INET6, "<16s4x4s16s4x4sII")):
        size = C.c_uint32(16384)
        for _ in range(5):
            buf = C.create_string_buffer(size.value)
            rc = api(buf, C.byref(size), 0, af, 4, 0)  # TCP_TABLE_OWNER_PID_CONNECTIONS
            if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
        if rc in (50, 87) and af == socket.AF_INET6:
            continue
        if rc:
            raise OSError(rc, "TCP table unavailable")
        for i in range(struct.unpack_from("<I", buf)[0]):
            row = struct.unpack_from(fmt, buf, 4 + i*struct.calcsize(fmt))
            if af == socket.AF_INET:
                state, a, ap, b, bp, pid = row
            else:
                a, ap, b, bp, state, pid = row
            if state == 5 and pid:
                yield (address(a), ap[:2]), (address(b), bp[:2]), pid


def proc_ep(value):
    host, port = value.split(":")
    raw = b"".join(int(host[i:i+8], 16).to_bytes(4, sys.byteorder)
                   for i in range(0, len(host), 8))
    return address(raw), int(port, 16)


def linux_tcp(pids,with_inode=False):
    table = {}
    for filename in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(filename) as f:
                for line in f:
                    row = line.split()
                    if len(row) > 9 and row[3] == "01" and row[9] != "0":
                        table[proc_ep(row[1]), proc_ep(row[2])] = "socket:[" + row[9] + "]"
        except FileNotFoundError:
            if filename.endswith("6"):
                continue
            raise
    targets = {inode: endpoints for endpoints, inode in table.items() if endpoints[::-1] in table}
    if not targets:
        return
    for pid in pids:
        try:
            with os.scandir("/proc/%d/fd" % pid) as files:
                for entry in files:
                    try:
                        identity = os.readlink(entry.path)
                        pair = targets.get(identity)
                    except OSError:
                        continue
                    if pair:
                        yield (pair[0],pair[1],pid,int(identity[8:-1])) if with_inode else (pair[0],pair[1],pid)
        except OSError:
            continue


def mac_socket(buf):
    # Darwin socket_fdinfo. Only process descriptors establish ownership.
    # TCP must be established and UDP must have a concrete peer.
    if len(buf)<344:return None
    proto,family=struct.unpack_from("=ii",buf,180)
    kind=struct.unpack_from("=i",buf,256)[0]
    if family not in (2,30):return None
    if proto==6 and kind==2:
        if len(buf)<348 or struct.unpack_from("=i",buf,344)[0]!=4:return None
        label="tcpio"
    elif proto==17 and kind==1:label="udp"
    else:return None
    remote,local,generation=struct.unpack_from("=IIQ",buf,264)
    if not 0<local<=65535 or not 0<remote<=65535:return None
    version=buf[288]
    if version not in (1,2):return None
    width=4 if version==1 else 16
    a=address(buf[328-width:328])
    b=address(buf[312-width:312])
    if not any(a) or not any(b):return None
    return label,(a,socket.ntohs(local)),(b,socket.ntohs(remote)),generation


def mac_sockets(owners):
    _,fields,detail,_=mac_api()
    listing=C.create_string_buffer(4096*8)
    buf=C.create_string_buffer(2048)
    seen=False
    result=set()
    for p in owners:
        if p==os.getpid():continue
        used=fields(p,1,0,listing,len(listing))
        if used<=0 or used>len(listing) or used%8:continue
        seen=True
        for fd,typ in struct.iter_unpack("=iI",listing[:used]):
            if typ!=2:continue
            n=detail(p,fd,3,buf,len(buf))
            if 344<=n<=len(buf):
                row=mac_socket(buf[:min(n,348)])
                if row:result.add((*row[:3],p,row[3]))
    if not seen:raise OSError("No readable macOS descriptors")
    return result


def local_pairs(rows, owners, monitor):
    ends = {}
    for a, b, pid in rows:
        ends.setdefault((a, b), set()).add(pid)
    pairs = set()
    for (a, b), left in ends.items():
        if a >= b or len(left) != 1:
            continue
        right = ends.get((b, a))
        if not right or len(right) != 1:
            continue
        p, q = next(iter(left)), next(iter(right))
        if p == q or monitor in (p, q) or p not in owners or q not in owners:
            continue
        pairs.add((tuple(sorted((owners[p], owners[q]))), a, b))
    return pairs


class LocalHistory:
    # One record per observed connection interval, including connections already
    # open at startup. Keep active endpoints only for snapshot deduplication.
    def __init__(self):
        self.lock = threading.Lock()
        self.previous = {}
        self.records = deque()
        self.since = None
        self.last = None
        self.lost = None
        self.error = False

    def update(self, now, pairs):
        with self.lock:
            if self.since is None:
                self.since = now
            self.error = False
            prior = self.previous if self.last is not None and now-self.last <= 4 else {}
            live = {}
            for connection in pairs:
                record = prior.get(connection)
                if record is None:
                    record = [connection[0], now, now]
                    self.records.append(record)
                record[2] = now
                live[connection] = record
            self.last, self.previous = now, live
            if len(self.records) > 20000 or (self.records and self.records[0][1] < now-1800):
                self.records = deque(r for r in self.records if r[2] >= now-1800)
            if len(self.records) > 20000:
                self.records = deque(sorted(self.records, key=lambda r:r[2])[-20000:])
                self.lost = now
                kept = {id(r) for r in self.records}
                self.previous = {k:r for k,r in live.items() if id(r) in kept}

    def report(self, seconds):
        with self.lock:
            now = time.monotonic()
            cutoff = now-seconds
            edges = {}
            people = {}
            stale = self.error or self.last is None or now-self.last > 5
            open_ids = set() if stale else {id(r) for r in self.previous.values()}
            for record in self.records:
                (a,b), start, end = record
                if end < cutoff or (seconds in (5,10) and id(record) not in open_ids):
                    continue
                people[a[0]], people[b[0]] = a, b
                stats = edges.setdefault((a[0],b[0]), [0,0,0,0])
                stats[0] += 1
                stats[1] += max(0, end-max(start,cutoff))
                stats[2] += int(id(record) in open_ids)
                stats[3] = max(stats[3],end)
            return dict(people=list(people.values()),
                        edges=[[a,b,count,round(span,1),live,int(now-seen)]
                               for (a,b),(count,span,live,seen) in edges.items()],
                        span=int(min(seconds,now-self.since)) if self.since is not None else 0,
                        state="unavailable" if self.error else "starting" if self.last is None
                              else "stale" if stale else "live",
                        limited=self.lost is not None and self.lost>=cutoff)

    def collect(self, sampler, done):
        reader = win_tcp if sys.platform=="win32" else linux_tcp
        while not done.is_set():
            began = time.monotonic()
            try:
                rows = sampler.sample(parsed=True)
                owners = {p:(key,p,name) for key,p,_,name,_,_ in rows}
                pairs = local_pairs(reader(owners), owners, os.getpid())
                self.update(time.monotonic(), pairs)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, struct.error, AttributeError):
                with self.lock:
                    self.error = True
            done.wait(max(.25, (5 if self.error else 2)-(time.monotonic()-began)))



class NamedObjects:
    """Windows snapshot metadata. No memory clone, stack, file content or IPC reads."""
    def __init__(self):
        K = C.WinDLL("kernel32", use_last_error=True)
        P, I, S = C.c_void_p, C.c_uint32, C.c_uint16
        class Entry(C.Structure):
            _fields_ = [("handle",P), ("flags",I), ("kind",I), ("info",I*10),
                        ("tlen",S), ("typ",P), ("nlen",S), ("name",P),
                        ("extra",C.c_uint64*6)]
        self.Entry = Entry
        def fn(name,result,*args):
            f = getattr(K, name)
            f.restype, f.argtypes = result, args
            return f
        self.capture = fn("PssCaptureSnapshot",I,P,I,I,C.POINTER(P))
        self.walk = fn("PssWalkSnapshot",I,P,I,P,P,I)
        self.release = fn("PssFreeSnapshot",I,P,P)
        self.create = fn("PssWalkMarkerCreate",I,P,C.POINTER(P))
        self.delete = fn("PssWalkMarkerFree",I,P)
        self.open = fn("OpenProcess",P,I,I,I)
        self.close = fn("CloseHandle",I,P)
        self.own = fn("GetCurrentProcess",P)()
        self.times = fn("GetProcessTimes",I,P,P,P,P,P)
        self.ref = fn("DuplicateHandle",I,P,P,P,C.POINTER(P),I,I,I)
        self.ft = fn("GetFileType",I,P)
        self.wait = fn("WaitForSingleObject",I,P,I)
        self.client = fn("GetNamedPipeClientProcessId",I,P,C.POINTER(I))
        self.server = fn("GetNamedPipeServerProcessId",I,P,C.POINTER(I))
        self.session = fn("ProcessIdToSessionId",I,I,C.POINTER(I))
        self.pending = queue.Queue(1)
        self.ready = threading.Event()
        self.ready.set()
        threading.Thread(target=self.pipe_worker,daemon=True).start()

    def pipe_worker(self):
        # A synchronous read can start between the readiness check and query.
        # Bound that race to one outstanding reference and skip further work.
        while True:
            ref,pid,result=self.pending.get()
            try:
                a,b=C.c_uint32(),C.c_uint32()
                peer=None
                if self.client(ref,C.byref(a)) and self.server(ref,C.byref(b)):
                    if a.value!=b.value and pid in (a.value,b.value):
                        peer=("pipe",b.value if pid==a.value else a.value)
                    elif a.value!=b.value and a.value and b.value:
                        # A third holder may have inherited either endpoint.
                        peer=("holder",(a.value,b.value))
                    elif a.value==b.value and a.value!=pid:
                        peer=("inherited",a.value)
                else:
                    peer=False
            except OSError:
                peer=False
            finally:
                self.close(ref)
                self.ready.set()
            result.put(peer)

    def session_id(self,pid):
        value=C.c_uint32()
        return value.value if self.session(pid,C.byref(value)) else None

    def pipe(self,handle,value,pid):
        # Non-inheritable SYNCHRONIZE only. No read or write rights.
        ref=C.c_void_p()
        if not self.ref(handle,value,self.own,C.byref(ref),0x100000,False,0):
            return False
        try:
            if self.ft(ref)!=3:
                return None
            if self.wait(ref,0)!=0 or not self.ready.is_set():
                return False
            result=queue.Queue(1)
            self.ready.clear()
            self.pending.put((ref,pid,result))
            ref=None
            try:
                return result.get(timeout=.04)
            except queue.Empty:
                return False
        finally:
            if ref: self.close(ref)

    def read(self,pid,stamp):
        handle = self.open(0x440,0,pid)
        if not handle:
            return C.get_last_error() or 5, set()
        snap,mark = C.c_void_p(),C.c_void_p()
        out=set()
        try:
            times=(C.c_uint64*4)()
            if stamp and (not self.times(handle,*(C.byref(times,k*8) for k in range(4))) or times[0]!=stamp):
                return 1168,set()
            err=self.capture(handle,0x0c,0,C.byref(snap))
            if err: return err,set()
            err=self.create(None,C.byref(mark))
            if err: return err,set()
            item=self.Entry()
            count=0
            partial=False
            while True:
                err=self.walk(snap,2,mark,C.byref(item),C.sizeof(item))
                if err: return ((299 if partial else 0) if err==259 else err),out
                if item.typ and item.tlen and C.wstring_at(item.typ,item.tlen//2).rstrip("\0")=="File":
                    count+=1
                    if count>2048:
                        partial=True
                        continue
                    peer=self.pipe(handle,item.handle,pid)
                    if peer is False: partial=True
                    elif peer: out.add(peer)
                    continue
                if not (item.flags & 2 and item.name and item.nlen): continue
                name=C.wstring_at(item.name,item.nlen//2).rstrip("\0")
                if not name: continue
                if item.kind==5 or (item.typ and item.tlen and C.wstring_at(item.typ,item.tlen//2).rstrip("\0")=="Section"):
                    out.add(("section",name))
        finally:
            if mark: self.delete(mark)
            if snap: self.release(self.own,snap)
            self.close(handle)




import uuid
from collections import Counter, defaultdict, OrderedDict

ALPC = uuid.UUID("45d8cccd-539f-4b72-a8b7-5c683142609a").bytes_le
TCP = uuid.UUID("9a280ac0-c8e0-11d1-84e2-00c04fb998a2").bytes_le
UDP = uuid.UUID("bf3a50c5-a9c9-4988-a005-2df0b7c80f80").bytes_le


class Correlation:
    """Attribute only matched local send/receive events. No message contents."""
    def __init__(self, exclude):
        self.exclude = exclude
        self.pending = OrderedDict()
        self.counts = Counter()
        self.volume = Counter()
        self.guard = threading.Lock()
        self.skips = 0
        self.seen = Counter()
        self.matched = Counter()

    def observe(self, provider, opcode, version, pid, tick, data):
        if provider == ALPC:
            if opcode not in (33,34) or len(data)<4:
                return
            mid = struct.unpack_from("<I",data)[0]
            if not mid:
                return
            key,send,size = ("alpc",mid),opcode==33,0
        elif provider in (TCP,UDP):
            if version!=2 or opcode not in (10,11,26,27):
                return
            end = 20 if opcode<20 else 44
            if len(data)<end:
                return
            pid,size = struct.unpack_from("<II",data)
            if not size:
                return
            # Match a complete directional tuple and equal transfer sizes.
            # Merged or split sends may be missed. No unmatched event is graphed.
            key,send = ("tcpio" if provider==TCP else "udp",data[8:end],size),opcode in (10,26)
        else:
            return
        if not pid or pid in self.exclude or pid==0xffffffff:
            return
        with self.guard:
            self.seen[key[0]]+=1
            old = self.pending.get(key)
            if old and abs(tick-old[0][1])>20000000:
                del self.pending[key]
                old=None
            if old and old[0][2]!=send:
                other,ot,_ = old.popleft()
                if not old:
                    del self.pending[key]
                a,b = (pid,other) if send else (other,pid)
                if a!=b and abs(tick-ot)<=20000000:
                    group=(key[0],a,b)
                    if len(self.counts)<6000 or group in self.counts:
                        self.counts[group]+=1
                        self.volume[group]+=size
                        self.matched[key[0]]+=1
                    else:
                        self.skips+=1
            else:
                if not old:
                    old=self.pending[key]=deque(maxlen=16)
                if len(old)==16:
                    self.skips+=1
                old.append((pid,tick,send))
                self.pending.move_to_end(key)
                if len(self.pending)>32768:
                    self.pending.popitem(last=False)
                    self.skips+=1

    def totals(self):
        with self.guard:
            return {k:[self.seen[k],self.matched[k]] for k in ("alpc","tcpio","udp")}

    def drain(self):
        with self.guard:
            counts,volume=self.counts,self.volume
            self.counts,self.volume=Counter(),Counter()
            # Bounded, short-lived endpoint metadata only.
            now=int((time.time()+11644473600)*10000000)
            while self.pending and next(iter(self.pending.values()))[-1][1]<now-30000000:
                self.pending.popitem(last=False)
        return [[*key,num,volume[key]] for key,num in counts.items()]


class EventTrace:
    """Windows x64/ARM64 event-record ABI, verified against the Windows SDK.
    A private, uniquely named real-time system logger. No ETL file is written.
    """
    def __init__(self, flags, matcher):
        self.state="starting"
        self.lost=0
        self.matcher=matcher
        self.flags=flags
        self.session=None
        self.stream=None
        self.name="DaemonSwarm-"+uuid.uuid4().hex
        self.props=C.create_string_buffer(120+2048)
        self.log=C.create_string_buffer(448)
        self.label=C.create_unicode_buffer(self.name)
        self.traceid=C.c_uint64()
        A=C.WinDLL("advapi32",use_last_error=True)
        P,D,U,S=C.c_void_p,C.c_uint32,C.c_uint64,C.c_wchar_p
        def api(name,ret,*args):
            f=getattr(A,name)
            f.restype,f.argtypes=ret,args
            return f
        self.start=api("StartTraceW",D,P,S,P)
        self.control=api("ControlTraceW",D,U,S,P,D)
        self.open=api("OpenTraceW",U,P)
        self.consume=api("ProcessTrace",D,P,D,P,P)
        self.close=api("CloseTrace",D,U)
        self.cb=C.WINFUNCTYPE(None,P)(self.receive)

    def receive(self, p):
        try:
            # EVENT_HEADER PID, time, provider GUID, descriptor version/opcode.
            code=C.c_ubyte.from_address(p+45).value
            if code not in (10,11,26,27,33,34):
                return
            provider=C.string_at(p+24,16)
            if provider not in (TCP,UDP,ALPC):
                return
            need=4 if provider==ALPC else 20 if code<20 else 44
            length=C.c_uint16.from_address(p+86).value
            if length<need:
                return
            body=C.c_void_p.from_address(p+96).value
            if body:
                self.matcher.observe(provider,code,C.c_ubyte.from_address(p+42).value,
                                     C.c_uint32.from_address(p+12).value,
                                     C.c_uint64.from_address(p+16).value,C.string_at(body,need))
        except Exception:
            self.matcher.skips+=1

    def begin(self):
        if C.sizeof(C.c_void_p)!=8:
            self.state="64-bit Python required"
            return
        struct.pack_into("<I",self.props,0,C.sizeof(self.props))
        self.props[24:40]=uuid.uuid4().bytes_le
        # Clock QPC (ProcessTrace converts it to FILETIME), WNODE_FLAG_TRACED_GUID,
        # 64 KiB buffers, system logger + real time only, flush every second.
        struct.pack_into("<9I",self.props,40,1,0x20000,64,0,0,0,0x02000100,1,self.flags)
        struct.pack_into("<I",self.props,116,120)
        handle=C.c_uint64()
        rc=self.start(C.byref(handle),self.name,self.props)
        if rc:
            self.state="access denied" if rc==5 else "start error "+str(rc)
            return
        self.session=handle.value
        struct.pack_into("<Q",self.log,8,C.addressof(self.label))
        struct.pack_into("<I",self.log,28,0x10000100)
        struct.pack_into("<Q",self.log,424,C.cast(self.cb,C.c_void_p).value)
        trace=self.open(self.log)
        if trace==0xffffffffffffffff:
            self.state="consumer error "+str(C.get_last_error())
            self.stop()
            return
        self.traceid.value=trace
        self.stream=trace
        self.state="listening"
        def reader():
            rc=self.consume(C.byref(self.traceid),1,None,None)
            self.state="ended "+str(rc)
        self.worker=threading.Thread(target=reader,daemon=True)
        self.worker.start()

    def stats(self):
        if self.session is not None:
            if not self.control(self.session,None,self.props,0):
                self.lost=struct.unpack_from("<I",self.props,88)[0]+struct.unpack_from("<I",self.props,100)[0]
        return self.state,self.lost

    def stop(self):
        if self.session is not None:
            self.control(self.session,None,self.props,1)
            self.session=None
        if self.stream is not None:
            self.close(self.stream)
            self.stream=None
            if hasattr(self,'worker'):
                self.worker.join(3)



import hmac
import hashlib
import queue


def elevated():
    return bool(C.WinDLL("shell32").IsUserAnAdmin())


def paced(items, span=0, wait=time.sleep):
    """Spread one sweep across small batches. Publish only a completed sweep."""
    start=time.monotonic()
    total=len(items)
    step=max(1,(total+31)//32)
    for i,item in enumerate(items):
        if span and i and i%step==0:
            delay=start+span*i/total-time.monotonic()
            if delay>0 and wait(delay):
                raise InterruptedError('Scan cancelled')
        yield item


def ancestor(parent, child, parents):
    seen=set()
    while child in parents and child not in seen:
        seen.add(child)
        child=parents[child]
        if child==parent:return True
    return False


def object_scan(api, rows, exclude, salt, span=0):
    session = api.session_id(os.getpid())
    if session is None:
        raise OSError("session unknown")
    rows=list(rows)
    stamp = {p:t for p,_,_,t,_,_ in rows if p not in exclude and api.session_id(p)==session}
    sections = defaultdict(set)
    status, links = {}, set()
    parents={p:q for p,q,*_ in rows if stamp.get(q) and stamp.get(p) and stamp[q]<=stamp[p] and p!=q}
    for p,t in paced(stamp.items(),span):
        if not t:
            status[p]=[None,5]
            continue
        err, items = api.read(p,t)
        status[p]=[t,err]
        for kind,value in items:
            if kind=="section":
                alias = hashlib.blake2s(value.encode("utf-16le","surrogatepass"),key=salt,digest_size=8).hexdigest()
                sections[alias].add(p)
            elif kind=="holder":
                # Client/server IDs describe openers, not data direction. Only
                # infer a peer if exactly one opener is in this holder's lineage.
                a,b=value
                if stamp.get(a) and stamp.get(b):
                    left,right=ancestor(a,p,parents),ancestor(b,p,parents)
                    if left!=right:
                        q=b if left else a
                        links.add(("inherited",min(p,q),max(p,q)))
            elif stamp.get(value) and value!=p:
                if kind=="inherited" and stamp[value]>t:
                    continue
                links.add((kind,min(p,value),max(p,value)))
        if not span:time.sleep(.009)
    for alias,holders in sections.items():
        if len(holders)>1:
            links.update(("section",p,alias) for p in holders)
    return dict(status=status,links=sorted(links)[:10000],limited=len(links)>10000)


def snapshot_worker(exclude, output):
    try:
        api=NamedObjects()
        reader=windows_reader()
        salt=secrets.token_bytes(16)
        # Bootstrap immediately, then space PSS snapshots over the cycle.
        output.put(object_scan(api,reader(),exclude,salt))
        while True:
            start=time.monotonic()
            time.sleep(6)
            output.put(object_scan(api,reader(),exclude,salt,span=13))
            time.sleep(max(0,20-(time.monotonic()-start)))
    except Exception:
        output.put(dict(error="snapshot unavailable"))


def proof(ticket,label):
    return hmac.digest(ticket,label,"sha256")


def collector(port,secret,ui):
    # This process has no web server and accepts no requests or target IDs.
    ticket=bytes.fromhex(secret)
    if len(ticket)!=32 or not 1024<=port<=65535 or ui<=0:
        return
    with socket.create_connection(("127.0.0.1",port),timeout=5) as link:
        nonce=secrets.token_bytes(32)
        link.sendall(nonce+proof(ticket,b"helper"+nonce))
        with link.makefile("rb") as response:
            if not hmac.compare_digest(response.read(32),proof(ticket,b"viewer"+nonce)):
                return
        matcher=Correlation({os.getpid(),ui})
        scans=queue.Queue(maxsize=1)
        traces={}
        try:
            for name,flags in (("network",0x10000),("alpc",0x100000)):
                trace=traces[name]=EventTrace(flags,matcher)
                trace.begin()
            threading.Thread(target=snapshot_worker,args=(matcher.exclude,scans),daemon=True).start()
            while True:
                msg=dict(mode="elevated" if elevated() else "standard",
                         events=matcher.drain(), skipped=matcher.skips, totals=matcher.totals(),
                         traces={k:t.stats() for k,t in traces.items()})
                try:
                    msg["scan"]=scans.get_nowait()
                except queue.Empty:
                    pass
                link.sendall(json.dumps(msg,separators=(",",":")).encode()+b"\n")
                time.sleep(1)
        except (OSError,KeyboardInterrupt):
            pass
        finally:
            for t in traces.values():
                t.stop()


def start_helper(listener,admin,ticket):
    params=["-I","-S",str(Path(__file__).resolve()),"--collector",
            str(listener.getsockname()[1]),ticket.hex(),str(os.getpid())]
    if admin:
        launch=C.WinDLL("shell32").ShellExecuteW
        launch.restype=C.c_void_p
        launch.argtypes=[C.c_void_p]+[C.c_wchar_p]*4+[C.c_int]
        result=launch(None,"runas",sys.executable,subprocess.list2cmdline(params),None,0)
        if result and result>32:
            return "requested"
    subprocess.Popen([sys.executable,*params],creationflags=subprocess.CREATE_NO_WINDOW,
                     stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return "declined" if admin else "standard"


def receive_helper(sampler,monitor,done,admin):
    if sys.platform!="win32" or C.sizeof(C.c_void_p)!=8:
        monitor.mode="Windows 64-bit required"
        return
    try:
        ticket=secrets.token_bytes(32)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(2)
            listener.settimeout(1)
            monitor.mode="waiting for UAC" if admin else "starting"
            monitor.declined=start_helper(listener,admin,ticket)=="declined"
            deadline=time.monotonic()+18
            while not done.is_set() and time.monotonic()<deadline:
                try:
                    link,_=listener.accept()
                except socket.timeout:
                    continue
                with link:
                    link.settimeout(3)
                    with link.makefile("rb") as incoming:
                        hello=incoming.read(64)
                        nonce=hello[:32]
                        if not hmac.compare_digest(hello[32:],proof(ticket,b"helper"+nonce)):
                            continue
                        listener.close()
                        link.sendall(proof(ticket,b"viewer"+nonce))
                        link.settimeout(10)
                        while not done.is_set():
                            line=incoming.readline(4000000)
                            if not line.endswith(b"\n"):
                                break
                            message=json.loads(line)
                            owners=sampler.sample(parsed=True) if message["events"] or "scan" in message else ()
                            monitor.update(message,owners)
                        break
    except (OSError,ValueError,RuntimeError,AttributeError,subprocess.SubprocessError):
        pass
    monitor.mode="disconnected"



# Portable collectors. Only process identifiers, pseudonymous resources and
# counter changes leave the collector. No packet, file or process data reads.
import csv
import stat
import re
import math
import functools

UNIX = sys.platform.startswith("linux") or sys.platform=="darwin"
OS_NAME = "macOS" if sys.platform=="darwin" else "Linux" if UNIX else "Windows"


@functools.lru_cache(maxsize=1)
def mac_api():
    if C.sizeof(C.c_void_p)!=8:raise OSError("Unsupported macOS ABI")
    proc=C.CDLL("/usr/lib/libproc.dylib",use_errno=True)
    libc=C.CDLL(None,use_errno=True)
    I,P=C.c_int,C.c_void_p
    return (bind_api(proc,"proc_listpids",I,C.c_uint32,C.c_uint32,P,I),
            bind_api(proc,"proc_pidinfo",I,I,I,C.c_uint64,P,I),
            bind_api(proc,"proc_pidfdinfo",I,I,I,I,P,I),
            bind_api(libc,"sysctlbyname",I,C.c_char_p,P,C.POINTER(C.c_size_t),P,C.c_size_t))


@functools.lru_cache(maxsize=1)
def mac_frequency():
    # Task CPU totals use host Mach ticks, even under Rosetta.
    try:
        raw=mac_sysctl(b"hw.tbfrequency",16)
        if len(raw) in (4,8):return int.from_bytes(raw,sys.byteorder)
    except OSError:pass
    scale=(C.c_uint32*2)()
    if not C.CDLL(None).mach_timebase_info(C.byref(scale)) and scale[0]:
        return 1e9*scale[1]/scale[0]
    return None


def diag_messages(family):
    # Linux SOCK_DIAG_BY_FAMILY, dump only. Request TCP_INFO or UNIX_DIAG_PEER.
    if family==1:
        body=struct.pack("=BBHIIIII",1,0,0,0xffffffff,0,4,0xffffffff,0xffffffff)
    else:
        body=struct.pack("=BBBBI",family,6,2,0,2)+bytes(48)
    request=struct.pack("=IHHII",16+len(body),20,0x301,1,0)+body
    deadline=time.monotonic()+1.2
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,4) as stream:
        stream.settimeout(.7)
        stream.sendto(request,(0,0))
        while time.monotonic()<deadline:
            buf,src=stream.recvfrom(262144)
            if src[0]!=0: continue
            offset=0
            while offset+16<=len(buf):
                size,kind,flags,seq,_=struct.unpack_from("=IHHII",buf,offset)
                if size<16 or offset+size>len(buf) or flags&16:
                    raise OSError("incomplete socket snapshot")
                data=buf[offset+16:offset+size]
                offset+=(size+3)&~3
                if seq!=1: continue
                if kind==3:return
                if kind in (2,4):raise OSError("socket diagnostics unavailable")
                if kind==20 and data and data[0]==family:yield data
    raise OSError("socket diagnostics timed out")


def attribute(data,offset,wanted):
    while offset+4<=len(data):
        size,kind=struct.unpack_from("=HH",data,offset)
        if size<4 or offset+size>len(data):break
        if kind==wanted:return data[offset+4:offset+size]
        offset+=(size+3)&~3
    return b""


def linux_counter(data):
    # inet_diag_msg.idiag_inode and tcp_info.tcpi_bytes_received.
    info=attribute(data,72,2)
    if len(info)>=136:
        return (struct.unpack_from("=I",data,68)[0],
                struct.unpack_from("=Q",info,128)[0])


def linux_peer(data):
    peer=attribute(data,16,2)
    if len(peer)>=4:
        return struct.unpack_from("=I",data,4)[0],struct.unpack_from("=I",peer)[0]


def linux_flows(owners):
    counters={}
    sources=0
    for family in (socket.AF_INET,socket.AF_INET6):
        try:
            rows=[linux_counter(d) for d in diag_messages(family)]
            counters.update(v for v in rows if v)
            if not rows or any(rows):sources+=1
        except (OSError,AttributeError,struct.error):
            pass
    rows=[]
    samples=[]
    for left,right,p,inode in linux_tcp(owners,with_inode=True):
        rows.append((left,right,p))
        if inode in counters:
            samples.append(("tcpio",left,right,p,inode,counters[inode]))
    return rows,samples,("sampling" if sources==2 else "partial" if sources else "unavailable")


def mac_endpoint(value):
    value=value.strip()
    # nettop commonly uses '.port' after an IPv6 address.
    if value.rfind(".")>value.rfind(":") and value.rsplit(".",1)[1].isdigit():
        host,port=value.rsplit(".",1)
    else:
        host,port=value.rsplit(":",1)
    host=host.strip("[]").split("%")[0]
    port=int(port)
    if not 0<port<65536:raise ValueError()
    return address(socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET,host)),port


def mac_rx(data):
    # XNU pcblist_n: generation header, tagged records aligned to eight
    # bytes, trailing generation header. Match libproc by protocol (table),
    # PCB generation and both ports, never by last_pid or a queue length.
    if len(data)<24 or struct.unpack_from("=I",data)[0]!=24:
        raise ValueError("Unknown macOS socket table")
    pos=24
    key=None
    counters={}
    while pos+8<=len(data):
        size,tag=struct.unpack_from("=II",data,pos)
        if size==24 and pos+size==len(data):return counters
        if size<8 or pos+size>len(data):break
        if tag==16:  # XSO_INPCB, 4-byte packing
            if size<48:break
            remote,local=struct.unpack_from("!HH",data,pos+16)
            generation=struct.unpack_from("=Q",data,pos+28)[0]
            key=(generation,local,remote) if generation and local and remote else None
        elif tag==8 and key:  # XSO_STATS, rxbytes per traffic class
            if size<40 or (size-8)%32:break
            total=sum(struct.unpack_from("=Q",data,at)[0] for at in range(pos+16,pos+size,32))
            counters[key]=total if key not in counters else None
            key=None
        pos+=(size+7)&~7
    raise ValueError("Incomplete macOS socket table")


def nettop_rows(output,column):
    pid=None
    for row in csv.reader(output.splitlines()):
        if not row:continue
        row=[v.strip() for v in row]
        if "bytes_in" in row:
            column[0]=row.index("bytes_in")
            column[1]=int(row[0].lower()=="time")
            pid=None
            continue
        if column[0] is None or len(row)<=column[1]:continue
        label=row[column[1]]
        if "<->" not in label:
            match=re.search(r"\.(\d+)$",label)
            pid=int(match.group(1)) if match else None
            continue
        if not pid:continue
        try:
            proto,ends=label.split(None,1)
            if proto not in ("tcp4","tcp6","udp4","udp6"):continue
            a,b=map(mac_endpoint,ends.split("<->",1))
            size=int(row[column[0]])
            if size>=0:yield ("tcpio" if proto.startswith("tcp") else "udp",a,b,pid),size
        except (ValueError,OSError,IndexError):continue


class MacNetwork:
    """One optional counter stream per session. Never respawn on a timer."""
    def __init__(self):
        self.child=None
        self.attempted=False
        self.column=[None,0]
        self.tail=b""
        self.source="sysctl"

    def stream(self,timeout):
        import select
        if not self.attempted:
            self.attempted=True
            self.child=subprocess.Popen(
                ["/usr/bin/nettop","-n","-x","-L","0","-s","2","-J","bytes_in,bytes_out"],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                env=dict(os.environ,LC_ALL="C"),bufsize=0)
        if not self.child or self.child.poll() is not None:return {}
        fd=self.child.stdout.fileno()
        data=bytearray(self.tail)
        deadline=time.monotonic()+timeout
        while True:
            delay=deadline-time.monotonic()
            if delay<=0 or not select.select([fd],[],[],min(delay,.08) if b"\n" in data else delay)[0]:break
            block=os.read(fd,65536)
            if not block:break
            data.extend(block)
            if len(data)>8*1024*1024:
                self.close()
                return {}
        lines,_,self.tail=bytes(data).rpartition(b"\n")
        return dict(nettop_rows(lines.decode("utf8","replace"),self.column))

    def close(self):
        child,self.child=self.child,None
        if child:
            child.stdout.close()
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()

    def sample(self,owners,timeout=.4):
        try:sockets=mac_sockets(owners)
        except (OSError,AttributeError,struct.error):
            return None,[],"unavailable"
        table=[(a,b,p) for k,a,b,p,_ in sockets if k=="tcpio"]
        endpoints={(k,a,b) for k,a,b,_,_ in sockets}
        local=[s for s in sockets if (s[0],s[2],s[1]) in endpoints]
        # Only request counters for protocols with possible local pairs.
        native={}
        for kind in {s[0] for s in local}:
            name=b"net.inet.tcp.pcblist_n" if kind=="tcpio" else b"net.inet.udp.pcblist_n"
            try:native[kind]=mac_rx(mac_sysctl(name))
            except (OSError,ValueError,struct.error):native[kind]={}
        samples=[]
        missing=[]
        for k,a,b,p,g in local:
            amount=native[k].get((g,a[1],b[1]))
            if amount is None:missing.append((k,a,b,p,g))
            else:samples.append((k,a,b,p,(g,"native"),amount))
        # Some macOS versions expose only our own socket counters. Require
        # the stream to agree with libproc's PID and both endpoints.
        streamed={}
        if missing or self.child:
            try:streamed=self.stream(timeout if missing else .1)
            except (OSError,ValueError,csv.Error,subprocess.SubprocessError):pass
        matched=0
        for k,a,b,p,g in missing:
            value=streamed.get((k,a,b,p))
            if value is not None:
                samples.append((k,a,b,p,(g,"stream"),value))
                matched+=1
        self.source=("sysctl + nettop" if len(samples)>matched else "nettop") if matched else "sysctl"
        if missing and not matched:self.source="restricted counters"
        mode="sampling" if len(samples)==len(local) else "partial" if samples else "unavailable"
        return table,samples,mode


class FlowDeltas:
    def __init__(self):
        self.prev={}
        self.last=None

    def update(self,rows,owners,now):
        # Both endpoints must be present, unique and reversed in this sample.
        # Delta in B's receive counter means bytes moved A -> B. Never sum
        # sent and received bytes for the same transfer.
        ends={}
        for kind,a,b,p,identity,size in rows:
            key=(kind,a,b)
            val=(p,identity,size)
            if key in ends and ends[key]!=val:ends[key]=None
            else:ends[key]=val
        fresh={}
        changes=Counter()
        for (kind,a,b),dest in ends.items():
            src=ends.get((kind,b,a))
            if not src or not dest:continue
            p,q=src[0],dest[0]
            if p==q or os.getpid() in (p,q) or p not in owners or q not in owners:continue
            key=(kind,a,b,owners[p][0],owners[q][0],src[1],dest[1])
            fresh[key]=dest[2]
            before=self.prev.get(key)
            if before is not None and now-self.last<7 and dest[2]>before:
                changes[kind,p,q]+=dest[2]-before
        self.last,self.prev=now,fresh
        return [[k,p,q,1,size] for (k,p,q),size in changes.items()]


def unix_network(sampler,history,monitor,done):
    mac=MacNetwork() if sys.platform=="darwin" else None
    try:
        network_loop(sampler,history,monitor,done,mac)
    finally:
        if mac:mac.close()


def network_loop(sampler,history,monitor,done,mac):
    flow=FlowDeltas()
    while not done.is_set():
        began=time.monotonic()
        mode="unavailable"
        samples=[]
        try:
            rows=sampler.sample(parsed=True)
            owners={p:(key,p,name) for key,p,_,name,_,_ in rows}
            if mac:table,samples,mode=mac.sample(owners)
            else:table,samples,mode=linux_flows(owners)
            if table is not None:
                history.update(time.monotonic(),local_pairs(table,owners,os.getpid()))
            else:
                with history.lock:history.error=True
            delta=flow.update(samples,owners,time.monotonic())
            monitor.update(dict(mode=OS_NAME,traces={"network":[mode,0,mac.source if mac else "TCP_INFO"]},events=delta,
                                skipped=0),rows)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,struct.error,AttributeError):
            with history.lock:history.error=True
        done.wait(max(.5,(3 if mac else 2)-(time.monotonic()-began)))


class Resources:
    def __init__(self,salt):
        self.salt=salt
        self.held=defaultdict(set)
        self.mates={}
        self.pipe_modes=defaultdict(int)
        self.status={}
        self.truncated=False
        self.unix="sampled"

    def add(self,kind,identity,pid,peer=None):
        if len(self.held)>60000:
            self.truncated=True
            return
        if not identity:return
        self.held[kind,identity].add(pid)
        if peer:self.mates[kind,identity]=peer

    def finish(self,rows=()):
        # Only collapse descendants on the SAME resource and endpoint.
        # Distinct pipes to the same process are separate evidence.
        births={p:int(key.split(".",1)[1]) for key,p,*_ in rows if key.partition(".")[2].isdigit()}
        parents={p:q for _,p,q,*_ in rows if q in births and p in births and births[q]<=births[p] and q!=p}
        links=set()
        directions=set()
        def roots(side):
            if len(side)<2:return side
            out=set()
            for p in side:
                q=p
                seen=set()
                while q in parents and q not in seen:
                    seen.add(q)
                    q=parents[q]
                    if q in side:break
                else:out.add(p)
            return out
        def pair(kind,left,right,directed=False):
            inferred=len(left)>1 or len(right)>1
            # Prefer exclusive holders over processes retaining both ends.
            a,b=roots(left-right or left),roots(right-left or right)
            if len(a)*len(b)>16:
                self.truncated=True
                return
            for p in a:
                for q in b:
                    if p==q:continue
                    edge=kind
                    if inferred:
                        edge="inherited" if kind=="pipe" else "unix_shared"
                    links.add((edge,min(p,q),max(p,q)))
                    if directed and not (p in right and q in left):
                        directions.add((edge,p,q))
        for (kind,key),members in self.held.items():
            if len(links)>=10000:
                self.truncated=True
                break
            if kind=="section":
                if len(members)>1:
                    # Display a session-specific token instead of a resource name.
                    alias=hashlib.blake2s(repr(key).encode(),key=self.salt,digest_size=8).hexdigest()
                    links.update((kind,p,alias) for p in members)
                continue
            peer=self.mates.get((kind,key))
            if peer:
                if self.mates.get((kind,peer))!=key:continue
                if key<peer:
                    pair(kind,members,self.held.get((kind,peer),set()))
            elif kind=="pipe" and len(members)>1:
                writers={p for p in members if self.pipe_modes[key,p]&2}
                readers={p for p in members if self.pipe_modes[key,p]&1}
                pair(kind,writers,readers,True)
        one_way={(k,a,b) for k,a,b in directions if (k,b,a) not in directions}
        return dict(links=sorted(links)[:10000],directions=one_way,status=self.status,unix=self.unix,
                    limited=self.truncated or len(links)>10000)


def linux_mapping(line):
    fields=line.split(None,5)
    if len(fields)!=6 or not fields[1].endswith("s") or fields[4]=="0":return None
    if fields[5].startswith(("/dev/shm/","/memfd:","/SYSV","/dev/zero (deleted)")):
        return fields[3],fields[4]


def linux_resources(rows,salt,root="/proc",diag=diag_messages,span=0,wait=time.sleep):
    bag=Resources(salt)
    fifo=stat.S_ISFIFO
    def pipe(base,fd,identity,p):
        # Two inherited readers of the same pipe cannot talk to one another.
        # Check the access mode, without opening the pipe or reading from it.
        with open(os.path.join(base,"fdinfo",fd),errors="replace") as info:
            for line in info:
                if line.startswith("flags:"):
                    flags=int(line.split(":",1)[1].strip(),8)
                    if flags & getattr(os,"O_PATH",0):return
                    mode=flags & 3
                    if mode<3:
                        bag.add("pipe",identity,p)
                        bag.pipe_modes[identity,p]|=(1,2,3)[mode]
                    return
    def identity(base,key,p):
        try:
            if os.stat(base).st_uid!=os.getuid():return None
            with open(base+"/stat",errors="replace") as f:
                birth=int(f.read().rpartition(")")[2].split()[19])
            return birth if key==f"{p}.{birth}" else None
        except (OSError,IndexError,ValueError):return None

    # Stagger the costly reads, but keep socket diagnostics and the fd walk
    # together. Never carry a mapping across a failed read or a PID change.
    mapped={}
    for key,p,*_ in paced(rows,span,wait):
        if p==os.getpid():continue
        base=os.path.join(root,str(p))
        if identity(base,key,p) is None:continue
        code=0
        try:
            with open(base+"/maps",errors="replace") as maps:
                for i,line in enumerate(maps):
                    if i>=20000:
                        code=299
                        break
                    shared=linux_mapping(line)
                    if shared:bag.add("section",shared,p)
        except OSError:code=299
        mapped[p]=code
    try:
        peers=dict(v for v in (linux_peer(d) for d in diag(1)) if v)
    except (OSError,AttributeError,struct.error):
        peers={}
        bag.unix="unavailable"
    for key,p,*_ in rows:
        if p not in mapped:continue
        base=os.path.join(root,str(p))
        birth=identity(base,key,p)
        if birth is None:continue
        code=mapped[p]
        try:
            with os.scandir(base+"/fd") as files:
                for i,entry in enumerate(files):
                    if i>=4096:
                        code=299
                        break
                    try:
                        target=os.readlink(entry.path)
                        if target.startswith("socket:["):
                            inode=int(target[8:-1])
                            if peers.get(inode):bag.add("unix",inode,p,peers[inode])
                        elif target.startswith("pipe:["):
                            pipe(base,entry.name,target,p)
                        elif target.startswith("/"):
                            info=entry.stat()
                            if fifo(info.st_mode):pipe(base,entry.name,(info.st_dev,info.st_ino),p)
                    except (OSError,ValueError):code=299
        except OSError:code=5 if code else 299
        bag.status[p]=[birth,code]
    return bag.finish(rows)


def mac_resource(bag,pid,flavor,buf):
    # Darwin 64-bit proc_info.h: proc_fileinfo (24) + vinfo_stat (136).
    # The kernel supplies opaque local identities. Only PID pairs are exported.
    if flavor==6 and len(buf)>=176:
        handle,peer=struct.unpack_from("=QQ",buf,160)
        if handle and peer:bag.add("pipe",handle,pid,peer)
    elif flavor==5 and len(buf)>168:
        name=bytes(buf[168:1192]).split(b"\0",1)[0]
        if name:bag.add("section",name,pid)
    elif flavor==3 and len(buf)>=272:
        family=struct.unpack_from("=i",buf,184)[0]
        kind=struct.unpack_from("=i",buf,256)[0]
        if family==1 and kind==3:
            handle=struct.unpack_from("=Q",buf,160)[0]
            peer=struct.unpack_from("=Q",buf,264)[0]
            if handle and peer:bag.add("unix",handle,pid,peer)


def mac_resources(rows,salt,span=0,wait=time.sleep):
    _,fields,detail,_=mac_api()
    bag=Resources(salt)
    listing=C.create_string_buffer(4096*8)
    buf=C.create_string_buffer(2048)
    for key,p,*_ in paced(rows,span,wait):
        if not p or p==os.getpid():continue
        stamp=key.partition(".")[2]
        if not stamp.isdigit():continue
        birth=int(stamp)
        used=fields(p,1,0,listing,len(listing))
        if used<=0 or used>len(listing) or used%8:
            bag.status[p]=[birth,5]
            continue
        code=299 if used==len(listing) else 0
        for fd,typ in struct.iter_unpack("=iI",listing.raw[:used]):
            flavor={2:3,3:5,6:6}.get(typ)
            if flavor is None:continue
            n=detail(p,fd,flavor,buf,len(buf))
            if n<=0 or n>len(buf):
                code=299
                continue
            mac_resource(bag,p,flavor,buf[:n])
        bag.status[p]=[birth,code]
    return bag.finish(rows)


def unix_objects(sampler,monitor,done):
    salt=secrets.token_bytes(16)
    scan=mac_resources if sys.platform=="darwin" else linux_resources
    span=0
    while not done.is_set():
        began=time.monotonic()
        try:
            result=scan(sampler.sample(parsed=True),salt,span=span,wait=done.wait)
            if done.is_set():return
            owners=sampler.sample(parsed=True)
        except (OSError,AttributeError,ValueError,IndexError,RuntimeError,struct.error):
            result=dict(error="unavailable",unix="unavailable")
            owners=()
        if done.is_set():return
        # Validate against a fresh sample after a paced walk.
        monitor.update(dict(mode=OS_NAME,scan=result,skipped=0,events=[]),owners)
        done.wait(6 if not span else max(4,16-(time.monotonic()-began)))
        span=10


def bind_api(lib,name,ret,*args):
    f=getattr(lib,name)
    f.restype,f.argtypes=ret,args
    return f


def idle_reading(hwnd,pid,idle):
    if not math.isfinite(idle) or idle<0:raise OSError("No idle timer")
    now=int(time.monotonic()*1000)
    age=min(0x7fffffff,round(idle))
    return hwnd,pid,(now-age)&0xffffffff,now&0xffffffff


class QuartzDesktop:
    source="Quartz"
    def __init__(self):
        def framework(name):
            return C.CDLL("/System/Library/Frameworks/"+name+".framework/"+name)
        cg=framework("CoreGraphics")
        cf=framework("CoreFoundation")
        self.appkit=framework("AppKit")
        objc=C.CDLL("/usr/lib/libobjc.A.dylib")
        P,I,L,D=C.c_void_p,C.c_int,C.c_long,C.c_double
        self.get=bind_api(cg,"CGWindowListCopyWindowInfo",P,C.c_uint32,C.c_uint32)
        self.age=bind_api(cg,"CGEventSourceSecondsSinceLastEventType",D,I,C.c_uint32)
        self.length=bind_api(cf,"CFArrayGetCount",L,P)
        self.at=bind_api(cf,"CFArrayGetValueAtIndex",P,P,L)
        self.value=bind_api(cf,"CFDictionaryGetValue",P,P,P)
        self.num=bind_api(cf,"CFNumberGetValue",C.c_bool,P,L,P)
        self.release=bind_api(cf,"CFRelease",None,P)
        self.run=bind_api(cf,"CFRunLoopRunInMode",I,P,D,C.c_bool)
        self.default_mode=P.in_dll(cf,"kCFRunLoopDefaultMode").value
        self.keys=[P.in_dll(cg,k).value for k in ("kCGWindowLayer","kCGWindowOwnerPID")]
        self.push=bind_api(objc,"objc_autoreleasePoolPush",P)
        self.pop=bind_api(objc,"objc_autoreleasePoolPop",None,P)
        cls=bind_api(objc,"objc_getClass",P,C.c_char_p)
        sel=bind_api(objc,"sel_registerName",P,C.c_char_p)
        self.send=C.CFUNCTYPE(P,P,P)(("objc_msgSend",objc))
        self.getpid=C.CFUNCTYPE(I,P,P)(("objc_msgSend",objc))
        self.front=sel(b"frontmostApplication")
        self.proc=sel(b"processIdentifier")
        pool=self.push()
        try:
            self.workspace=self.send(cls(b"NSWorkspace"),sel(b"sharedWorkspace"))
        finally:
            self.pop(pool)

    def windows(self):
        counts=Counter()
        # On-screen, non-desktop windows. Consult only layer and owning PID.
        arr=self.get(17,0)
        if not arr:raise OSError("Window list unavailable")
        try:
            for i in range(self.length(arr)):
                item=self.at(arr,i)
                layer,pid=C.c_int(),C.c_int()
                number=self.value(item,self.keys[0])
                if not number or not self.num(number,3,C.byref(layer)) or layer.value:continue
                number=self.value(item,self.keys[1])
                if number and self.num(number,3,C.byref(pid)) and pid.value>0:
                    counts[pid.value]+=1
        finally:
            self.release(arr)
        return counts

    def sample(self):
        pool=self.push()
        try:
            self.run(self.default_mode,.001,False)
            app=self.send(self.workspace,self.front)
            pid=self.getpid(app,self.proc) if app else None
            return idle_reading(pid,pid,self.age(0,0xffffffff)*1000)
        finally:
            self.pop(pool)



class XDesktop:
    # The X connection lives in a separate process: a compositor restart must
    # not terminate the HTTP server. Only EWMH identifiers and idle time used.
    def __init__(self):
        self.wayland=bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("XDG_SESSION_TYPE")=="wayland")
        self.source="XWayland (partial)" if self.wayland else "X11"
        if not os.environ.get("DISPLAY"):raise OSError("No display")
        lib=C.CDLL("libX11.so.6")
        P,I,U=C.c_void_p,C.c_int,C.c_ulong
        self.display=bind_api(lib,"XOpenDisplay",P,C.c_char_p)(None)
        if not self.display:raise OSError("Display unavailable")
        self.root=bind_api(lib,"XDefaultRootWindow",U,P)(self.display)
        self.ignore=C.CFUNCTYPE(I,P,P)(lambda *_:0)
        bind_api(lib,"XSetErrorHandler",P,P)(self.ignore)
        intern=bind_api(lib,"XInternAtom",U,P,C.c_char_p,I)
        self.atoms={k:intern(self.display,("_NET_"+k).encode(),1) for k in
                    ("CLIENT_LIST","ACTIVE_WINDOW","WM_PID","WM_WINDOW_TYPE",
                     "WM_WINDOW_TYPE_DOCK","WM_WINDOW_TYPE_DESKTOP","WM_WINDOW_TYPE_TOOLTIP",
                     "WM_WINDOW_TYPE_NOTIFICATION","WM_WINDOW_TYPE_SPLASH")}
        self.skip={v for k,v in self.atoms.items() if k.startswith("WM_WINDOW_TYPE_") and v}
        self.prop=bind_api(lib,"XGetWindowProperty",I,P,U,U,C.c_long,C.c_long,I,U,P,P,P,P,P)
        self.free=bind_api(lib,"XFree",I,P)
        self.idle=None
        if not self.wayland:
            try:
                ss=C.CDLL("libXss.so.1")
                class Idle(C.Structure):
                    _fields_=[("window",U),("state",I),("kind",I),("since",U),("idle",U),("mask",U)]
                self.info=Idle()
                self.idle=bind_api(ss,"XScreenSaverQueryInfo",I,P,U,P)
            except (OSError,AttributeError):
                pass

    def values(self,window,key,cap=1):
        if not window or not self.atoms[key]:return []
        typ,n,left=C.c_ulong(),C.c_ulong(),C.c_ulong()
        fmt=C.c_int()
        raw=C.c_void_p()
        rc=self.prop(self.display,window,self.atoms[key],0,cap,0,0,C.byref(typ),C.byref(fmt),
                     C.byref(n),C.byref(left),C.byref(raw))
        try:
            if rc or not raw or fmt.value!=32:return []
            buf=C.cast(raw,C.POINTER(C.c_ulong))
            return [buf[i] for i in range(min(n.value,cap))]
        finally:
            if raw:self.free(raw)

    def windows(self):
        if not self.atoms["CLIENT_LIST"]:raise OSError("No EWMH client list")
        counts=Counter()
        for window in self.values(self.root,"CLIENT_LIST",4096):
            if self.skip.intersection(self.values(window,"WM_WINDOW_TYPE",8)):continue
            for p in self.values(window,"WM_PID"):
                if p:counts[p]+=1
        return counts

    def sample(self):
        if not self.idle or not self.atoms["ACTIVE_WINDOW"]:
            raise OSError("No reliable idle or focus signal")
        window=next(iter(self.values(self.root,"ACTIVE_WINDOW")),None)
        pid=next(iter(self.values(window,"WM_PID")),None)
        if not self.idle(self.display,self.root,C.byref(self.info)):raise OSError()
        return idle_reading(window,pid,self.info.idle)


class WaylandDesktop:
    """Read one compositor snapshot directly. Never issue a mutating command."""
    def __init__(self,source,path):
        self.source,self.path=source,path

    def snapshot(self):
        limit=16*1024*1024
        deadline=time.monotonic()+2
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as link:
            link.settimeout(2)
            link.connect(self.path)
            def receive(size,exact):
                data=bytearray()
                while len(data)<size:
                    left=deadline-time.monotonic()
                    if left<=0:raise TimeoutError("Window list timeout")
                    link.settimeout(left)
                    part=link.recv(min(65536,size-len(data)))
                    if not part:
                        if exact:raise OSError("Short compositor reply")
                        break
                    data.extend(part)
                if len(data)>limit:raise ValueError("Window list too large")
                return data
            if self.source=="Sway":
                header=struct.Struct("=6sII")
                link.sendall(header.pack(b"i3-ipc",0,4))  # GET_TREE
                magic,size,kind=header.unpack(receive(header.size,True))
                if magic!=b"i3-ipc" or kind!=4 or not 0<size<=limit:
                    raise ValueError("Unexpected Sway reply")
                raw=receive(size,True)
            else:
                link.sendall(b"j/clients")
                raw=receive(limit+1,False)
        data=json.loads(raw)
        if not isinstance(data,dict if self.source=="Sway" else list):
            raise ValueError("Unexpected window list")
        return data

    def windows(self):
        data=self.snapshot()
        counts=Counter()
        if self.source=="Sway":
            todo=[data]
            while todo:
                node=todo.pop()
                if not isinstance(node,dict):continue
                todo.extend(node.get("nodes",[]))
                todo.extend(node.get("floating_nodes",[]))
                p=node.get("pid")
                if node.get("type") in ("con","floating_con") and isinstance(p,int) and p>0:
                    counts[p]+=1
        else:
            for window in data:
                if not isinstance(window,dict):continue
                p=window.get("pid")
                if window.get("mapped",True) and isinstance(p,int) and p>0:
                    counts[p]+=1
        return counts

    def sample(self):
        raise OSError("Window ownership only")


def desktop_source():
    if sys.platform=="darwin":return QuartzDesktop()
    sway=os.environ.get("SWAYSOCK")
    if sway:return WaylandDesktop("Sway",sway)
    signature=os.environ.get("HYPRLAND_INSTANCE_SIGNATURE")
    if signature and "/" not in signature and signature not in (".",".."):
        runtime=os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
        path=os.path.join(runtime,"hypr",signature,".socket.sock")
        legacy=os.path.join("/tmp/hypr",signature,".socket.sock")
        if not os.path.exists(path) and os.path.exists(legacy):path=legacy
        return WaylandDesktop("Hyprland",path)
    return XDesktop()


def desktop_child():
    # The child is unprivileged. It accepts no commands and only emits fixed
    # metadata. A parent shutdown closes its pipe.
    api=desktop_source()
    due=0
    last=os.getppid()
    while os.getppid()==last:
        message={"source":api.source}
        if time.monotonic()>=due:
            try:
                message["windows"]=list(api.windows().items())
            except (OSError,ValueError,TypeError,RecursionError,AttributeError):
                message["windows"]=None
            due=time.monotonic()+3
        try:
            message["reading"]=api.sample()
        except OSError:
            message["reading"]=None
        print(json.dumps(message,separators=(",",":")),flush=True)
        time.sleep(.25 if message["reading"] else 1)


def read_desktop(history,sampler,done):
    import selectors
    cmd=[sys.executable,"-I","-S",str(Path(__file__).resolve()),"--desktop-stream"]
    child=None
    try:
        child=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL,bufsize=0)
        cache=None
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout,selectors.EVENT_READ)
            pending=b""
            deadline=time.monotonic()+10
            while not done.is_set():
                if not sel.select(.6):
                    if time.monotonic()>deadline:break
                    continue
                data=os.read(child.stdout.fileno(),65536)
                if not data:break
                pending+=data
                if len(pending)>1000000:break
                while b"\n" in pending:
                    line,pending=pending.split(b"\n",1)
                    msg=json.loads(line)
                    deadline=time.monotonic()+8
                    rows=sampler.rows
                    if rows is not cache:
                        cache=rows
                        owners={p:(key,p,name) for key,p,_,name,_,_ in rows}
                    history.source=msg["source"]
                    if "windows" in msg:
                        with history.lock:
                            history.windows=[[owners[p][0],count] for p,count in msg["windows"] or [] if p in owners]
                            history.window_state="sampled" if msg["windows"] is not None else "unavailable"
                    r=msg["reading"]
                    if r:
                        history.observe(time.monotonic(),r,owners.get(r[1]))
                    else:
                        history.state="unavailable"
                        history.previous=None
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    finally:
        if child:
            child.stdout.close()
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        with history.lock:
            history.state=history.window_state="unavailable"
            history.windows=[]



CHANNELS=("pipe","inherited","pipe_to","inherited_to","unix","unix_shared","section")


class Adaptive:
    def __init__(self):
        self.lock=threading.Lock()
        self.mode="starting"
        self.declined=False
        self.start=time.monotonic()
        self.beat=self.scan_at=self.trimmed=0
        self.history=deque(maxlen=100000)
        self.access={}
        self.traces={}
        self.unix_state="starting"
        self.totals={}
        self.error=None
        self.skipped=self.unresolved=0

    def update(self,msg,rows):
        owners={p:(key,p,name) for key,p,_,name,_,_ in rows}
        now=time.monotonic()
        with self.lock:
            self.mode=msg["mode"]
            self.beat=now
            self.traces=msg.get("traces",self.traces)
            self.totals=msg.get("totals",{})
            self.skipped=msg["skipped"]
            batch=[]
            for kind,p,q,n,size in msg["events"]:
                if p in owners and q in owners:
                    batch.append((now,kind,owners[p],owners[q],n,size))
                else:
                    self.unresolved+=n
            if "scan" in msg:
                # Distinguish sweeps even on a coarse clock.
                now=max(now,math.nextafter(self.scan_at,math.inf))
                scan=msg["scan"]
                self.unix_state=scan.get("unix","unavailable")
                self.error=scan.get("error")
                self.scan_at=now
                self.access={}
                valid={}
                for raw,(birth,code) in scan.get("status",{}).items():
                    p=int(raw)
                    if p not in owners:
                        continue
                    key=owners[p][0]
                    if birth and key!=f"{p}.{birth}":
                        continue
                    self.access[key]=code
                    if birth:
                        valid[p]=owners[p]
                grouped=defaultdict(set)
                directions=scan.get("directions",())
                for kind,p,q in scan.get("links",[]):
                    if p not in valid:
                        continue
                    if kind=="section":
                        grouped[q].add(valid[p])
                    elif q in valid:
                        if (kind,q,p) in directions:p,q=q,p
                        if (kind,p,q) in directions:kind+="_to"
                        batch.append((now,kind,valid[p],valid[q],1,0))
                for alias,members in grouped.items():
                    if len(members)>1:
                        hub=("section:"+alias,0,"Section "+alias[:5])
                        batch.extend((now,"section",member,hub,1,0) for member in members)
                if scan.get("limited"):
                    self.trimmed=now
            while self.history and self.history[0][0]<now-1800:
                self.history.popleft()
            if len(self.history)+len(batch)>self.history.maxlen:
                self.trimmed=now
            self.history.extend(batch)

    def coverage(self,tcp):
        now=time.monotonic()
        with self.lock:
            active=bool(self.beat and now-self.beat<6 and self.mode!="disconnected")
            age=int(now-self.scan_at) if self.scan_at else None
            objects=self.error or ("offline" if not active else "scanning" if age is None
                       else "stale" if age>45 else "sampled")
            return dict(mode=self.mode,platform=OS_NAME,unix=self.unix_state,active=active,declined=self.declined,tcp=tcp,
                        objects=objects,age=age,access=self.access,traces=self.traces,
                        skipped=self.skipped,unresolved=self.unresolved,totals=self.totals)

    def report(self,seconds,tcp):
        now=time.monotonic()
        people={p[0]:p for p in tcp["people"]}
        groups={}
        cover=self.coverage(tcp["state"])
        with self.lock:
            for end,kind,a,b,n,size in reversed(self.history):
                if end<now-(45 if seconds in (5,10) else seconds):
                    break
                if seconds in (5,10):
                    if kind in CHANNELS:
                        if end!=self.scan_at or cover["objects"]!="sampled":
                            continue
                    elif end<now-seconds:
                        continue
                people[a[0]],people[b[0]]=a,b
                key=(kind,a[0],b[0])
                stat=groups.setdefault(key,[0,0,int(end==self.scan_at and cover["objects"]=="sampled"
                                            and kind in CHANNELS),int(now-end)])
                stat[0]+=n
                stat[1]+=size
            limited=bool(self.trimmed and self.trimmed>=now-seconds)
        return dict(coverage=cover,people=list(people.values()),
                    edges=[[*e,"tcp"] for e in tcp["edges"] if seconds not in (5,10) or e[4]]+
                          [[a,b,n,size,live,age,kind] for (kind,a,b),(n,size,live,age) in groups.items()],
                    span=int(min(seconds,now-self.start)),limited=limited or tcp["limited"])



class DesktopAPI:
    """Window ownership and session input timing, in the viewer's own session."""
    def __init__(self):
        user=C.WinDLL("user32",use_last_error=True)
        def bind(lib,name,result,*args):
            fn=getattr(lib,name)
            fn.restype,fn.argtypes=result,args
            return fn
        H,D,B=C.c_void_p,C.c_uint32,C.c_int
        self.callback=C.WINFUNCTYPE(B,H,C.c_ssize_t)
        self.enum=bind(user,"EnumWindows",B,self.callback,C.c_ssize_t)
        self.showing=bind(user,"IsWindowVisible",B,H)
        self.shell=bind(user,"GetShellWindow",H)
        self.foreground=bind(user,"GetForegroundWindow",H)
        self.pid=bind(user,"GetWindowThreadProcessId",D,H,C.POINTER(D))
        self.style=bind(user,"GetWindowLongW",D,H,B)
        self.owner=bind(user,"GetWindow",H,H,D)
        self.rect=bind(user,"GetWindowRect",B,H,H)
        self.last=bind(user,"GetLastInputInfo",B,H)
        self.tick=bind(C.WinDLL("kernel32"),"GetTickCount",D)
        self.cloak=None
        try:
            self.cloak=bind(C.WinDLL("dwmapi"),"DwmGetWindowAttribute",C.c_long,H,D,H,D)
        except (OSError,AttributeError):
            pass

    def process(self,hwnd):
        p=C.c_uint32()
        if hwnd and self.pid(hwnd,C.byref(p)):
            return p.value
        return None

    def windows(self):
        shell=self.shell()
        counts=Counter()
        @self.callback
        def visit(hwnd,_):
            if hwnd==shell or not self.showing(hwnd):
                return 1
            style=self.style(hwnd,-20)
            # Skip tool palettes, nonactivating overlays and owned popups
            # unless the application explicitly requests its own task button.
            if not style & 0x40000 and (style & 0x08000080 or self.owner(hwnd,4)):
                return 1
            cloaked=C.c_uint32()
            if self.cloak and not self.cloak(hwnd,14,C.byref(cloaked),4) and cloaked.value:
                return 1
            rect=(C.c_int32*4)()
            if not self.rect(hwnd,rect) or rect[2]<=rect[0] or rect[3]<=rect[1]:
                return 1
            p=self.process(hwnd)
            if p: counts[p]+=1
            return 1
        if not self.enum(visit,0):
            raise OSError("Window enumeration unavailable")
        return counts

    def sample(self):
        # LASTINPUTINFO contains only the structure size and a tick count.
        info=(C.c_uint32*2)(8,0)
        hwnd=self.foreground()
        if not self.last(info):
            raise OSError("Session input timing unavailable")
        pid=self.process(hwnd)
        if hwnd!=self.foreground(): hwnd=pid=None
        return hwnd,pid,info[1],self.tick()


class DesktopHistory:
    def __init__(self):
        self.lock=threading.Lock()
        self.state="starting"
        self.source="Windows" if not UNIX else "No desktop access"
        self.window_state=self.state
        self.windows=[]
        self.previous=None
        self.samples=deque(maxlen=7400)

    def observe(self,now,reading,owner):
        # Do not attribute pre-launch input, an idle foreground window or
        # ambiguous focus switches. Compare 32-bit timestamps across wrap.
        hwnd,pid,tick,clock=reading
        prev=self.previous
        self.previous=(hwnd,owner,tick,clock)
        with self.lock:
            self.state="sampling"
            while self.samples and self.samples[0][0]<now-1800:
                self.samples.popleft()
            if not prev or not hwnd or not owner or owner[1]!=pid or prev[:2]!=(hwnd,owner):
                return
            dt=(clock-prev[3])&0xffffffff
            age=(clock-tick)&0xffffffff
            if tick==prev[2] or dt>1000 or age>=dt:
                return
            self.samples.append((now-age/1000,owner))

    def collect(self,sampler,done):
        if UNIX:
            return read_desktop(self,sampler,done)
        try:
            api=DesktopAPI()
        except (OSError,AttributeError):
            self.state=self.window_state="unavailable"
            return
        last_rows=None
        refresh=0
        while not done.is_set():
            rows=sampler.rows
            if rows is not last_rows:
                owners={p:(key,p,name) for key,p,_,name,_,_ in rows}
                last_rows=rows
            try:
                reading=api.sample()
                self.observe(time.monotonic(),reading,owners.get(reading[1]))
            except OSError:
                self.state="unavailable"
                self.previous=None
            if time.monotonic()>=refresh:
                try:
                    counts=api.windows()
                    with self.lock:
                        self.windows=[[owners[p][0],count] for p,count in counts.items() if p in owners]
                        self.window_state="sampled"
                except OSError:
                    with self.lock:
                        self.windows=[]
                        self.window_state="unavailable"
                refresh=time.monotonic()+3
            done.wait(.25)

    def report(self,seconds):
        now=time.monotonic()
        recent={}
        with self.lock:
            for when,owner in reversed(self.samples):
                if when<now-seconds: break
                if owner not in recent:
                    recent[owner]=int(max(0,now-when))
            return dict(windows=self.windows,windowState=self.window_state,source=self.source,
                        inputState=self.state,used=[[*owner,age] for owner,age in recent.items()])



PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Daemon Swarm</title>
<style>
*{box-sizing:border-box}
:root{--ink:#202423;--green:#166955;--sub:#606b68;--rule:#d6dbd9}
body{margin:0;overflow:hidden;background:#fff;color:var(--ink);font:14px/1.4 "Helvetica Neue",Arial,sans-serif;font-variant-numeric:tabular-nums;user-select:none}
main{position:fixed;inset:0}
canvas{display:block;width:100%;height:100%;touch-action:none;cursor:grab}
button,input{font:inherit;color:inherit;background:none;border:none;border-radius:0}
button{padding:6px 4px;cursor:pointer;white-space:nowrap}
button:hover,button.on{color:var(--green);text-decoration:underline;text-underline-offset:4px}
button:focus-visible,input:focus-visible{outline:1px solid var(--green);outline-offset:2px}
header,footer{display:flex;position:absolute;align-items:center;justify-content:space-between;left:3.25%;right:3.25%;gap:12px}
header{top:0;height:62px;border-bottom:1px solid var(--rule)}
.brand,nav,.legend,.tools,.line{display:flex;align-items:center;gap:16px}
h1,h2,p{margin:0}
h1{font-size:19px;letter-spacing:-.55px;font-weight:700}
#live{font-size:12px;color:var(--green);display:flex;align-items:center;gap:6px}
#live::before{content:"";background:currentColor;width:6px;height:6px;border-radius:50%}
nav,.tools{font-size:13px;gap:14px}
input{font-size:13px;width:158px;border-bottom:1px solid #99a6a2;padding:3px 0;user-select:text}
input::placeholder{color:#717d78}
footer{bottom:0;min-height:58px;border-top:1px solid var(--rule);font-size:12px;color:var(--sub)}
.legend span{display:flex;align-items:center;gap:7px}
i{display:inline-block;width:17px;height:1px;background:#4e635f}
i.fine{background:#bdc4c2}
i.point{background:#486eb0;width:9px;height:9px;border-radius:50%}
i.active{background:none;border:1px solid #3b514d;border-radius:50%;width:13px;height:13px;display:grid;place-items:center}
i.active:after{content:"";width:7px;height:7px;border-radius:50%;background:#486eb0}
.tools{gap:10px;color:var(--ink)}#scale{width:49px}#in,#out{font-size:19px}
#notice{position:absolute;top:66px;right:3.25%;font-size:12px;color:var(--green);pointer-events:none}
#count{color:var(--sub);font-size:12px}
header,footer{background:white}
#detail{position:absolute;bottom:70px;left:3.25%;max-width:93%;background:white;padding:11px 15px;border:1px solid #b0bbb8;font-size:13px}
#name{font-size:16px;font-weight:600;overflow-wrap:anywhere}
#summary{color:#3a4744;margin:3px 0}
#inspect button{color:var(--green);padding:2px 9px 2px 0;vertical-align:middle;max-width:58%;text-overflow:ellipsis;overflow:hidden}
#guide,#tip{position:absolute;background:white;border:1px solid #616d69;font-size:13px}
#guide{right:3.25%;top:63px;padding:20px;width:min(352px,94%);max-height:75%;overflow:auto}
#guide p{margin-top:13px;color:var(--sub)}#guide b{color:var(--ink)}
.line{justify-content:space-between}.close{font-size:18px;line-height:1}
#tip{pointer-events:none;padding:7px 10px;max-width:min(280px,86vw);overflow-wrap:anywhere}
#tip div{font-size:12px;color:var(--sub)}
[hidden],.quiet header,.quiet footer,.quiet #tip,.quiet #notice,.quiet #guide,.quiet #detail,#return{display:none!important}
.quiet #return{display:block!important;position:absolute;bottom:10px;right:20px;font-size:12px;opacity:.25}
.quiet #return:hover{opacity:1}
@media(max-width:930px){.brand,nav,.legend,.tools{gap:8px}.legend{font-size:11px}#full{display:none}}
@media(max-width:760px){header{height:51px}h1{font-size:16px}.legend{display:none}footer{min-height:43px;justify-content:center}#live{font-size:11px}nav,.tools,input{font-size:12px}input{width:94px}#notice{top:53px}#guide{top:52px}.tools{gap:12px}}
@media(max-width:525px){#live{display:none}#count{display:none}#detail{bottom:48px}input{width:76px}nav{gap:5px}#inspect{margin-top:1px}#inspect button{font-size:11px}h2{font-size:15px}}
@media(max-height:590px){header{height:44px}footer{min-height:39px}h2{font-size:15px}#notice{top:44px}}

header{height:58px;gap:10px}
.brand,nav{gap:13px}
#period,#ribbon,#layers,#strength,#layers button{display:flex;align-items:center}
#period{gap:9px;font-size:13px}
#period .on{font-weight:600}
#ribbon{position:absolute;left:3.25%;right:3.25%;top:58px;justify-content:space-between;gap:8px;background:white;font-size:13px;min-height:42px;padding:4px 0}
#layers{gap:17px;flex-wrap:wrap}
#layers button{padding:5px 0;gap:7px;color:#293431}
#layers button:hover{color:var(--green)}
#layers button[aria-pressed=false]{color:#858d8a;text-decoration:line-through}
#layers button[aria-pressed=false] i{opacity:.25}
#layers button.missing{color:#939996}
#layers button.missing i{background:#fff;outline:1px solid #cbd2cf}
#layers button:nth-child(4){border-left:1px solid var(--rule);padding-left:17px}
#layers i{background:var(--swatch);height:2px;width:18px}
#layers button:first-child i{height:9px;width:14px}
#layers button:nth-child(3) i{height:1px}
#strength{gap:9px;color:#354943}
#amount{min-width:35px;text-align:right}
input[type=range]{accent-color:var(--green);width:102px;padding:0;margin:0;border:none;cursor:ew-resize;height:13px}
#rangeInfo{font-size:12px}
i.dash{background:transparent;border-top:1.5px dashed #59645e}
i.flow{position:relative;height:2px}
i.flow:after{content:"";position:absolute;right:0;top:-3px;border-left:6px solid #4e635f;border-top:4px solid transparent;border-bottom:4px solid transparent}
#guide,#coverage{top:var(--above);max-height:calc(100% - var(--above) - 65px)}
#coverage{position:absolute;right:3.25%;width:min(374px,94%);overflow:auto;background:white;border:1px solid #677670;font-size:13px;padding:18px 20px}
#coverage dl{display:grid;grid-template-columns:auto 1fr;gap:7px;margin:14px 0 6px}
#coverage dd{text-align:right;color:#236754;margin:0}
#coverage p{font-size:12px;margin:10px 0;color:var(--sub)}
#coverage #stats{border-bottom:1px solid var(--rule);padding-bottom:12px}
#notice{top:var(--above);max-width:175px;background:white}
#detail{max-height:55%;overflow:auto;max-width:min(94%,475px)}
#peers{max-height:165px;overflow:auto;margin:6px 0;min-width:205px}
#peers button{display:flex;width:100%;align-items:center;justify-content:space-between;gap:14px;font-size:12px;color:var(--green);padding:4px 0}
#peers b{font-weight:500;max-width:194px;overflow:hidden;text-overflow:ellipsis}
#peers span{color:var(--sub)}
.quiet #coverage,.quiet #ribbon{display:none}
@media(max-width:1160px){#count,#full{display:none}#layers{gap:10px}#layers button:nth-child(4){padding-left:10px}nav,.brand,.legend{gap:8px}}
@media(max-width:1010px){#ribbon{font-size:12px}#layers button{gap:4px}#layers{gap:8px}#layers i{width:12px}nav input{width:116px}#period{gap:3px}input[type=range]{width:72px}.legend span:nth-child(n+3){display:none}}
@media(max-width:880px){#live{display:none}#ribbon{flex-wrap:wrap;gap:1px}#layers{width:100%;justify-content:space-between}#strength{margin-left:auto}#amount{min-width:26px}nav,#period{font-size:12px}h1{font-size:16px}}
@media(max-width:755px){header{height:72px;flex-wrap:wrap;gap:0;align-content:center}#period{order:3;width:100%;gap:10px}#ribbon{top:72px}#strength{position:absolute;right:0;top:-23px}#layers{gap:2px 10px;justify-content:flex-start}.legend{display:none}footer{justify-content:space-between;min-height:42px}#detail{bottom:50px}#peers b{max-width:122px}}
@media(max-width:600px){#layers{display:grid;grid-template-columns:repeat(4,auto);justify-content:space-between}#layers button:nth-child(4){border:none;padding-left:0}#layers button{padding:3px 0}#layers i{width:14px}#strength{font-size:11px;gap:4px}#period{gap:6px}#period button{padding:6px 0}nav input{width:85px}nav{gap:2px}#rangeInfo{font-size:10px;max-width:105px}.tools{gap:4px}#notice{font-size:10px}}
@media(max-width:460px){h1{font-size:14px}nav{font-size:11px}nav input{width:65px}#strength input{width:58px}#period{font-size:11px}#layers{font-size:11px;gap:2px 4px}#peers b{max-width:95px}.tools{font-size:11px}#rangeInfo{max-width:82px}#scale{width:38px}}
@media(max-width:365px){#about,#amount{display:none}#layers i{width:9px}.tools{gap:1px}#layers{font-size:10px}nav input{width:54px}}

#speed{display:inline-flex;align-items:center;gap:3px;border-left:1px solid var(--rule);padding-left:12px;margin-left:3px;font-size:12px;color:var(--sub)}
#rate{font:inherit;color:var(--green);background:#fff;border:none;cursor:pointer;padding:4px 1px}

@media(max-width:1100px){#speed span{display:none}#speed{padding-left:6px;margin-left:0}}
@media(max-width:970px) and (min-width:756px){#live{display:none}nav{gap:3px}#period{gap:2px}nav input{width:98px}}
@media(max-width:410px){#period{gap:4px}#speed{font-size:11px;padding-left:3px}#strength{gap:2px}#strength input{width:48px}}
@media(max-width:345px){#strength input{width:38px}#strength{font-size:10px}#period{gap:3px}}
#tabs{display:flex;align-items:center;gap:14px;flex-shrink:0;border-right:1px solid var(--rule);padding-right:20px}
#tabs button{padding:5px 0;color:#586562}
#tabs button[aria-selected=true]{color:#155c47;text-decoration:underline;text-underline-offset:5px;font-weight:600}
#ribbon{justify-content:flex-start;gap:20px}
#strength{margin-left:auto}
#layers button:nth-child(4){border:0;padding-left:0}
#layers button[data-layer=windows] i,#layers button[data-layer=used] i{height:9px;width:14px}
#layers button[data-layer=windows].missing i,#layers button[data-layer=used].missing i{background:white}
#appRail{display:flex;position:absolute;top:var(--above);left:3.25%;right:3.25%;height:32px;align-items:center}
#appRail button{font-size:13px;color:#23614e;padding:0}
#appRail>button{position:absolute;font-size:21px;width:26px}
#nextApps{right:0}
#appList{flex:1;display:flex;justify-content:center;margin:0 31px;font-size:12px;color:var(--sub)}
#appList button{flex:1 1 0;display:flex;align-items:center;justify-content:center;gap:5px;position:relative;min-width:0;height:32px;padding:0 4px 6px}
#appList button::after{content:"";position:absolute;bottom:0;width:32px;height:7px;background:#316e59}
#appList b{font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
#appList span{color:#54665f;font-size:11px;flex-shrink:0;white-space:nowrap}
body[data-view=tree] .dashKey,body[data-view=tree] .flowKey,body[data-view=channels] .flowKey,body[data-view=traffic] .dashKey{display:none}
body[data-view=tree] #count{display:none}
#notice{top:calc(var(--above) + 35px)}
#coverage,#guide,#detail,#tip{z-index:3}
@media(max-width:1310px){#ribbon{gap:12px;font-size:12px}#tabs{gap:11px;padding-right:12px}#layers{gap:9px}#layers button{gap:4px}#layers i{width:13px}input[type=range]{width:78px}}
@media(min-width:756px) and (max-width:1120px){#ribbon{flex-wrap:wrap;gap:0;min-height:68px}#layers{order:3;flex-basis:100%;justify-content:flex-start;gap:17px}#tabs{border:0}#strength{position:static}}
@media(max-width:755px){#ribbon{gap:0;display:flex;flex-wrap:wrap;min-height:68px}#layers{display:flex;flex-basis:100%;gap:10px;justify-content:flex-start}#tabs{border:0;gap:15px;padding:0}#appList button{font-size:12px}#appList span{font-size:10px}}
@media(max-width:600px){#layers{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:thin;gap:10px}#layers button{flex-shrink:0}#tabs{font-size:12px}#ribbon{min-height:63px}#rangeInfo{max-width:116px}#appList button{font-size:11px}}
@media(max-width:410px){#tabs{gap:13px}#layers{gap:8px}#layers i{width:10px}#appList span{font-size:9px}#rangeInfo{max-width:90px}}

#appRail{align-items:stretch;justify-content:space-between}
#appList{margin:0;position:relative;align-items:center}
#appList button{position:absolute;font:500 12px/1 Arial,sans-serif;gap:4px;padding:0 4px 4px;box-sizing:border-box}
#appList button::after{width:19px;height:4px;left:calc(50% - 9.5px)}
#appList button:hover::after,#appList button:focus-visible::after{background:#103f31;height:6px}
#appList span{font-size:11px}
#appNav{display:flex;width:112px;align-items:center;justify-content:flex-end}
#appNav button{position:static;font-size:20px;min-width:22px;min-height:24px}
#appNav #allApps{font-size:12px;padding:0 5px}
#appDirectory{width:min(820px,93vw);padding:18px 22px 22px;border:1px solid #90a39a;color:var(--ink);background:#fff}
#appDirectory::backdrop{background:rgb(27 54 42 / .16)}
#appDirectory h2{font-size:16px}
#appGrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(205px,100%),1fr));gap:0 18px;max-height:64vh;overflow:auto;margin-top:10px}
#appGrid button{display:flex;align-items:flex-start;flex-direction:column;gap:2px;text-align:left;white-space:normal;overflow-wrap:anywhere;border-top:1px solid var(--rule);padding:8px 3px;color:#21624e;font-size:13px}
#appGrid span{color:var(--sub);font-size:11px}
#appRail:not([hidden]) + #appDirectory + #notice{top:calc(var(--above) + 49px)}
@media(max-width:600px){#appList button{font-size:11px}#appList span{font-size:10px}#appNav{width:94px}#appNav #allApps{font-size:11px;padding:0 2px}}

#pastMode,#memoryMode{font:inherit;color:var(--green);white-space:nowrap;text-decoration:underline;text-underline-offset:3px}
@media(max-width:1120px){#pastMode,#memoryMode{margin-left:12px}}
@media(max-width:600px){#pastMode,#memoryMode{order:4;margin:0 0 4px;font-size:11px}}
</style></head>
<body><main>
<canvas id="map" aria-label="Live process graph. Drag to pan and scroll to zoom. Search by name or PID and use Enter to inspect matches."></canvas>
<header>
<div class="brand"><h1>Daemon Swarm</h1><span id="live">Starting</span><span id="count"></span></div>
<div id="period" role="group" aria-label="Communication window"><button class="on" data-sec="5" aria-pressed="true">Live</button><button data-sec="60" aria-pressed="false">1 min</button><button data-sec="300" aria-pressed="false">5 min</button><button data-sec="1800" aria-pressed="false">30 min</button><label id="speed" title="Display refresh interval"><span>Refresh</span><select id="rate" aria-label="Display refresh interval"><option value="1000">1s</option><option value="3000">3s</option><option value="5000" selected>5s</option><option value="10000">10s</option></select></label></div>
<nav><input id="search" type="search" placeholder="Find process or PID" aria-label="Find process or PID" spellcheck="false" autocomplete="off">
<button id="pause" title="Space">Pause</button><button id="full">Full screen</button>
<button id="cov">Coverage</button><button id="about" title="Guide (?)">Guide</button></nav>
</header>
<div id="ribbon">
<div id="tabs" role="tablist" aria-label="Network">
<button role="tab" data-view-id="tree" aria-selected="true">Process tree</button>
<button role="tab" data-view-id="channels" aria-selected="false">Channels</button>
<button role="tab" data-view-id="traffic" aria-selected="false">Traffic</button>
<button role="tab" data-view-id="all" aria-selected="false">All</button>
</div>
<div id="layers" role="group" aria-label="Visible layers"></div>
<button id="memoryMode" hidden aria-expanded="false">Expand memory</button>
<button id="pastMode" hidden aria-expanded="false">Expand past</button>
<label id="strength" title="Attraction between processes with observed connections or traffic. Zero restores the family layout.">Clustering <input id="cluster" type="range" min="0" max="100" value="60" step="5" aria-label="Communication clustering"><output id="amount" for="cluster">60%</output></label>
</div>
<div id="appRail" hidden><div id="appList"></div><div id="appNav" hidden><button id="prevApps" aria-label="Previous apps">‹</button><button id="allApps" aria-haspopup="dialog">All</button><button id="nextApps" aria-label="Next apps">›</button></div></div>
<dialog id="appDirectory" aria-labelledby="directoryName"><div class="line"><h2 id="directoryName"></h2><button class="close" id="closeDirectory" aria-label="Close app list">×</button></div><div id="appGrid"></div></dialog>
<div id="notice"  role="status"></div>
<section id="detail" hidden><h2 id="name"></h2><p id="summary"></p>
<div id="peers" hidden></div><div id="inspect"><button id="parent"></button><button id="focus">Center</button><button id="clear">Unpin</button></div>
</section>
<footer><div class="legend"><span><i class="point"></i>Area · memory</span><span><i class="active"></i>Ring · CPU</span><span class="dashKey"><i class="dash"></i>Inferred</span><span class="flowKey"><i class="flow"></i>Measured</span></div>
<span id="rangeInfo"></span>
<div class="tools"><button id="labels" aria-pressed="true" class="on" title="L">Labels</button><button id="quiet" title="H">Hide controls</button>
<button id="out" aria-label="Zoom out">−</button><button id="scale" title="Reset view (0)">100%</button><button id="in" aria-label="Zoom in">+</button></div></footer>
<button id="return">Show controls</button>
<div id="tip" hidden><b></b><div></div></div>

<section id="coverage" hidden>
<div class="line"><h2>Coverage</h2><button id="covClose" class="close" aria-label="Close coverage">×</button></div>
<dl><dt>Collector</dt><dd id="mode">Starting</dd><dt>Local TCP table</dt><dd id="sockets"></dd>
<dt>Resource scan</dt><dd id="objects"></dd></dl>
<p id="stats"></p>
<dl><dt id="networkLabel">TCP &amp; UDP events</dt><dd id="networkState"></dd><dt id="localLabel">ALPC events</dt><dd id="alpcState"></dd></dl>
<dl><dt>Desktop</dt><dd id="desktopSource">Starting</dd><dt>App windows</dt><dd id="winState">Starting</dd><dt>Foreground input</dt><dd id="inputState">Starting</dd></dl>
<p>Input is estimated from fresh session input while a window stays in front. Pointer movement can count. Brief switches may be missed.</p>
<p id="totals"  hidden></p><p id="loss"></p>
<p id="hint">For broader access on Windows, restart from a normal terminal with <b>--admin</b>. Only the collector requests elevation.</p>
<p id="objectNote">Handle snapshots are staggered within each scan of the current Windows session. Busy pipes, protected processes and short-lived objects can be missed. Select a process in the tree for its scan status.</p>
<p id="flowNote">Listening means the event trace opened. Only matched send and receive events with visible local owners appear.</p>
</section>
<section id="guide"  hidden>
<div class="line"><h2>Reading the swarm</h2><button id="close" class="close" aria-label="Close guide">×</button></div>
<p><b>Process tree</b> groups related processes. <b>All</b> overlays all communication on that tree.</p>
<p><b>Channels</b> shows local TCP, pipes, shared resources and, on Linux and macOS, Unix sockets. Green squares mark current owners of app windows reported by the desktop. Window visibility and minimized apps vary by platform. Click an app name to pin its process. Counts appear for apps with multiple windows. Hover over a name to trace its line. When two rows fill up, use the arrows or open the full list with <b>All</b> beside them.</p>
<p><b>Traffic</b> shows matched events or sampled byte changes. The time beside an app shows how long ago input was detected. Green squares mark estimated input recipients in the chosen interval, even if tracing is unavailable. Where supported, we look for fresh input while the same window or app stays in front across two samples. This can include mouse movement or automated input and miss quick focus switches. No keys, pointer positions or window titles are recorded.</p>
<p><b>One dot per process.</b> Area above a small minimum scales with resident memory. Hollow circles mean unknown memory. The ring reflects CPU use, with 100% equal to one busy core.</p>
<p><b>Toggle layers</b> along the top. Green branches trace the largest families. Gray lines connect parents and a sample of siblings. Process colors identify families. The color of a curved line identifies its channel.</p>
<p><b>Arrows</b> show direction. Width grows with matched events on Windows or incoming bytes on paired local sockets elsewhere. Click a curve to inspect its evidence and byte totals where available. Timing and matching are estimates. Select a process for its connections and parent.</p>
<p>Plain curves mark observed sockets or pipe endpoints. Dashes indicate inferred holders. Pipe read and write roles in the inspector describe access, not measured traffic. Gold diamonds mark shared memory. Hollow diamonds group objects with identical or nested sets of holders. Use Expand memory to separate them. Shared handles alone cannot establish traffic.</p>
<p><b>Live</b> shows the latest socket and handle snapshots plus five seconds of transfers (ten at the 10s refresh setting). Longer windows include earlier links and dashed circles for processes no longer visible. The tree always represents the current sample. Faint plain lines are past observations. Dense traffic uses fine lines. Hover or select a link to see its direction and volume. With more than 40 past processes, repeated names are grouped by default. Choose Expand past to inspect individual PIDs. Live processes and foreground input recipients stay separate.</p>
<p><b>Clustering</b> pulls active peers closer according to observed traffic, with a weaker pull from open TCP and confirmed pipe endpoints. All channels influence it even when hidden. Set it to zero to restore the family layout.</p>
<p>History stays in memory up to 30 minutes. Pause freezes the display while collection continues. See Coverage for permission limits. Split, merged, missing and repeated events can affect the results.</p>
<p>Drag the graph to pan. Scroll to zoom. <b>0</b> fits the graph. <b>/</b> searches. Enter cycles through matches. <b>Space</b> pauses. <b>L</b> toggles labels. <b>H</b> hides controls.</p>
<p>Refresh sets the display interval. The default is five seconds. Use 10s for a lighter display on busy machines. The display sleeps in hidden tabs while local history continues. TCP sockets are sampled every few seconds and shared resources about every 16–20 seconds. Short jobs and connections can be missed. Dashes indicate unavailable values. Shared memory can be counted more than once.</p>
</section>
</main>
<script>

'use strict';
const $=id=>document.getElementById(id),cv=$('map');
let c=cv.getContext('2d');
const blue='#4169ae';
const hues=[blue,'#86569d','#cf6556','#d7ab46'];
const clamp=(x,l,h)=>Math.max(l,Math.min(x,h));
const nodes=new Map(),labelBoxes=[];
let W,H,cx,cy,rx,ry,dpr,scale=1,dx=0,dy=0,started=false;
let selected=null,hot=null,query='',paused=false,quiet=false,labels=true,offline=false,epoch=0;
let active=[],rank=[],ties=[],anchors=[],topY,bottomY,unit=1,baseline=1,reference=0;
function hash(s){
 let x=2166136261;
 for(let i=0;i<s.length;i++)x=Math.imul(x^s.charCodeAt(i),16777619);
 x=Math.imul(x^(x>>>16),0x7feb352d);x=Math.imul(x^(x>>>15),0x846ca68b);return ((x^(x>>>16))>>>0)/4294967296;
}
const pretty=n=>n.name.replace(/\.exe$/i,'');
const memory=r=>r==null?'—':r>=1073741824?(r/1073741824).toFixed(2)+' GiB':(r/1048576).toFixed(1)+' MiB';
const cpu=n=>n.cpu==null?'—':n.cpu.toFixed(1)+'%';
const matches=n=>!query||n.name.toLowerCase().includes(query)||
 (n.members?n.members.some(p=>String(p.pid).includes(query)):String(n.pid).includes(query));


const sx=n=>cx+dx+scale*n.x*rx, sy=n=>cy+dy+scale*n.y*ry;
function radius(n){return n.rad*scale}
function calibrate(){
 if(active.length){
   const sum=active.reduce((s,n)=>s+(n.mem||0)/1073741824,0);
   const largest=active.reduce((s,n)=>Math.max(s,n.mem||0),0)/1073741824;
   const goal=Math.max(3,sum,largest*12);
   if(!reference||goal>reference*1.22||goal<reference*.55)reference=goal;
 }
 unit=Math.sqrt(.155*rx*ry/(reference||1));
 baseline=clamp(Math.sqrt(rx*ry/Math.max(active.length,1))*.082,.45,3.1);
}
function measure(n){
 return Math.sqrt(baseline*baseline+unit*unit*(n.mem||0)/1073741824);
}
const platform='__HOST_OS__',sampled=platform!=='Windows';
const palette={family:['Families','#30755e'],parent:['Parents','#515a64'],siblings:['Siblings','#acb5bc'],tcp:['TCP','#305fae'],pipe:['Pipes','#844ca2'],section:['Shared memory','#b88722'],udp:['UDP','#137e84'],alpc:['ALPC','#c85440'],windows:['App windows','#30755e'],used:['Foreground input','#30755e']};
const inferred=k=>k==='inherited'||k==='inherited_to'||k==='unix_shared';
const layerOf=k=>k==='unix_shared'?'unix':k==='inherited'||k.endsWith('_to')?'pipe':k==='tcpio'?'tcp':k;
const modes={
 tree:['family','parent','siblings'],
 channels:['windows','tcp','pipe','section'],
 traffic:['used','tcp','udp','alpc'],
 all:['family','parent','siblings','tcp','pipe','section','udp','alpc']
};
if(sampled){
 delete palette.alpc;
 if(platform==='Linux')delete palette.udp;
 palette.unix=['Unix sockets','#52788e'];
 modes.channels.push('unix');
 modes.all.push('unix');
 for(const k of ['all','traffic'])modes[k]=modes[k].filter(v=>v in palette);
}
const choices=Object.fromEntries(Object.entries(modes).map(([key,list])=>[key,new Set(list)]));
let view='tree',visible=choices.tree,desktop={},apps=[],rail=[],page=0;
const windowsByKey=new Map(),recentByKey=new Map();
const appLayer=()=>view==='channels'?'windows':view==='traffic'?'used':null;
const viewEdge=e=>view==='all'||view==='channels'&&!e.flow||view==='traffic'&&e.flow;
const inRail=n=>view==='channels'?windowsByKey.has(n.key):view==='traffic'&&recentByKey.has(n.key);
const appTag=n=>{
 if(view==='channels'&&windowsByKey.has(n.key)){
   const count=windowsByKey.get(n.key);return count+' app window'+(count===1?'':'s');
 }
 if(view==='traffic'&&recentByKey.has(n.key)){
   const age=recentByKey.get(n.key);
   return 'Foreground input '+(age?timeLabel(age)+' ago':'just now');
 }
 return '';
};
function showView(id){
 view=id;visible=choices[id];page=0;
 document.body.dataset.view=id;
 for(const b of document.querySelectorAll('[data-view-id]')){
   const selected=b.dataset.viewId===id;
   b.setAttribute('aria-selected',selected);b.tabIndex=selected?0:-1;
 }
 for(const [k,b] of switches){
   b.hidden=!modes[id].includes(k);
   b.setAttribute('aria-pressed',visible.has(k));
 }
 hover(null);filterLayers();
}
function setupViews(){
 const tabs=[...document.querySelectorAll('[data-view-id]')];
 tabs.forEach((b,i)=>{
   b.onclick=()=>showView(b.dataset.viewId);
   b.onkeydown=e=>{
     const direction=e.key==='ArrowLeft'?-1:e.key==='ArrowRight'?1:0;
     if(direction){
       e.preventDefault();
       const btn=tabs[(i+direction+tabs.length)%tabs.length];
       btn.focus();btn.click();
     }
   };
 });
 $('allApps').onclick=listApps;
 $('closeDirectory').onclick=()=>$('appDirectory').close();
 $('appDirectory').onkeydown=e=>e.stopPropagation();
 $('appDirectory').onclick=e=>{if(e.target===$('appDirectory'))$('appDirectory').close()};
 $('prevApps').onclick=()=>{page--;updateRail();draw()};
 $('nextApps').onclick=()=>{page++;updateRail();draw()};
 showView('tree');
}
function desktopData(d,index,previous=lastPositions){
 desktop=d||{};
 windowsByKey.clear();recentByKey.clear();
 for(const [key,count] of desktop.windows||[])if(nodes.has(key))windowsByKey.set(key,count);
 for(const [key,pid,name,age] of desktop.used||[]){
   recentByKey.set(key,age);
   if(index.has(key))continue;
   const seed=hash(key),r=.87;
   const [x,y]=previous.get(key)||[Math.cos(seed*6.283)*r,Math.sin(seed*6.283)*r];
   const n={key,pid,name,seed,past:true,x,y,rad:3.6,links:[],kids:[]};
   index.set(key,n);space.set(key,n);lastPositions.set(key,[x,y]);
 }
 $('desktopSource').textContent=desktop.source||platform;
 $('winState').textContent=desktop.windowState==='sampled'?windowsByKey.size+(windowsByKey.size===1?' process':' processes'):desktop.windowState||'unavailable';
 $('inputState').textContent=desktop.inputState==='sampling'?recentByKey.size+(recentByKey.size===1?' process':' processes'):desktop.inputState||'unavailable';
}
// Size labels by their text, reserving a clear path through the gaps in the
// lower row for each upper connector. Coordinates are shared with the canvas.
const measureRail=document.createElement('canvas').getContext('2d');
let appPages=[],railHover=null;
function arrangeApps(list,available,twoRows){
 const first=twoRows?Math.ceil(list.length/2):list.length;
 const cells=[],last=[null,null];
 for(let i=0;i<list.length;i++){
   const row=twoRows?i%2:0;
   const item=list[twoRows?(row?first:0)+Math.floor(i/2):i];
   const prev=cells[i-1],same=last[row];
   let x=item.w/2;
   if(prev)x=Math.max(x,prev.x+(twoRows?Math.max(prev.w,item.w)/2+2:(prev.w+item.w)/2));
   if(same)x=Math.max(x,same.x+(same.w+item.w)/2);
   const cell={...item,x,row};
   if(x+item.w/2>available)return null;
   cells.push(cell);last[row]=cell;
 }
 const free=available-cells.at(-1).x-cells.at(-1).w/2;
 cells.forEach((v,i)=>{v.x+=free*(i+.5)/cells.length});
 return {twoRows,cells:cells.sort((a,b)=>a.row-b.row||a.x-b.x)};
}
function fitApps(list,available){
 const single=arrangeApps(list,available,false);
 if(single)return single;
 return bottomY-topY>=310?arrangeApps(list,available,true):null;
}
function splitApps(list,width){
 const pages=[];
 for(let i=0;i<list.length;){
   let fit=null;
   // At most two lines of labels, each at least 40 px wide.
   for(let n=Math.min(list.length-i,2*Math.ceil(width/40));n>0&&!fit;n--){
     fit=fitApps(list.slice(i,i+n),width);
   }
   if(!fit)fit=arrangeApps([{...list[i],w:width}],width,false);
   pages.push(fit);i+=fit.cells.length;
 }
 return pages;
}
function pinApp(key){
 const n=nodes.get(key)||space.get(key);
 if(!n)return;
 const where=appPages.findIndex(p=>p.cells.some(v=>v.n.key===key));
 if(where>=0&&page!==where){page=where;updateRail()}
 railHover=null;select(n);
 if(!inMap(sx(n),sy(n)))center(n);
}
function listApps(){
 const box=$('appDirectory'),list=$('appGrid');
 list.replaceChildren();
 $('directoryName').textContent=(view==='channels'?'App windows':'Foreground input')+' · '+apps.length;
 for(const n of apps){
   const b=document.createElement('button'),name=document.createElement('b'),meta=document.createElement('span');
   name.textContent=pretty(n);meta.textContent='PID '+n.pid+' · '+appTag(n);
   b.append(name,meta);b.onclick=()=>{box.close();pinApp(n.key)};
   list.append(b);
 }
 box.showModal();list.scrollTop=0;
}
function updateRail(){
 rail=[];apps=[];appPages=[];
 const layer=appLayer(),bar=$('appRail'),items=$('appList');
 bar.hidden=quiet||!visible.has(layer);
 if(bar.hidden){railHover=null;return}
 const windows=layer==='windows',duplicates=new Map();
 for(const key of (windows?windowsByKey:recentByKey).keys()){
   const n=nodes.get(key)||space.get(key);
   if(n){
     apps.push(n);
     const name=pretty(n).toLowerCase();
     duplicates.set(name,(duplicates.get(name)||0)+1);
   }
 }
 if(windows)apps.sort((a,b)=>a.name.localeCompare(b.name)||a.pid-b.pid);
 const width=Math.floor(W*.935),compact=W<=600;
 const font=compact?11:12,meta=compact?10:11;
 const labels=apps.map(n=>{
   const name=pretty(n),count=windowsByKey.get(n.key),ago=recentByKey.get(n.key);
   const label=name+(duplicates.get(name.toLowerCase())>1?' #'+n.pid:'');
   const tag=windows?(count>1?'×'+count:''):(ago?timeLabel(ago):'now');
   measureRail.font='500 '+font+'px Arial';
   const textWidth=measureRail.measureText(label).width;
   measureRail.font=meta+'px Arial';
   const tagWidth=tag?measureRail.measureText(tag).width+4:0;
   const w=clamp(Math.ceil(textWidth+tagWidth+16),40,compact?139:208);
   return {n,label,tag,w};
 });
 const fit=labels.length&&fitApps(labels,width);
 const controls=labels.length&&!fit;
 const usable=controls?Math.max(50,width-(compact?94:112)):width;
 $('appNav').hidden=!controls;
 if(!labels.length){
   items.replaceChildren();items.dataset.content='';bar.style.height='30px';
   const state=windows?desktop.windowState:desktop.inputState;
   items.textContent=state==='starting'?'Checking desktop…':state==='unavailable'||!state?'Desktop activity unavailable':windows?'No app windows detected':'No foreground input in this interval';
   return;
 }
 appPages=fit?[fit]:splitApps(labels,usable);
 if(page<0)page=appPages.length-1;
 if(page>=appPages.length)page=0;
 const {cells,twoRows}=appPages[page];
 $('allApps').textContent='All '+labels.length;
 $('allApps').title='Show all apps · page '+(page+1)+' of '+appPages.length;
 const h=twoRows?24:29;
 bar.style.height=(twoRows?h*2:h)+'px';
 const content=JSON.stringify([layer,...cells.map(v=>v.n.key)]);
 if(items.dataset.content!==content||items.children.length!==cells.length){
   items.replaceChildren();items.dataset.content=content;railHover=null;
   for(const {n} of cells){
     const b=document.createElement('button'),label=document.createElement('b'),tag=document.createElement('span');
     b.append(label,tag);b.onclick=()=>pinApp(n.key);
     b.onpointerenter=()=>{railHover=n.key;draw()};
     b.onpointerleave=()=>{railHover=null;draw()};
     items.append(b);
   }
 }
 cells.forEach(({n,label,tag,x,row,w},i)=>{
   const b=items.children[i];
   b.title=pointName(n)+' · '+appTag(n);
   b.setAttribute('aria-label',b.title);
   b.style.cssText='top:'+row*h+'px;left:'+(x-w/2)+'px;width:'+w+'px;height:'+h+'px';
   if(b.firstChild.textContent!==label)b.firstChild.textContent=label;
   if(b.lastChild.textContent!==tag)b.lastChild.textContent=tag;
   b.lastChild.hidden=!tag;
   rail.push([n,W*.0325+x,topY+(row+1)*h,topY+(twoRows?h*2:h)]);
 });
}
function appLines(focus){
 for(const [n,x,y,base] of rail){
   const u=sx(n),v=sy(n);
   if(v<base||v>bottomY||u<0||u>W)continue;
   const dy=(v-base)*.5;
   c.beginPath();c.moveTo(x,y);c.lineTo(x,base);c.bezierCurveTo(x,base+dy,u,v-dy,u,v);
   stroke('#17694f',focus===n?2.7:1.45,focus?(focus===n?.97:.12):rail.length>20?.49:.7);
 }
}

function markApps(focus,dim){
 if(!visible.has(appLayer()))return;
 for(const n of apps){
   const x=sx(n),y=sy(n),r=radius(n);
   const side=clamp(r*.82,2.4,8),d=Math.max(0,(r-side*.55)*.64);
   c.globalAlpha=dim(n)?.28:1;
   c.fillStyle='#fff';c.fillRect(x+d-side/2-.7,y-d-side/2-.7,side+1.4,side+1.4);
   c.fillStyle='#166549';c.fillRect(x+d-side/2,y-d-side/2,side,side);
 }
}
function viewStatus(){
 const n=links.length,span=windowSec===5?'live':packet?timeLabel(packet.span):'';
 if(view==='tree')return active.length+' processes';
 if(ipcError)return 'Link data unavailable';
 if(view==='traffic'&&!n&&!events.some(available))return 'Traffic unavailable · see Coverage';
 if(view==='traffic'&&!n)return 'No matched transfers · '+span;
 return n+(n===1?' link':' links')+(collapsed.size?' · '+collapsed.size+' past in '+pastGroups.length+' groups':'')+' · '+span+(packet?.limited?' · limited':'');
}


let cover={},windowSec=5,packet=null,links=[],allLinks=[],extras=[],springPairs=[],lastPositions=new Map(),ipcError=false;
const space=new Map(),switches=new Map();
const events=['tcpio','udp','alpc'];
const types={unix:'Unix socket',tcp:'TCP',tcpio:'TCP',pipe:'Pipe',inherited:'Inferred pipe',pipe_to:'Pipe (writer to reader)',inherited_to:'Inferred pipe (writer to reader)',unix_shared:'Inferred Unix socket',section:sampled?'Shared memory':'Named section',udp:'UDP',alpc:'ALPC'};
const timeLabel=s=>s<60?Math.round(s*10)/10+'s':Math.floor(s/60)+'m '+Math.floor(s%60)+'s';
const connections=n=>n+' connection'+(n===1?'':'s');
const pointName=n=>pretty(n)+(n.members?' ×'+n.members.length:n.pid?' · '+n.pid:'');
function isPresent(k){
 if(k==='windows')return desktop.windowState==='sampled';
 if(k==='used')return desktop.inputState==='sampling';
 if(k==='tcp')return view==='traffic'?available('tcpio'):view==='channels'?available('tcp'):available('tcp')||available('tcpio');
 return available(k);
}
function setupLayers(){
 for(const [k,[text,color]] of Object.entries(palette)){
   const btn=document.createElement('button'),swatch=document.createElement('i');
   btn.append(swatch,text);btn.dataset.layer=k;btn.style.setProperty('--swatch',color);
   btn.setAttribute('aria-pressed','true');
   btn.onclick=()=>{
     if(visible.has(k))visible.delete(k);else visible.add(k);
     btn.setAttribute('aria-pressed',visible.has(k));
     hover(null);filterLayers();
   };
   $('layers').append(btn);switches.set(k,btn);
 }
 $('cluster').onchange=()=>{
   layoutInput=false;
   pull(12);packProcesses();positionExtras();draw();
 };
 $('cluster').oninput=()=>{
   $('amount').textContent=$('cluster').value+'%';
   layoutInput=true;requestPaint();
 };
 for(const b of document.querySelectorAll('[data-sec]'))b.onclick=()=>{
   if(+b.dataset.sec===windowSec)return;
   windowSec=+b.dataset.sec;
   for(const v of document.querySelectorAll('[data-sec]')){
     v.classList.toggle('on',v===b);v.setAttribute('aria-pressed',v===b);
   }
   epoch++;clearTimeout(pollID);poll();
 };
 $('cov').onclick=()=>{
   $('guide').hidden=true;
   $('coverage').hidden=!$('coverage').hidden;
 };
 $('covClose').onclick=()=>{$('coverage').hidden=true};
}

// An anchored spring between live owners, normalized by total attraction at hubs.
// The display filters never change this field. Named sections and inferred pipes
// do not count as evidence of exchanges.
function springField(){
 const field=new Map();
 for(const n of active)n.mass=0;
 for(const e of allLinks){
   if(e.a.past||e.b.past||e.kind==='section'||inferred(e.kind))continue;
   const a=e.a.key<e.b.key?e.a:e.b,b=a===e.a?e.b:e.a;
   const id=e.pair;
   let f=field.get(id);
   if(!f){f={a,b,id,volume:0,base:0};field.set(id,f)}
   if(e.flow)f.volume+=sampled?1+e.seconds/1024:e.count;
   else if(e.open)f.base=Math.max(f.base,e.kind==='tcp'?.36:.2);
 }
 springPairs=[];
 for(const f of field.values()){
   f.weight=f.volume?Math.min(2.6,.46+.285*Math.log1p(f.volume)):f.base;
   if(!f.weight)continue;
   f.a.mass+=f.weight;f.b.mass+=f.weight;
   springPairs.push(f);
 }
}
function attract(){
 const gain=+$('cluster').value/100;
 for(const n of active){
   n.fx=(n.homeX-n.tx)*.115;n.fy=(n.homeY-n.ty)*.115;
 }
 if(gain)for(const {a,b,weight} of springPairs){
   const u=b.tx-a.tx,v=b.ty-a.ty;
   const x=rx*u,y=ry*v,d=Math.sqrt(x*x+y*y)||1;
   const stretch=Math.max(0,1-(a.rad+b.rad+25)/d);
   const force=weight*.17*gain*stretch;
   const m=force/Math.max(1,a.mass/2.7),n=force/Math.max(1,b.mass/2.7);
   a.fx+=m*u;a.fy+=m*v;b.fx-=n*u;b.fy-=n*v;
 }
 for(const n of active){
   const f=Math.max(1,Math.hypot(n.fx,n.fy)/.11);
   n.tx+=n.fx/f;n.ty+=n.fy/f;
 }
}
let targetsChanged=true;
function pull(steps,finish=4){
 targetsChanged=true;
 if(!active.length)return;
 settle(steps,true);
 settle(finish);
}
let placementChanged=true,priorForces=new Map(),fullSolve=true;
function updatePlacement(){
 // Only meaningful changes to the forces require solving the layout again.
 const forces=new Map();
 let change=false;
 for(const f of springPairs){
   const key=f.id;
   const band=Math.round(f.weight*6);
   if(priorForces.get(key)?.band!==band&&f.a.x!=null&&f.b.x!=null)change=true;
   forces.set(key,{band,a:f.a,b:f.b});
 }
 // Reuse the last settled positions for incremental updates. New layouts
 // and large topology changes still get a full solve.
 const modest=!fullSolve&&additions.length<=Math.max(8,active.length*.025);
 // Links that disappear with a process do not move its surviving neighbors.
 if(!change)for(const [id,f] of priorForces){
   if(!forces.has(id)&&!f.a.dead&&!f.b.dead){change=true;break}
 }
 if(modest&&additions.length)seedChildren();
 if(change||fullSolve||(!modest&&placementChanged)){
   if(fullSolve||Math.abs(forces.size-priorForces.size)>Math.max(20,forces.size*.25))pull(10);
   else pull(3,4);
 }
 priorForces=forces;placementChanged=false;fullSolve=false;
 packProcesses(modest&&!targetsChanged);
 additions=[];
}
// Root new subtrees at the prior displayed position of a surviving
// parent. Visit parents first even if the process list came in reverse.
let additions=[];
function seedChildren(){
 const fresh=new Set(additions);
 const queue=additions.filter(n=>!fresh.has(n.parent));
 for(let i=0;i<queue.length;i++){
   const n=queue[i],p=n.parent;
   if(p){
     const x=fresh.has(p)?p.tx:p.x,y=fresh.has(p)?p.ty:p.y;
     const angle=6.283*n.seed,d=n.rad+p.rad+9;
     n.homeX=n.tx=clamp(x+d*Math.cos(angle)/rx,-.98,.98);
     n.homeY=n.ty=clamp(y+d*Math.sin(angle)/ry,-.98,.98);
   }
   for(const child of n.kids)if(fresh.has(child))queue.push(child);
 }
 if(queue.length===additions.length)additions=queue;
}
function graph(data){
 packet=data;coverage(data.coverage);
 const index=new Map(nodes);
 space.clear();
 const previous=lastPositions;
 lastPositions=new Map(active.map(n=>[n.key,[n.x??n.tx,n.y??n.ty]]));
 for(const [key,pid,name] of data.people){
   if(index.has(key))continue;
   const seed=hash(key),r=.56+.39*hash(key+'last');
   const [x,y]=previous.get(key)||[Math.cos(seed*6.283)*r,Math.sin(seed*6.283)*r];
   const n={key,pid,name,seed,past:!!pid,resource:!pid,x,y,rad:pid?3.6:4.5,links:[],kids:[]};
   index.set(key,n);space.set(key,n);
   if(pid)lastPositions.set(key,[x,y]);
 }
 desktopData(data.desktop,index,previous);
 allLinks=[];
 const parallel=new Map();
 for(const [left,right,count,seconds,open,ago,kind] of data.edges){
   const a=index.get(left),b=index.get(right);
   if(!a||!b||a===b)continue;
   const pair=left<right?left+'|'+right:right+'|'+left;
   const key=kind+'|'+left+'|'+right,flow=events.includes(kind);
   const item={key,pair,a,b,count,seconds,open,ago,kind,flow,layer:layerOf(kind),bend:0};
   allLinks.push(item);
   const first=parallel.get(pair);
   if(!first)parallel.set(pair,item);
   else if(Array.isArray(first))first.push(item);
   else parallel.set(pair,[first,item]);
 }
 for(const group of parallel.values()){
   if(!Array.isArray(group)){
     group.bend=hash(group.a.key+group.b.key)>.5?.16:-.16;
     continue;
   }
   group.sort((a,b)=>a.key.localeCompare(b.key));
   group.forEach((e,i)=>{
     e.bend=(i-(group.length-1)/2)*.34*(e.a.key>e.b.key?1:-1);
   });
 }
 springField();
 updatePlacement();
 filterLayers();
}
// Group only the visible history. The original process keys, measured links,
 // and the forces between live processes are left intact.
let expandedPast=false,collapsed=new Map(),density=new Map(),pastGroups=[];
const pastButton=$('pastMode');
pastButton.onclick=()=>{
 expandedPast=!expandedPast;
 hover(null);filterLayers();
};
function groupPast(edges){
 collapsed.clear();pastGroups=[];
 const past=new Set(),names=new Map();
 for(const e of edges){
   if(e.a.past&&!recentByKey.has(e.a.key))past.add(e.a);
   if(e.b.past&&!recentByKey.has(e.b.key))past.add(e.b);
 }
 if(past.size>40)for(const n of past){
   const name=sampled?n.name:n.name.toLowerCase();
   if(!names.has(name))names.set(name,[]);
   names.get(name).push(n);
 }
 let grouped=0;
 for(const [name,members] of names){
   if(members.length<2)continue;
   grouped+=members.length;
   if(expandedPast)continue;
   const key='past:'+name,seed=hash(key),r=.64+hash(key+'dist')*.29;
   const g={key,seed,name:members[0].name,members,past:true,links:[],kids:[],
     x:r*Math.cos(seed*6.283),y:r*Math.sin(seed*6.283),rad:5};
   space.set(key,g);pastGroups.push(g);
   for(const n of members)collapsed.set(n.key,g);
 }
 pastButton.hidden=!grouped;
 pastButton.textContent=expandedPast?'Group past':'Expand past';
 pastButton.title=grouped+' past processes with repeated names. Live processes stay separate.';
 pastButton.setAttribute('aria-expanded',String(expandedPast));
 pastGroups.sort((a,b)=>b.members.length-a.members.length||a.name.localeCompare(b.name));
 if(!collapsed.size)return edges;
 const combined=new Map(),out=[];
 for(const e of edges){
   const a=collapsed.get(e.a.key)||e.a,b=collapsed.get(e.b.key)||e.b;
   if(a===e.a&&b===e.b){out.push(e);continue}
   const key=JSON.stringify([e.kind,a.key,b.key]);
   const prev=combined.get(key);
   if(prev){
     prev.count+=e.count;prev.seconds+=e.seconds;prev.open+=e.open;
     prev.ago=Math.min(prev.ago,e.ago);prev.pairs++;
     if(e.sections)prev.sections+=e.sections;
   }else{
     const edge={...e,key,a,b,pairs:1,bend:.16};
     combined.set(key,edge);out.push(edge);
   }
 }
 return out;
}
// Keep raw objects and their scan counts intact. A grouped diamond holds
// one spoke per process with its own object count, never all-to-all links.
let expandedMemory=false;
const memoryButton=$('memoryMode');
memoryButton.onclick=()=>{expandedMemory=!expandedMemory;hover(null);filterLayers()};
function groupMemory(edges){
 const objects=new Map();
 for(const e of edges)if(e.kind==='section'&&e.b.resource){
   let list=objects.get(e.b);
   if(!list)objects.set(e.b,list=[]);
   list.push(e);
 }
 const groups=new Map();
 for(const [node,list] of objects){
   list.sort((a,b)=>a.a.key<b.a.key?-1:a.a.key>b.a.key?1:0);
   const key=JSON.stringify(list.map(e=>[e.a.key,e.open]));
   let group=groups.get(key);
   if(!group){
     group={owners:new Set(list.map(e=>e.a)),live:list.every(e=>e.open),parts:[]};
     groups.set(key,group);
   }
   group.parts.push({node,list});
 }
 // A subset belonging to several larger groups stays independent. Never
 // fold a historical subset into another object's present-day membership.
 const roots=[],byOwner=new Map();
 for(const g of [...groups.values()].sort((a,b)=>b.owners.size-a.owners.size)){
   let parent=null;
   if(g.live){
     let candidates=null;
     for(const n of g.owners){
       const a=byOwner.get(n);
       if(!a){candidates=null;break}
       if(!candidates||a.length<candidates.length)candidates=a;
     }
     if(candidates&&candidates.length<=64)for(const other of candidates){
       if(other.owners.size<=g.owners.size)continue;
       let fits=true;
       for(const n of g.owners)if(!other.owners.has(n)){fits=false;break}
       if(!fits)continue;
       if(parent){parent=null;break}
       parent=other;
     }
   }
   if(parent){
     parent.nested=true;
     for(const part of g.parts)parent.parts.push(part);
   }else{
     roots.push(g);
     if(g.live)for(const n of g.owners){
       if(!byOwner.has(n))byOwner.set(n,[]);
       byOwner.get(n).push(g);
     }
   }
 }
 const saved=objects.size-roots.length;
 memoryButton.hidden=!saved;
 memoryButton.textContent=expandedMemory?'Group memory':'Expand memory';
 memoryButton.setAttribute('aria-expanded',String(expandedMemory));
 memoryButton.title=objects.size+' shared objects in '+roots.length+' groups';
 if(!saved||expandedMemory)return edges;
 const out=edges.filter(e=>e.kind!=='section'||!e.b.resource);
 for(const g of roots){
   if(g.parts.length===1){for(const e of g.parts[0].list)out.push(e);continue}
   const first=g.parts[0].node;
   const hub={...first,key:'bundle:'+first.key,name:'Shared memory ×'+g.parts.length,
              sections:g.parts.length,holders:g.owners.size,nested:g.nested,links:[]};
   space.set(hub.key,hub);
   const spokes=new Map();
   for(const {list} of g.parts)for(const e of list){
     const prev=spokes.get(e.a);
     if(prev){prev.sections++;prev.ago=Math.min(prev.ago,e.ago)}
     else spokes.set(e.a,{...e,key:hub.key+'|'+e.a.key,b:hub,sections:1});
   }
   for(const e of spokes.values())out.push(e);
 }
 return out;
}
function filterLayers(){
 for(const [key,n] of space)if(n.members||n.sections)space.delete(key);
 for(const n of [...active,...space.values()])n.links=[];
 const relevant=allLinks.filter(viewEdge);
 links=groupPast(groupMemory(relevant.filter(e=>visible.has(e.layer))));
 const counts=new Map();
 for(const e of links){
   e.a.links.push(e);if(e.a!==e.b)e.b.links.push(e);
   counts.set(e.kind,(counts.get(e.kind)||0)+1);
 }
 // Put sparse layers on top of heavy traffic so a single TCP connection
 // can still be followed across a busy ALPC graph.
 if(links.length>120)links.sort((a,b)=>counts.get(b.kind)-counts.get(a.kind));
 density=counts;
 extras=[...space.values()].filter(n=>n.links.length||view==='traffic'&&visible.has('used')&&recentByKey.has(n.key));
 if(packet){
   const present=new Set(relevant.map(e=>e.layer));
   for(const [k,btn] of switches){
     if(['parent','siblings','family'].includes(k))continue;
     const inactive=!isPresent(k)&&!present.has(k);
     btn.classList.toggle('missing',inactive);
     btn.title=inactive?'Unavailable with current access. See Coverage.':palette[k][0]+' · '+links.filter(e=>e.layer===k).length+' shown';
   }
 }
 const byKey=new Map([...links,...extras].map(n=>[n.key,n]));
 const remap=n=>n?(nodes.get(n.key)||byKey.get(n.key)||collapsed.get(n.key)||null):null;
 selected=remap(selected);hot=remap(hot);
 if(!hot)$('tip').hidden=true;
 else $('tip').lastElementChild.textContent=describe(hot);
 const above=quiet?0:$('ribbon').getBoundingClientRect().bottom;
 if(Math.abs(above-topY)>.5)resize();
 else{positionExtras();updateRail()}
 status();details();draw();
}
// Springs express preferred positions. Pack the displayed disks separately so
// an attraction, a radius change or a refresh cannot push two dots together.
// All dimensions here are in pixels at 100% zoom.
const offsets=Array.from({length:480},(_,i)=>{
 const d=i?1.9*Math.sqrt(i)+.72*i+.012*i*i:0;
 return [d*Math.cos(i*2.399963),d*Math.sin(i*2.399963)];
});
function packingGrid(){
 const L=-rx,R=rx,T=Math.min(0,Math.max(-ry,topY+58-cy)),B=ry;
 const cell=clamp(Math.sqrt(rx*ry/Math.max(active.length,1)),6,24);
 const cols=Math.ceil((R-L)/cell)+2;
 const bins=[];
 function reserve(x,y,r){
   const disk={x,y,r};
   const l=Math.floor((x-r-L)/cell),h=Math.floor((x+r-L)/cell);
   const u=Math.floor((y-r-T)/cell),v=Math.floor((y+r-T)/cell);
   for(let j=u;j<=v;j++)for(let i=l;i<=h;i++)(bins[j*cols+i]??=[]).push(disk);
 }
 function free(x,y,r){
   if(x-r<L||x+r>R||y-r<T||y+r>B)return false;
   const l=Math.floor((x-r-L)/cell),h=Math.floor((x+r-L)/cell);
   const u=Math.floor((y-r-T)/cell),v=Math.floor((y+r-T)/cell);
   for(let j=u;j<=v;j++)for(let i=l;i<=h;i++){
     const b=bins[j*cols+i];
     if(!b)continue;
     for(let k=0;k<b.length;k++){
       const p=b[k],dx=x-p.x,dy=y-p.y,gap=p.r+r;
       if(dx*dx+dy*dy<gap*gap)return false;
     }
   }
   return true;
 }
 function place(n,x,y,r){
   x=clamp(x,L+r,R-r);y=clamp(y,T+r,B-r);
   const a=n.seed*6.283185,c=Math.cos(a),s=Math.sin(a);
   for(let i=0;i<offsets.length;i++){
     const u=offsets[i][0],v=offsets[i][1],xx=x+c*u-s*v,yy=y+s*u+c*v;
     if(free(xx,yy,r)){reserve(xx,yy,r);n.x=xx/rx;n.y=yy/ry;return true}
   }
   // When a hub is very full, test a repeatable sample of the entire map.
   for(let i=0;i<512;i++){
     const xx=L+r+(R-L-2*r)*((n.seed+i*.754877666)%1);
     const yy=T+r+(B-T-2*r)*((n.seed+i*.569840291)%1);
     if(free(xx,yy,r)){reserve(xx,yy,r);n.x=xx/rx;n.y=yy/ry;return true}
   }
   return false;
 }
 return {reserve,place,free};
}
function packProcesses(incremental=false){
 if(!active.length)return;
 const space=Math.sqrt(rx*ry/active.length);
 const gap=clamp(.39*space,.15,10);
 let changed=targetsChanged||additions.length>0;
 const order=[...active];
 for(const n of order){
   n.heat=n.target;
   n.halo=n.heat>.025?Math.min(2+2.3*n.heat,space*.21):0;
   n.outer=n.rad+n.halo;
   if(n.outer!==n.lastOuter)changed=true;

 }
 if(!changed)return;
 order.sort((a,b)=>b.outer-a.outer||a.seed-b.seed);
 // Reserve unchanged disks first. Only growing disks that collide and
 // brand-new arrivals have to search the grid. Fall back if space runs out.
 if(incremental){
   const grid=packingGrid(),retry=[];
   for(const n of order){
     if(n.x==null)continue;
     const x=n.x*rx,y=n.y*ry,r=n.outer+gap*.2;
     if(grid.free(x,y,r))grid.reserve(x,y,r);
     else retry.push(n);
   }
   let fits=true;
   for(const n of retry.concat(additions)){
     const p=n.x==null?n.parent:null;
     const x=p?.x??n.x??n.tx,y=p?.y??n.y??n.ty;
     if(!grid.place(n,x*rx,y*ry,n.outer+gap*.4)){fits=false;break}
   }
   if(fits){
     for(const n of order)n.lastOuter=n.outer;
     return;
   }
   targetsChanged=true;
 }
 // Spend spare horizontal space on dense centres, with diminishing expansion
 // near the perimeter. Never vary a single process's memory scale to fit it.
 const gain=Math.min(1,active.length/320);
 let padding=gap/2;
 for(let pass=0;pass<6;pass++){
   const grid=packingGrid();
   let done=true;
   for(const n of order){
     let x=n.tx*rx,y=n.ty*ry;
     x*=1+.58*gain*Math.max(0,1-Math.abs(n.tx));
     y*=1+.38*gain*Math.max(0,1-Math.abs(n.ty));
     if(!targetsChanged&&n.x!=null){x=n.x*rx;y=n.y*ry}
     if(!grid.place(n,x,y,n.outer+padding)){done=false;break}
   }
   if(done){
     for(const n of order)n.lastOuter=n.outer;
     targetsChanged=false;return;
   }
   if(pass<2)padding*=.5;
   else for(const n of order){
     n.rad*=.86;n.halo*=.86;n.outer=n.rad+n.halo;
   }
 }
 // Last resort for extremely small viewports. Keep the relative sizes
 // intact and put a disk in each cell, in the order of its preferred row.
 const cols=Math.ceil(Math.sqrt(order.length*rx/ry)),rows=Math.ceil(order.length/cols);
 const factor=Math.min(1,.88*Math.min(rx/cols,ry/rows)/order[0].outer);
 order.sort((a,b)=>a.ty-b.ty);
 for(let i=0;i<order.length;i+=cols){
   const row=order.slice(i,i+cols).sort((a,b)=>a.tx-b.tx);
   row.forEach((n,j)=>{
     n.x=(2*j+1-row.length)/cols;n.y=(2*Math.floor(i/cols)+1-rows)/rows;
     n.rad*=factor;n.halo*=factor;n.lastOuter=n.outer=n.rad+n.halo;
   });
 }
 targetsChanged=false;
}
function positionExtras(){
 edgeCache=null;
 if(!extras.length)return;
 // Pack historical endpoints and section diamonds around the live disks.
 // Never move a live process when changing tabs or toggling a layer.
 const grid=packingGrid();
 for(const n of active)grid.reserve(n.x*rx,n.y*ry,n.outer);
 const space=Math.sqrt(rx*ry/(active.length+extras.length));
 const size=Math.min(1,space/11);
 const pad=Math.min(2,space*.17);
 for(const n of extras.sort((a,b)=>Number(a.resource)-Number(b.resource))){
   let x=n.anchorX??=n.x,y=n.anchorY??=n.y;
   if(n.resource){
     x=0;y=0;
     for(const e of n.links){x+=e.a.x;y+=e.a.y}
     x/=n.links.length;y/=n.links.length;
   }
   n.rad=(n.sections?4.8:n.resource?3.3:n.members?5:3.6)*size;
   for(let pass=0;pass<10;pass++){
     const r=n.rad*(n.resource?Math.SQRT2:1);
     if(grid.place(n,x*rx,y*ry,r+pad/(pass+1)))break;
     n.rad*=.78;
   }
 }
}

function describe(n){
 if(n.a)return summary(n);
 if(n.resource)return nodeInfo(n);
 const tag=appTag(n);
 if(n.members)return n.members.length+' past processes grouped by name · '+nodeInfo(n)+' · Expand past for individual PIDs';
 if(n.past)return 'No longer visible · '+(tag||nodeInfo(n));
 return 'PID '+n.pid+' · '+cpu(n)+' CPU · '+memory(n.mem)+(tag?' · '+tag:'')+(accessLabel(n.key)?' · Resources '+accessLabel(n.key):'');
}
function details(){
 const n=selected;
 $('detail').hidden=!n;
 if(!n)return;
 $('name').textContent=n.a?route(n):n.members?pointName(n):n.name+(n.past?' · Past':'');
 $('summary').textContent=describe(n);
 $('summary').title=n.pid&&n.mem!=null?n.mem.toLocaleString()+' resident bytes':'';
 $('parent').hidden=!n.parent||!nodes.has(n.parent.key);
 $('parent').textContent=n.parent?'Parent · '+pretty(n.parent):'';
 $('focus').hidden=!!n.a;
 const peers=$('peers');
 const rows=n.a?[n.a,n.b]:[...(n.links||[])].sort((a,b)=>Number(b.flow)-Number(a.flow)||b.count-a.count);
 peers.hidden=!rows.length;
 const id=JSON.stringify([n.key,...rows.map(r=>r.key)]);
 if(peers.dataset.id!==id){
   peers.replaceChildren();peers.dataset.id=id;
   for(const item of rows){
     const btn=document.createElement('button'),b=document.createElement('b'),v=document.createElement('span');
     b.textContent=pointName(n.a?item:item.a===n?item.b:item.a);
     btn.append(b,v);
     btn.onclick=()=>select(nodes.get(item.key)||space.get(item.key)||links.find(e=>e.key===item.key)||null);
     peers.append(btn);
   }
 }
 rows.forEach((e,i)=>{
   const b=peers.children[i];
   b.lastChild.textContent=n.a?'Inspect':(e.kind.endsWith('_to')?(e.a===n?'Write end · ':'Read end · '):'')+(e.flow?(e.a===n?'→ ':'← '):'')+types[e.kind]+(e.sections&&!(e.pairs>1)?' · '+e.sections+'/'+e.b.sections:e.flow?' · '+(sampled?bytes(e.seconds):e.count.toLocaleString()):e.open?' · open':' · past');
   b.title=n.a?e.name:summary(e);
 });
}
function drawLinks(focus,related,highlights=false){
 for(const e of links){
   if(highlights&&e!==focus&&focus!==e.a&&focus!==e.b&&!(e.b.resource&&related.has(e.b)&&!focus?.a))continue;
   const loop=e.a===e.b,offset=loop?radius(e.a)*.85:0;
   const x=sx(e.a)-offset,y=sy(e.a),u=sx(e.b)+offset-x,v=sy(e.b)-y;
   const length=Math.hypot(u,v)||1;
   const bend=e.bend*clamp(150/length,.35,1.35);
   const hx=x+u/2-v*bend,hy=loop?y-4*offset-18:y+v/2+u*bend;
   const highlighted=e===focus||focus===e.a||focus===e.b||(e.b.resource&&related.has(e.b)&&!focus?.a);
   const muted=(focus&&!highlighted)||(query&&!matches(e.a)&&!matches(e.b));
   // Limit the ink budget per transfer type. Reserve prominent strokes
   // and arrowheads for inspection when many paths share a small area.
   const volume=e.flow?Math.min(1,Math.log2(1+(sampled?e.seconds/512:e.count))/10):0;
   const raw=e.flow?1.2+4.6*volume:e.kind==='section'?1.3:1.65;
   const load=(density.get(e.kind)||1)/Math.max(1,Math.sqrt(rx*ry)*(e.flow?.18:.32)*scale);
   const busy=load>1,hub=highlighted&&!focus?.a&&focus?.links?.length>60;
   const detail=highlighted&&!hub||query&&!muted&&!busy;
   const width=busy&&!detail?(e.flow?.55+volume*.94:.78):raw;
   let alpha=muted?.055:highlighted?.98:e.flow?.78:e.open?.63:.29;
   if(busy&&!detail){
     alpha=Math.min(alpha,(.43+.45*volume)/Math.pow(load,.57));
     if(hub)alpha=Math.min(.55,Math.max(alpha,16/focus.links.length));
     if((e.a.past||e.b.past)&&!e.pairs)alpha*=.67;
     if(!e.flow&&!hub)alpha*=.86;
   }
   const col=palette[e.layer][1];
   e.path=[x,y,hx,hy,x+u,y+v,width];
   c.beginPath();c.moveTo(x,y);c.quadraticCurveTo(hx,hy,x+u,y+v);
   if(inferred(e.kind))c.setLineDash([4,4]);
   stroke(col,width+(highlighted&&!hub?1:0),alpha);
   if(inferred(e.kind))c.setLineDash([]);
   if(loop&&highlighted){
     const mid=(y+hy)/2;
     c.beginPath();c.moveTo(x+offset+4,mid);c.lineTo(x+offset-3,mid-3);c.lineTo(x+offset-3,mid+3);
     c.closePath();c.fillStyle=col;c.globalAlpha=1;c.fill();
   }
   if(e.flow&&(!busy||detail)&&!muted&&!loop&&length>radius(e.a)+radius(e.b)+12){
     const f=clamp((length+radius(e.a)-radius(e.b))/(2*length),.08,.92);
     const k=2*bend*f*(1-f),g=2*bend*(1-2*f);
     c.save();c.translate(x+u*f-v*k,y+v*f+u*k);c.rotate(Math.atan2(v+u*g,u-v*g));
     c.beginPath();c.moveTo(6,0);c.lineTo(-5,-4-width*.38);c.lineTo(-5,4+width*.38);c.closePath();
     c.fillStyle=col;c.globalAlpha=muted?.08:1;c.fill();c.restore();
   }
 }
}
function drawExtras(focus,related){
 for(const n of extras){
   const x=sx(n),y=sy(n),r=radius(n);
   const opacity=focus&&!related.has(n)?.2:n.past&&!focus?.72:1;
   if(n.resource){
     c.save();c.translate(x,y);c.rotate(Math.PI/4);c.globalAlpha=opacity;c.fillStyle='#c79a41';c.fillRect(-r,-r,2*r,2*r);
     if(n.sections&&r>2){c.fillStyle='white';c.fillRect(-r*.4,-r*.4,r*.8,r*.8)}
     c.restore();
   }else{
     dot(x,y,r,n.members?'#e5eaf1':'white',opacity);c.setLineDash([3,2]);ring(x,y,r,'#5e6873',1.4,opacity);c.setLineDash([]);
   }
   if(focus===n||query&&matches(n))ring(x,y,r+4,'#233731',1.3);
 }
}
function edgeHit(x,y){
 let best=null,distance=36;
 for(const e of links){
   if(!e.path)continue;
   const [a,b,h,k,u,v]=e.path;
   if(x<Math.min(a,h,u)-7||x>Math.max(a,h,u)+7||y<Math.min(b,k,v)-7||y>Math.max(b,k,v)+7)continue;
   let X=a,Y=b;
   for(let i=1;i<=14;i++){
     const f=i/14,g=1-f;
     const xx=a*g*g+2*h*g*f+u*f*f,yy=b*g*g+2*k*g*f+v*f*f;
     const w=xx-X,z=yy-Y;
     const p=clamp(((x-X)*w+(y-Y)*z)/(w*w+z*z||1),0,1);
     const dx=x-X-p*w,dy=y-Y-p*z,d=dx*dx+dy*dy;
     if(d<distance){best=e;distance=d}
     X=xx;Y=yy;
   }
 }
 return best;
}

const bytes=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KiB':memory(n);
const route=e=>pointName(e.a)+(e.kind.endsWith('_to')?' ⇢ ':events.includes(e.kind)?' → ':' ↔ ')+pointName(e.b);
function summary(e){
 const age='last seen '+timeLabel(e.ago)+' ago'+(e.pairs?' · '+e.pairs+' process pair'+(e.pairs===1?'':'s'):'');
 if(e.sections&&e.pairs>1)return e.pairs+' past holders · '+e.b.sections+' grouped memory objects';
 if(e.sections)return e.sections+' of '+e.b.sections+' memory objects · '+(e.open?'present at last scan':age);
 const counts=e.count.toLocaleString();
 if(e.kind==='tcp')return 'TCP · '+connections(e.count)+' · '+timeLabel(e.seconds)+' socket time · '+(e.open&&cover.tcp==='live'?e.open+' open':age);
 if(sampled&&events.includes(e.kind))return types[e.kind]+' · '+bytes(e.seconds)+' received · '+counts+' active interval'+(e.count===1?'':'s')+' · '+age;
 if(events.includes(e.kind))return types[e.kind]+' · '+counts+' matched'+(e.kind==='alpc'?' messages':' transfers · '+bytes(e.seconds))+' · '+age;
 return types[e.kind]+' · '+counts+' scan'+(e.count===1?'':'s')+' · '+(e.open?'present at last scan':age);
}
function nodeInfo(n){
 if(n.resource)return (n.sections?n.sections+' objects · ':'')+(n.holders||n.links.length)+' holders in window'+(n.nested?' · includes smaller groups':'')+' · shared use possible';
 const peers=new Set(n.links.map(e=>e.a===n?e.b:e.a));
 return peers.size+' neighbor'+(peers.size===1?'':'s')+' · '+[...new Set(n.links.map(e=>types[e.kind]))].join(', ');
}
function accessLabel(key){
 if(!cover.active)return '';
 const code=cover.access?.[key];
 return code===undefined?'outside scan':code===0?'sampled':code===299?'partial':code===5?'access denied':'unavailable ('+code+')';
}
function available(k){
 if(k==='tcp')return cover.tcp==='live';
 if(k==='unix'&&cover.unix!=='sampled')return false;
 if(sampled&&events.includes(k))return (k==='tcpio'||(platform==='macOS'&&k==='udp'))&&cover.active&&['sampling','partial'].includes(cover.traces?.network?.[0]);
 if(events.includes(k))return cover.active&&cover.traces?.[k==='alpc'?'alpc':'network']?.[0]==='listening';
 return cover.objects==='sampled'&&Object.values(cover.access||{}).some(v=>v===0||v===299);
}
function coverage(d){
 cover=d;
 const codes=Object.values(d.access),partial=codes.filter(x=>x===299).length,ok=codes.filter(x=>x===0).length;
 const denied=codes.filter(x=>x===5).length,other=codes.length-ok-partial-denied;
 $('mode').textContent=d.mode+(d.declined?' · UAC declined':'');
 $('objects').textContent=d.objects+(d.age!=null?' · '+timeLabel(d.age)+' ago':'');
 $('stats').textContent=codes.length?ok+' sampled · '+partial+' partial · '+denied+' denied · '+other+' other errors':'No process snapshots yet';
 $('sockets').textContent=d.tcp;
 if(sampled){
   $('networkLabel').textContent=platform==='Linux'?'TCP byte counters':'TCP & UDP counters';
   const [state,_,source]=d.traces?.network||[];
   $('networkState').textContent=d.active?[state||'starting',source].filter(Boolean).join(' · '):'offline';
   $('localLabel').textContent='Unix sockets';
   $('alpcState').textContent=d.active?d.unix||'starting':'offline';
   $('loss').hidden=$('hint').hidden=$('totals').hidden=true;
   $('objectNote').textContent=platform==='Linux'?'Current-user pipes, staggered memory maps and paired Unix sockets. X11 window ownership depends on application hints. Sway and Hyprland can report windows. XWayland shows a subset. Native Wayland input attribution is unavailable.':'Staggered scans cover accessible pipe peers, paired Unix sockets and open named POSIX shared memory handles. Quartz lists on-screen windows. Foreground activity is estimated at the application level.';
   $('flowNote').textContent='Arrows show receive-counter changes across successive samples with both local endpoints visible. Short transfers can be missed. '+(platform==='Linux'?'Linux uses TCP_INFO. UDP byte totals are unavailable.':'macOS uses native socket counters for TCP and connected UDP. A single nettop stream can supplement restricted counters. Unpaired datagrams are omitted.');
   $('cov').title='Inspect sources and sampling limits';
   return;
 }
 for(const k of ['network','alpc']){
   const r=d.traces[k];
   $(k+'State').textContent=d.active&&r?r[0]+(r[1]?' · '+r[1]+' lost':''):'offline';
 }
 const observed=events.filter(k=>available(k)&&d.totals?.[k]);
 $('totals').hidden=!observed.length;
 $('totals').textContent=observed.length?'Since launch, events / matched pairs · '+observed.map(k=>types[k]+' '+d.totals[k].join(' / ')).join(' · '):'';
 $('loss').textContent=d.skipped+' dropped by matcher · '+d.unresolved+' unresolved pairs';
 $('hint').hidden=d.mode==='elevated'||d.mode==='Windows 64-bit required';
 $('cov').title=d.active&&(!available('alpc')||!available('tcpio')||denied||partial)?'Partial coverage. Inspect sources':'Inspect sources';
}
function resize(){
 W=innerWidth;H=innerHeight;dpr=Math.min(2,devicePixelRatio||1);
 cv.width=W*dpr;cv.height=H*dpr;c.setTransform(dpr,0,0,dpr,0,0);
 topY=quiet?0:$('ribbon').getBoundingClientRect().bottom;
 document.documentElement.style.setProperty('--above',topY+'px');
 bottomY=H-(quiet?0:document.querySelector('footer').offsetHeight);
 const h=bottomY-topY;
 cx=W/2;cy=topY+h*.55;
 ry=Math.max(40,h*.425);rx=Math.max(50,Math.min(W*.458,ry*2.48));
 $('search').placeholder=W<525?'Find':W<1010?'Name or PID':'Find process or PID';
 if(active.length){
   calibrate();
   for(const n of active){n.lastRad=n.rad=measure(n);n.tx=n.homeX;n.ty=n.homeY}
   pull(17);
   packProcesses();
 }
 positionExtras();updateRail();
 draw();
}
function layout(){
 const buckets=new Map();
 for(const n of active){
   let p=n,cap=64;
   while(p.parent&&cap--){
     if(p.parent.kids.length>=8 && (p.parent.pid<=4||/^(explorer|services|svchost|launchd|systemd|init|kthreadd|wininit|system)(\.exe)?$/i.test(p.parent.name)))break;
     p=p.parent;
   }
   const id=p.name.toLowerCase();
   if(!buckets.has(id))buckets.set(id,{id,name:pretty(p),members:[],color:blue,idx:-1});
   const g=buckets.get(id);
   g.members.push(n);n.g=g;
 }
 const biggest=[...buckets.values()].filter(g=>g.members.length>1).sort((a,b)=>b.members.length-a.members.length||a.id.localeCompare(b.id)).slice(0,4);
 biggest.forEach((g,i)=>{g.idx=i;g.color=hues[i]});
 anchors=[1,0,3,2].map(i=>biggest[i]).filter(Boolean);
 const centers=[[-.16,.04],[-.68,-.16],[.64,.3],[.47,-.52]];
 const bySize=[...active].sort((a,b)=>b.rad-a.rad);
 bySize.forEach((n,i)=>{
   const idx=n.g.idx;
   if(n.homeX==null||(idx!==n.idx&&fullSolve)){
     const angle=n.seed*2*Math.PI;
     const sizeOrder=(i+.5)/active.length;
     const d=Math.sqrt(.72*sizeOrder+.28*hash(n.key+'#dist'));
     let x=d*Math.cos(angle),y=d*Math.sin(angle);
     if(idx>=0&&anchors.length>1){
       const [a,b]=centers[idx],w=idx===0?.32:.65;
       x=x*(1-w*.64)+w*a;
       y=y*(1-w*.42)+w*b;
     }
     const edge=Math.max(1,Math.hypot(x,y)/.98);
     n.homeX=x/edge;n.homeY=y/edge;
     n.tx=n.homeX;n.ty=n.homeY;
   }
   n.idx=idx;
 });
 ties=[];
 for(const n of active){
   const a=n.kids,L=a.length;
   if(L<2)continue;
   a.sort((a,b)=>a.seed-b.seed);
   const degree=Math.min(7,Math.floor(L/2));
   for(let i=0;i<L;i++)for(let j=1;j<=degree;j++){
     if(2*j===L&&i>=j)continue;
     ties.push([a[i],a[(i+j)%L]]);
   }
 }
 if(fullSolve)settle(8);
}
// Local collision resolution preserves the position of existing processes.
let heads=new Int32Array(0),nextEntry=new Int32Array(0),owners=new Int32Array(0);
function settle(steps,springs=false){
 const spacing=clamp(.46*Math.sqrt(rx*ry/active.length),1,12);
 const cell=Math.max(12,spacing*4);
 const X=Math.ceil(rx/cell)+2,Y=Math.ceil(ry/cell)+2,cols=X*2+1,cells=cols*(Y*2+1);
 if(heads.length<cells)heads=new Int32Array(cells);
 if(nextEntry.length<active.length*8){
   nextEntry=new Int32Array(active.length*8);owners=new Int32Array(nextEntry.length);
 }
 for(let s=0;s<steps;s++){
   if(springs)attract();
   heads.fill(-1,0,cells);
   let entries=0;
   for(let ix=0;ix<active.length;ix++){
     const n=active[ix],x=n.tx*rx,y=n.ty*ry,r=n.rad+spacing;
     const l=clamp(Math.floor((x-r)/cell)+X,0,X*2),h=clamp(Math.floor((x+r)/cell)+X,0,X*2);
     const u=clamp(Math.floor((y-r)/cell)+Y,0,Y*2),v=clamp(Math.floor((y+r)/cell)+Y,0,Y*2);
     for(let i=l;i<=h;i++)for(let j=u;j<=v;j++){
       const key=j*cols+i;
       for(let z=heads[key];z!==-1;z=nextEntry[z]){
         const p=active[owners[z]];
         if(p.seen===n)continue;
         p.seen=n;
         const a=(n.tx-p.tx)*rx,d=(n.ty-p.ty)*ry;
         const gap=n.rad+p.rad+spacing,sq=a*a+d*d;
         if(sq>=gap*gap)continue;
         const dist=Math.sqrt(sq)||.001;
         const push=.77*(gap-dist)/dist;
         const f=(p.rad+3)/(n.rad+p.rad+6);
         n.tx+=a*push*f/rx;n.ty+=d*push*f/ry;
         p.tx-=a*push*(1-f)/rx;p.ty-=d*push*(1-f)/ry;
       }
       if(entries===nextEntry.length){
         const larger=new Int32Array(entries*2);larger.set(nextEntry);nextEntry=larger;
         const more=new Int32Array(entries*2);more.set(owners);owners=more;
       }
       owners[entries]=ix;nextEntry[entries]=heads[key];heads[key]=entries++;
     }
   }
   for(const n of active){
     n.seen=null;
     const limX=Math.max(.04,1-(n.rad+2)/rx),limY=Math.max(.04,1-(n.rad+2)/ry);
     if(Math.abs(n.tx)<limX*.75&&Math.abs(n.ty)<limY*.75)continue;
     const bound=Math.pow(Math.pow(Math.abs(n.tx)/limX,2.55)+Math.pow(Math.abs(n.ty)/limY,2.55),1/2.55);
     if(bound>1){n.tx/=bound;n.ty/=bound}
   }
 }
}
function apply(rows){
 const byPID=new Map(),prev=active;
 active=[];additions=[];let changed=false;
 for(const [key,pid,ppid,name,load,mem] of rows){
   let n=nodes.get(key);
   if(!n){
     n={key,pid,seed:hash(key),heat:0};
     nodes.set(key,n);additions.push(n);changed=true;
   }
   if(ppid!==n.ppid||n.name!==name)changed=true;
   const r=Math.sqrt((mem||0)/67108864);
   Object.assign(n,{ppid,name,cpu:load,mem,r,kids:[],target:Math.min(1,Math.sqrt((load||0)/42))});
   byPID.set(pid,n);active.push(n);
 }
 for(const n of prev)if(byPID.get(n.pid)!==n){
   changed=true;nodes.delete(n.key);n.dead=true;
   if(n===hot)hover(null);
 }
 for(const n of active){
   n.parent=byPID.get(n.ppid);
   if(n.parent)n.parent.kids.push(n);
 }
 calibrate();
 let needsSpace=false;
 for(const n of active){
   const r=measure(n);
   if(Math.abs(r-(n.lastRad||0))>1.4)needsSpace=true;
   n.rad=r;
 }
 fullSolve=!started||Math.max(additions.length,prev.length-active.length)>Math.max(25,active.length*.2);
 placementChanged=changed||needsSpace;
 if(changed)layout();
 if(changed||needsSpace)for(const n of active)n.lastRad=n.rad;
 rank=[...active].sort((a,b)=>(b.kids.length*2+b.r+b.heat*7)-(a.kids.length*2+a.r+a.heat*7));
 started=true;
}
function status(){
 $('rangeInfo').textContent=viewStatus();
 $('live').textContent=offline?'Offline':paused?'Paused':started?'Live':'Starting';
 $('live').style.color=offline||paused?'#a54d2b':'';
 $('count').textContent=active.length+(active.length===1?' process':' processes');

 $('notice').textContent=offline?'Connection lost. Reconnecting…':query?[...active,...extras].filter(matches).length+' matches':'';
}

function select(n){
 selected=n;hover(null);$('coverage').hidden=true;$('guide').hidden=true;
 details();draw();
}
function hover(n,x,y){
 hot=n;
 const tip=$('tip');
 tip.hidden=!n||quiet;
 if(tip.hidden)return;
 tip.firstElementChild.textContent=n.a?route(n):pointName(n);
 tip.lastElementChild.textContent=describe(n);
 placeTip(x,y);
}
function dot(x,y,r,col,alpha){
 c.globalAlpha=alpha;c.fillStyle=col;c.beginPath();c.arc(x,y,r,0,Math.PI*2);c.fill();
}

function circle(x,y,r){
 c.beginPath();c.arc(x,y,r,0,Math.PI*2);
}
function ring(x,y,r,col,line,opacity=1){
 circle(x,y,r);c.strokeStyle=col;c.lineWidth=line;c.globalAlpha=opacity;c.stroke();
}
function segment(x,y,a,b){c.moveTo(x,y);c.lineTo(a,b)}
function stroke(col,width,alpha){
 c.strokeStyle=col;c.lineWidth=width;c.globalAlpha=alpha;c.stroke();
}
function familyBars(focus){
 const count=anchors.length;
 if(!count)return;
 const spread=Math.min(W*.89,rx*1.88),width=spread/count;
 const y=topY+clamp((bottomY-topY)*.046,14,38);
 const max=anchors.reduce((m,g)=>Math.max(m,g.members.length),1);
 const compact=width<150;
 const size=compact?11:clamp(W/86,13,16);
 c.textAlign='left';c.textBaseline='middle';c.font='500 '+size+'px Arial,sans-serif';
 anchors.forEach((g,i)=>{
   const center=cx+width*(i-(count-1)/2);
   const w=Math.min(width*.35,12+70*g.members.length/max);
   const h=compact?9:17;
   let name=g.name;
   const suffix=' ('+g.members.length+')';
   const avail=compact?width-5:width-w-13;
   while(name.length>2&&c.measureText(name+suffix).width>avail)name=name.slice(0,-1);
   if(name!==g.name)name=name.slice(0,-1)+'…';
   const str=name+suffix;
   const x=compact?center-w/2:center-(w+8+c.measureText(str).width)/2;
   const by=compact?y+3:y-7;
   const opacity=focus&&focus.g!==g?.3:1;
   c.beginPath();
   g.members.forEach((n,j)=>{
     const a=x+(j+.5)*w/g.members.length;
     const b=sx(n),d=sy(n);
     if(d<topY+50||d>bottomY||b<0||b>W)return;
     const len=d-by-h;
     c.moveTo(a,by+h);
     c.bezierCurveTo(a,by+h+len*.36,b+(a-b)*.14,d-len*.28,b,d);
   });
   stroke('#277361',.9,opacity*clamp(2.7/Math.sqrt(g.members.length),.19,.48));
   c.fillStyle='#356e5c';c.globalAlpha=opacity;c.fillRect(x,by,w,h);
   c.fillStyle='#275a4d';
   c.fillText(str,compact?center-c.measureText(str).width/2:x+w+8,compact?by-9:by+h/2);
 });
}
function names(focus,related){
 const used=new Set();
 const max=clamp(Math.round(rx*ry/6500*scale),5,65);
 let amount=0;
 const primary=appLayer()&&!query?[...(visible.has(appLayer())?apps:[]),...rank.filter(n=>n.links?.length)]:rank;
 const groups=query||focus?pastGroups:pastGroups.slice(0,Math.max(4,Math.floor(max/3)));
 const candidates=focus?[focus,...rank,...groups]:[...primary.slice(0,6),...groups,...primary.slice(6)];
 c.textBaseline='middle';c.textAlign='center';
 if(!labels&&!focus&&!query)return;
 const occupied=[];
 for(const n of active){
   const r=radius(n);
   if(r<=3)continue;
   const x=sx(n),y=sy(n),d=r+.5;
   if(x+d<0||x-d>W||y+d<0||y-d>H)continue;
   const dot={x,y,sq:d*d};
   for(let j=Math.max(0,Math.floor((y-d)/32));j<=Math.min(H>>5,Math.floor((y+d)/32));j++){
     (occupied[j]??=[]).push(dot);
   }
 }
 function overlaps(x,y,w,h){
   for(let j=y>>5;j<=(y+h)>>5;j++){
     const row=occupied[j];
     if(!row)continue;
     for(const p of row){
       const a=p.x-clamp(p.x,x,x+w),b=p.y-clamp(p.y,y,y+h);
       if(a*a+b*b<p.sq)return true;
     }
   }
   return false;
 }
 for(const n of candidates){
   if(n.resource||(n.past&&!n.members)||n.dead!=null||(!labels&&n!==focus&&!query)||(!matches(n)&&n!==focus)||(!related.has(n)&&focus&&focus.dead==null))continue;
   const name=n.members?pointName(n):pretty(n);
   if(used.has(name)&&n!==focus)continue;
   const x=sx(n),y=sy(n),r=radius(n);
   if(x<3||x>W-3||y<=topY+40||y>=bottomY-6)continue;
   const fs=clamp(10+r*.105,11,15);
   c.font='500 '+fs+'px Arial,sans-serif';
   const caption=name.length<=23?name:n.members?pretty(n).slice(0,15)+'… ×'+n.members.length:name.slice(0,21)+'.';
   const tw=c.measureText(caption).width;
   const w=tw+6,h=fs+4;
   const inside=n.mem!=null&&Math.hypot(tw+3,fs+1)<r*1.88;
   let target;
   if(inside)target={x:x-w/2,y:y-h/2,w,h,n};
   else{
     for(const [xx,yy] of [[x+r+3,y-h/2],[x-w/2,y+r+3],[x-w-r-3,y-h/2],[x-w/2,y-h-r-3]]){
       if(xx<3||xx+w>W-3||yy<topY+46||yy+h>=bottomY)continue;
       if(labelBoxes.some(b=>xx<b.x+b.w+2&&xx+w>b.x-2&&yy<b.y+b.h+1&&yy+h>b.y-1))continue;
       if(overlaps(xx,yy,w,h))continue;
       target={x:xx,y:yy,w,h,n};break;
     }
   }
   if(!target)continue;
   labelBoxes.push(target);
   c.globalAlpha=1;
   if(!inside){
     c.lineJoin='round';c.lineWidth=4;c.strokeStyle='#fffffff0';
     c.strokeText(caption,target.x+w/2,target.y+h/2);
   }
   c.fillStyle=n.members?'#536270':inside&&n.g.color!==hues[3]?'#fff':'#151b1d';
   c.fillText(caption,target.x+w/2,target.y+h/2);
   used.add(name);
   if(++amount>=max)break;
 }
}
function edgeLayer(target,focus,related,dim,highlights=false){
 c.beginPath();
 if(!highlights&&visible.has('siblings'))for(const [a,b] of ties)segment(sx(a),sy(a),sx(b),sy(b));
 stroke('#525a65',.65,focus||query?.055:clamp(2.75/Math.sqrt(active.length),.045,.165));
 if(visible.has('parent'))for(const n of active)if(n.parent){
   const p=n.parent;
   const bright=focus&&(n===focus||p===focus);
   if(highlights&&!bright)continue;
   c.beginPath();segment(sx(n),sy(n),sx(p),sy(p));
   stroke('#414955',bright?2.2:clamp(.44+Math.min(n.rad,p.rad)*.075,.5,2.9),bright?.88:dim(n)?.085:.46);
 }
 drawLinks(target,related,highlights);
}
// Keep a single, bounded bitmap of the unfocused links. Hover paints the
// highlighted paths above it. Drag and wheel transform it until input stops.
const edgeBuffer=document.createElement('canvas');
let edgeCache=null,wheelTimer=0;
function paintEdges(target,focus,related,dim){
 const dense=links.length>=200||active.length>=400;
 if(!dense){
   edgeCache=null;
   edgeLayer(target,focus,related,dim);
   return;
 }
 const pad=96;
 const ratio=Math.min(dpr,Math.sqrt(4000000/((W+2*pad)*(H+2*pad))));
 const navigating=!!(drag||wheelTimer);
 let factor=edgeCache?scale/edgeCache.scale:1;
 let x=edgeCache?cx+dx-(cx+edgeCache.dx)*factor:0;
 let y=edgeCache?cy+dy-(cy+edgeCache.dy)*factor:0;
 const shifted=factor!==1||x!==0||y!==0;
 // Repaint when a pan exposes pixels beyond the margin. At the end of
 // a gesture render at the exact new scale, including fresh hit geometry.
 if(!edgeCache||edgeCache.query!==query||shifted&&(!navigating||
    x>pad*factor||y>pad*factor||x+(W+pad)*factor<W||y+(H+pad)*factor<H)){
   const w=Math.ceil((W+2*pad)*ratio),h=Math.ceil((H+2*pad)*ratio);
   if(edgeBuffer.width!==w)edgeBuffer.width=w;
   if(edgeBuffer.height!==h)edgeBuffer.height=h;
   const screen=c;
   c=edgeBuffer.getContext('2d');
   try{
     c.setTransform(ratio,0,0,ratio,pad*ratio,pad*ratio);
     c.clearRect(-pad,-pad,w/ratio,h/ratio);
     edgeLayer(null,null,new Set(),n=>query&&!matches(n));
   }finally{c=screen}
   edgeCache={dx,dy,scale,query};factor=1;x=y=0;
 }
 c.globalAlpha=focus?.13:1;
 c.drawImage(edgeBuffer,x-pad*factor,y-pad*factor,edgeBuffer.width/ratio*factor,edgeBuffer.height/ratio*factor);
 if(focus)edgeLayer(target,focus,related,dim,true);
}
function paint(){
 c.clearRect(0,0,W,H);labelBoxes.length=0;
 if(!active.length)return;
 const target=(railHover&&(nodes.get(railHover)||space.get(railHover)))||hot||selected,focus=target?.a?target.a:target;
 const related=new Set(focus?[focus]:[]);
 if(target?.a)related.add(target.b);
 else if(focus){
   if(visible.has('parent')){if(focus.parent)related.add(focus.parent);for(const n of focus.kids)related.add(n)}
   if(visible.has('siblings')&&focus.parent)for(const n of focus.parent.kids)related.add(n);
   for(const e of focus.links||[]){
     const p=e.a===focus?e.b:e.a;related.add(p);
     if(p.resource)for(const s of p.links)related.add(s.a);
   }
 }
 const dim=n=>(appLayer()&&!focus&&!query&&!n.links?.length&&!(visible.has(appLayer())&&inRail(n)))||(query&&!matches(n)&&!related.has(n))||(focus&&focus.dead==null&&!related.has(n));
 c.save();c.beginPath();c.rect(0,topY,W,bottomY-topY);c.clip();
 if(visible.has('family'))familyBars(focus);
 if(visible.has(appLayer())&&!quiet)appLines(focus);
 c.save();c.beginPath();c.rect(0,Math.max(rail[0]?.[3]||0,topY+clamp((bottomY-topY)*.046,14,38)+16),W,bottomY-topY);c.clip();
 paintEdges(target,focus,related,dim);
 drawExtras(target,related);
 for(const n of active){
   const u=sx(n),v=sy(n),rad=radius(n);
   if(u<-rad||v<-rad||u>W+rad||v>H+rad)continue;
   const a=dim(n)?.24:1;
   const col=n.g.color;
   const size=rad;
   dot(u,v,size,n.mem==null?'#ffffff':col,a);
   ring(u,v,size,n.mem==null?col:'#fff',n.mem==null?1:clamp(rad*.15,.48,1.15),a);
   if(n.heat>.025){
     const pad=n.halo*scale;
     ring(u,v,size+pad*.72,col,Math.min(pad*.5,.55+1.3*n.heat),a*(.48+.48*n.heat));
   }
   if(n===focus||(query&&matches(n)))ring(u,v,size+3.8,'#141c1c',1.4);
 }
 markApps(focus,dim);
 names(focus,related);
 c.restore();c.restore();
}
// Merge bursts of input into the next paint. A settled map needs no frame loop.
let pendingFrame=0,dirty=false,pointer=null,layoutInput=false;
function requestPaint(){
 if(!pendingFrame&&!document.hidden)pendingFrame=requestAnimationFrame(flush);
}
function draw(){dirty=true;requestPaint()}
function flush(ms){
 pendingFrame=0;
 if(document.hidden)return;
 if(layoutInput){
   layoutInput=false;
   if(active.length){
     // Avoid repeated full solves while the thumb is moving.
     pull(4,2);packProcesses();positionExtras();dirty=true;
   }
 }
 if(pointer){
   const [x,y]=pointer;pointer=null;
   if(!drag&&!wheelTimer){
     const n=hit(x,y);
     if(hot!==n){hover(n,x,y);cv.style.cursor=n?'pointer':'grab';dirty=true}
     else if(n)placeTip(x,y);
   }
 }
 if(!dirty)return;
 dirty=false;
 paint();
}
function placeTip(x,y){
 const tip=$('tip');
 tip.style.left=clamp(x+14,8,W-tip.offsetWidth-8)+'px';
 tip.style.top=clamp(y+18,8,H-tip.offsetHeight-8)+'px';
}
// Each page has its own ID, including duplicates and reloads. Visibility,
// sleep and frozen timers say nothing about whether a page still exists.
const viewerId='__SWARM_VIEW__';
function releaseViewer(id){
 if(!/^[a-f0-9]{32}$/.test(id))return;
 const path='close/'+id;
 try{if(navigator.sendBeacon(path))return}catch{}
 fetch(path,{method:'POST',keepalive:true}).catch(()=>{});
}
// A discarded document cannot send pagehide. On restoration retire its
// previous ID only after the server has registered this replacement.
try{
 const previous=history.state?.swarmViewer;
 history.replaceState({swarmViewer:viewerId},'');
 if(document.wasDiscarded&&previous&&previous!==viewerId)releaseViewer(previous);
}catch{}
window.addEventListener('pagehide',e=>{
 if(!e.persisted)releaseViewer(viewerId);
});
window.addEventListener('pageshow',e=>{
 if(e.persisted){draw();refreshNow()}
});
function refreshNow(){
 epoch++;clearTimeout(pollID);poll();
}
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){
   cancelAnimationFrame(pendingFrame);pendingFrame=0;pointer=null;
 }else draw();
 refreshNow();
});
$('rate').onchange=()=>{
 try{sessionStorage.setItem('swarm-rate',$('rate').value)}catch{}
 refreshNow();
};
try{
 const saved=sessionStorage.getItem('swarm-rate');
 if(['1000','3000','5000','10000'].includes(saved))$('rate').value=saved;
}catch{}


let pollID;
async function poll(){
 if(document.hidden)return;
 const stamp=epoch,startedAt=performance.now();
 try{
   const fetchJSON=async path=>{
     const res=await fetch(path,{headers:{'X-Swarm':'1'},cache:'no-store',signal:AbortSignal.timeout(6000)});
     if(!res.ok)throw Error(res.status);
     return res.json();
   };
   const idle=paused;
   const [rows,data]=await Promise.all([fetchJSON(idle?'ping':'sample'),idle?null:fetchJSON('ipc/'+(windowSec===5&&$('rate').value==='10000'?10:windowSec)).catch(()=>null)]);
   if(stamp!==epoch)return;
   offline=false;
   if(!idle){
     apply(rows);
     ipcError=!data;
     if(data)graph(data);
     else{
       allLinks=[];springPairs=[];space.clear();packet=null;cover={};desktopData(null,new Map());updatePlacement();filterLayers();
     }
   }
 }catch(e){if(stamp===epoch)offline=true}
 finally{if(stamp===epoch&&!document.hidden){status();clearTimeout(pollID);pollID=setTimeout(poll,paused?10000:Math.max(500,+$('rate').value-Math.floor(performance.now()-startedAt)))}}
}


const inMap=(x,y)=>x>=0&&x<=W&&y>topY+50&&y<bottomY;
function hit(x,y){
 for(const b of labelBoxes)if(x>=b.x&&x<=b.x+b.w&&y>=b.y&&y<=b.y+b.h)return b.n;

 if(!inMap(x,y))return null;
 let best=null,dist=Infinity;
 for(const set of [active,extras])for(const n of set){
   const r=radius(n),u=sx(n)-x,v=sy(n)-y;
   if(Math.abs(u)>r+5||Math.abs(v)>r+5)continue;
   const d=Math.sqrt(u*u+v*v)-r;
   if(d<5&&d<dist){best=n;dist=d}
 }
 return best||edgeHit(x,y);
}
function zoom(k,x=cx,y=cy){
 const z=clamp(k,.35,10);
 dx=(x-cx)-(x-cx-dx)*z/scale;dy=(y-cy)-(y-cy-dy)*z/scale;
 scale=z;$('scale').textContent=Math.round(z*100)+'%';hover(null);draw();
}
function center(n){
 if(!n||n.a)return;
 dx=-n.x*scale*rx;dy=-n.y*scale*ry;draw();
}
let drag=null;
cv.onpointerdown=e=>{
 if(wheelTimer){clearTimeout(wheelTimer);wheelTimer=0;paint()}
 pointer=null;drag={x:e.clientX,y:e.clientY,dx,dy};
 cv.setPointerCapture(e.pointerId);hover(null);
};
cv.onpointermove=e=>{
 const x=e.clientX,y=e.clientY;
 if(drag){
   if(Math.hypot(x-drag.x,y-drag.y)<4)return;
   dx=drag.dx+x-drag.x;dy=drag.dy+y-drag.y;
   cv.style.cursor='grabbing';draw();
 }else{
   pointer=[x,y];requestPaint();
 }
};
cv.onpointerleave=()=>{pointer=null;if(hot){hover(null);draw()}};
cv.onpointercancel=()=>{drag=null;cv.style.cursor='grab';draw()};
cv.onpointerup=e=>{
 const x=e.clientX,y=e.clientY;
 if(drag&&Math.hypot(x-drag.x,y-drag.y)<5&&!quiet)select(hit(x,y));
 drag=null;cv.style.cursor='grab';draw();
};
cv.addEventListener('wheel',e=>{
 e.preventDefault();pointer=null;
 clearTimeout(wheelTimer);
 wheelTimer=setTimeout(()=>{wheelTimer=0;draw()},110);
 zoom(scale*Math.exp(-e.deltaY*.0015),e.clientX,e.clientY);
},{passive:false});
$('in').onclick=()=>zoom(scale*1.3);
$('out').onclick=()=>zoom(scale/1.3);
$('scale').onclick=()=>{dx=dy=0;zoom(1)};
$('focus').onclick=()=>center(selected);
$('clear').onclick=$('close').onclick=()=>select(null);
$('parent').onclick=()=>{select(selected.parent);if(selected&&!inMap(sx(selected),sy(selected)))center(selected)};
$('labels').onclick=()=>{labels=!labels;$('labels').classList.toggle('on',labels);$('labels').setAttribute('aria-pressed',labels);draw()};
$('quiet').onclick=$('return').onclick=()=>{quiet=!quiet;document.body.classList.toggle('quiet',quiet);hover(null);resize()};
$('about').onclick=()=>{$('coverage').hidden=true;if($('guide').hidden){select(null);$('guide').hidden=false}else $('guide').hidden=true};
$('pause').onclick=()=>{
 paused=!paused;epoch++;
 for(const b of document.querySelectorAll('[data-sec]'))b.disabled=paused;
 $('pause').textContent=paused?'Resume':'Pause';
 status();clearTimeout(pollID);poll();
};
document.addEventListener('fullscreenchange',()=>{$('full').textContent=document.fullscreenElement?'Exit full screen':'Full screen'});
$('full').onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen()}catch{}};
$('search').oninput=e=>{query=e.target.value.trim().toLowerCase();select(null);status()};
window.addEventListener('keydown',e=>{
 if(e.ctrlKey||e.altKey||e.metaKey||e.target===$('rate'))return;
 if(e.key==='Escape'){if(!$('coverage').hidden){$('coverage').hidden=true;return}
   if(quiet)$('return').click();
   else if(selected||!$('guide').hidden)select(null);
   else if(query){$('search').value='';query='';status();draw()}
   else{$('search').blur();$('scale').click()}
   e.preventDefault();return;
 }
 if(e.target===$('search')){
   if(e.key==='Enter'){
     const list=[...active,...extras].filter(matches).sort((a,b)=>(a.pid||0)-(b.pid||0));
     if(list.length){select(list[(list.indexOf(selected)+1)%list.length]);if(!inMap(sx(selected),sy(selected)))center(selected)}
   }
   return;
 }
 if(e.target===$('cluster'))return;
 const key=e.key.toLowerCase();
 if(key==='/'&&!quiet){e.preventDefault();$('search').focus()}
 if(key===' '&&e.target.tagName!=='BUTTON'){e.preventDefault();$('pause').click()}
 const cmd={'h':'quiet','l':'labels','?':'about','0':'scale','+':'in','-':'out'}[key];
 if(cmd)$(cmd).click();
});
let resizeHandle;
setupLayers();setupViews();addEventListener('resize',()=>{clearTimeout(resizeHandle);resizeHandle=setTimeout(resize,90)});resize();poll();

</script></body></html>
"""


def unix_check():
    """Run two short-lived processes with known local channels. No UI or saved logs."""
    from contextlib import ExitStack
    import select
    print("Daemon Swarm · "+OS_NAME+" · local collector check",flush=True)
    def show(name,condition):
        print(name.ljust(24)+("observed" if condition else "not observed"),flush=True)

    def worker(stack,role,port,pipe,unix,shm):
        # Pass just the three test descriptors, never any application handles.
        code="""import socket,sys,mmap
role,port,shared=sys.argv[1:]
if int(shared)>=0:
    area=mmap.mmap(int(shared),4096)
if role=='server':
    listener=socket.socket()
    listener.bind(('127.0.0.1',0))
    listener.listen(1)
    listener.settimeout(10)
    print(listener.getsockname()[1],flush=True)
    conn,_=listener.accept()
else:
    conn=socket.create_connection(('127.0.0.1',int(port)),timeout=10)
conn.settimeout(12)
print('ready',flush=True)
if sys.stdin.readline().strip()=='transfer':
    if role=='client':
        conn.sendall(bytes(16384))
    else:
        left=16384
        while left:
            data=conn.recv(left)
            if not data:break
            left-=len(data)
    print('done',flush=True)
    sys.stdin.readline()
"""
        fds=[pipe,unix.fileno()]
        if shm>=0:fds.append(shm)
        child=subprocess.Popen([sys.executable,"-I","-S","-c",code,role,str(port),str(shm)],
                               pass_fds=fds,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL,bufsize=0)
        def cleanup():
            child.stdin.close()
            try:child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()
        stack.callback(cleanup)
        return child

    def receive(child):
        if not select.select([child.stdout],[],[],8)[0]:raise OSError("test process timeout")
        reply=child.stdout.readline()
        if not reply:raise OSError("test process exited")
        return reply.strip()

    mac=MacNetwork() if sys.platform=="darwin" else None
    def inspect(owners):
        if mac:
            table,flows,_=mac.sample(owners,timeout=3)
            return table or [],flows
        table,flows,_=linux_flows(owners)
        return table,flows

    with ExitStack() as stack:
        if mac:stack.callback(mac.close)
        r,w=os.pipe()
        stack.callback(os.close,r)
        stack.callback(os.close,w)
        left,right=socket.socketpair()
        stack.enter_context(left)
        stack.enter_context(right)
        shared=-1
        try:
            from multiprocessing.shared_memory import SharedMemory
            memory=SharedMemory(create=True,size=4096)
            stack.callback(memory.close)
            stack.callback(memory.unlink)
            shared=getattr(memory,"_fd",-1)
        except (ImportError,OSError):pass
        server=worker(stack,"server",0,r,left,shared)
        port=int(receive(server))
        client=worker(stack,"client",port,w,right,shared)
        for child in (server,client):
            if receive(child)!=b"ready":raise OSError("test connection failed")
        sampler=Sampler(system_reader())
        selected={server.pid,client.pid}
        rows=[row for row in sampler.sample(parsed=True) if row[1] in selected]
        owners={p:(key,p,name) for key,p,_,name,_,_ in rows}
        show("Process identities",len(rows)==2)
        try:
            scan=mac_resources if sys.platform=="darwin" else linux_resources
            links=scan(rows,secrets.token_bytes(16))["links"]
        except (OSError,AttributeError,ValueError,struct.error):links=[]
        for kind in ("pipe","unix","section"):
            show({"pipe":"Pipe","unix":"Unix socket","section":"Shared memory"}[kind],any(e[0]==kind for e in links))
        time.sleep(.35)
        table,samples=inspect(owners)
        show("Local TCP connection",bool(local_pairs(table,owners,os.getpid())))
        counters=FlowDeltas()
        counters.update(samples,owners,time.monotonic())
        for child in (server,client):child.stdin.write(b"transfer\n")
        for child in (server,client):receive(child)
        time.sleep(.65)
        _,samples=inspect(owners)
        changes=counters.update(samples,owners,time.monotonic())
        show("TCP receive bytes",any(k=="tcpio" and p==client.pid and q==server.pid and size>0
                                     for k,p,q,_,size in changes))
    desktop=DesktopHistory()
    done=threading.Event()
    worker_thread=threading.Thread(target=desktop.collect,args=(sampler,done),daemon=True)
    worker_thread.start()
    for _ in range(40):
        if desktop.state!="starting":break
        time.sleep(.1)
    win_status,input_status=desktop.window_state,desktop.state
    done.set()
    worker_thread.join(3)
    print("Desktop source          "+desktop.source)
    print("Window API              "+win_status)
    print("Foreground timing       "+input_status)
    print("A missing result can reflect permissions, session limits or sampling delays.")



def serve():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--no-browser", action="store_true", help="Print a local URL only")
    parser.add_argument("--admin",action="store_true",help=argparse.SUPPRESS if UNIX else "Request UAC for the Windows helper only")
    if UNIX:
        parser.add_argument("--check",action="store_true",help="Test local collectors with two temporary child processes")
    args = parser.parse_args()
    if UNIX and args.check:
        try:unix_check()
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            raise SystemExit("Local test could not complete: "+str(exc))
        return
    if sys.platform=="win32" and elevated():
        parser.error("Use an ordinary terminal with --admin so only the collector runs elevated.")
    if args.admin and sys.platform!="win32":
        parser.error("--admin requires Windows")
    monitor=Adaptive()
    desktop=DesktopHistory()
    sampler = Sampler(system_reader())
    sampler.sample()
    history = LocalHistory()
    done = threading.Event()
    prefix = "/" + secrets.token_urlsafe(24) + "/"
    # Never infer closure from silence. Only an explicit release of the
    # final page starts a grace period for reloads and quick reopenings.
    viewers = set()
    viewer_lock = threading.Lock()
    stop_at = None

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def local_request(self):
            return (self.headers.get("Host") == host and
                    self.headers.get("Origin", origin) == origin and
                    self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin"))

        def do_POST(self):
            nonlocal stop_at
            if not self.local_request() or self.headers.get("Origin") != origin:
                return self.send_error(403)
            route = prefix + "close/"
            if not self.path.startswith(route):
                return self.send_error(404)
            viewer = self.path[len(route):]
            with viewer_lock:
                if viewer in viewers:
                    viewers.remove(viewer)
                    if not viewers:
                        stop_at = time.monotonic() + 5
            self.send_response(204)
            self.end_headers()

        def do_GET(self):
            nonlocal stop_at
            if not self.local_request():
                return self.send_error(403)
            if self.path == prefix:
                viewer = secrets.token_hex(16)
                with viewer_lock:
                    viewers.add(viewer)
                    stop_at = None
                mime = "text/html"
                content = PAGE.replace("__HOST_OS__",OS_NAME).replace("__SWARM_VIEW__",viewer).encode()
            elif (self.path in (prefix + "sample", prefix + "ping", prefix + "tcp/60", prefix + "tcp/300", prefix + "tcp/1800", prefix+"coverage", prefix+"ipc/5", prefix+"ipc/10", prefix+"ipc/60", prefix+"ipc/300", prefix+"ipc/1800")
                  and self.headers.get("X-Swarm") == "1"):
                try:
                    if self.path == prefix+"coverage":
                        content=json.dumps(monitor.coverage(history.report(60)["state"])).encode()
                    elif self.path.startswith(prefix+"ipc/"):
                        seconds=int(self.path.rsplit("/",1)[-1])
                        report=monitor.report(seconds,history.report(seconds))
                        report["desktop"]=desktop.report(seconds)
                        content=json.dumps(report,separators=(",",":")).encode()
                    elif self.path.startswith(prefix + "tcp/"):
                        seconds = int(self.path.rsplit("/", 1)[-1])
                        content = json.dumps(history.report(seconds), separators=(",", ":")).encode()
                    else:
                        content = sampler.sample() if self.path.endswith("sample") else b"{}"
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    return self.send_error(503)
                mime = "application/json"
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            try:
                self.wfile.write(content)
            except OSError:
                pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        host = "127.0.0.1:" + str(server.server_port)
        origin = "http://" + host
        url = origin + prefix
        server.timeout = 1
        threading.Thread(target=desktop.collect,args=(sampler,done),daemon=True).start()
        if UNIX:
            network_thread=threading.Thread(target=unix_network,args=(sampler,history,monitor,done),daemon=True)
            network_thread.start()
            threading.Thread(target=unix_objects,args=(sampler,monitor,done),daemon=True).start()
        else:
            threading.Thread(target=history.collect,args=(sampler,done),daemon=True).start()
            threading.Thread(target=receive_helper,args=(sampler,monitor,done,args.admin),daemon=True).start()
        print("Daemon Swarm   |   Ctrl+C to stop", url, sep="\n", flush=True)
        if not args.no_browser:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            while True:
                with viewer_lock:
                    if stop_at is not None and time.monotonic() >= stop_at:
                        print("Last viewer closed. Stopping Daemon Swarm.", flush=True)
                        break
                server.handle_request()
        except KeyboardInterrupt:
            pass
        finally:
            done.set()
            if sys.platform=="darwin":network_thread.join(2)


if __name__ == "__main__":
    if UNIX and sys.argv[1:]==["--desktop-stream"]:
        try:desktop_child()
        except (OSError,AttributeError,ValueError,KeyboardInterrupt):pass
    elif len(sys.argv)==5 and sys.argv[1]=="--collector" and sys.platform=="win32":
        collector(int(sys.argv[2]),sys.argv[3],int(sys.argv[4]))
    else:
        serve()
