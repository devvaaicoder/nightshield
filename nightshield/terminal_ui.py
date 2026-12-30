"""Small terminal selector: arrows + Enter, numeric fallback, no dependencies.

Only interactive menus use this module; authorization remains explicit typed
YES and target confirmation. CLI command names and report schemas are unchanged.
"""
import os
import select
import shutil
import sys
import textwrap

try:
    import termios
    import tty
except ImportError:
    termios = tty = None

NUMERIC_ONLY = False

class Cancelled(Exception):
    """Operator returned from a selector without choosing."""

def _can_arrow():
    return (not NUMERIC_ONLY and not os.environ.get("NIGHTSHIELD_NUMERIC") and
            termios is not None and tty is not None and
            sys.stdin.isatty() and sys.stdout.isatty() and
            os.environ.get("TERM","dumb") != "dumb" and
            shutil.get_terminal_size((80,24)).columns>=28 and
            shutil.get_terminal_size((80,24)).lines>=10)

def _number(options,i):
    key=options[i][0]
    return key if key.isdigit() else str(i+1)

def _match(options,value):
    # Preserve old numeric menu keys and also accept stable string IDs.
    for i,row in enumerate(options):
        if value.lower()==row[0].lower():return i
    if value.isdigit():
        for i in range(len(options)):
            if value==_number(options,i) or int(value)==int(_number(options,i)):
                return i
    return None

def _back(options):
    return next((x[0] for x in options if x[0]=="0"),None)

def _fallback(title,options,default):
    while True:
        print("\n"+title)
        for i,(key,label,desc) in enumerate(options):
            print("[%s] %s%s\n    %s" % (_number(options,i),label,
                  " (default)" if key==default else "",desc))
        op=input("Pilih nomor/nama (? bantuan"+(", Enter = "+default if default else "")+"): ").strip()
        if not op and default is not None:return default
        if op in ("?","h","help"):continue
        i=_match(options,op)
        if i is not None:return options[i][0]
        print("Pilihan tidak dikenal. Coba lagi.")

def _read_key(fd):
    c=os.read(fd,1)
    if not c:raise EOFError
    if c!=b"\x1b":return c
    if not select.select([fd],[],[],0.12)[0]:return b"ESC"
    sequence=os.read(fd,1)
    if sequence not in (b"[",b"O"):return b"ESC"
    seq=b""
    for _ in range(8):
        if not select.select([fd],[],[],0.08)[0]:break
        z=os.read(fd,1)
        if not z:break
        seq+=z
        if 64<=z[0]<=126:break
    return {b"A":b"UP",b"B":b"DOWN",b"H":b"HOME",b"F":b"END",
            b"5~":b"PGUP",b"6~":b"PGDN"}.get(seq,b"OTHER")

def choose(title,options,default=None):
    options=tuple(options)
    if not options or len({r[0] for r in options})!=len(options):raise ValueError("Menu tidak valid.")
    if default not in {r[0] for r in options}:default=None
    if not _can_arrow():return _fallback(title,options,default)
    fd=sys.stdin.fileno()
    try:saved=termios.tcgetattr(fd)
    except (OSError,termios.error):return _fallback(title,options,default)
    selected=_match(options,default) if default else 0
    width,height=shutil.get_terminal_size((80,24))
    width=max(20,width-2)
    visible=max(1,min(len(options),height-9))
    start=0
    typed=""
    help_mode=False
    old_count=0
    answer=None
    color=not os.environ.get("NO_COLOR")
    def emit(text):
        sys.stdout.write(text)
        sys.stdout.flush()
    def redraw():
        nonlocal old_count,start
        if selected<start:start=selected
        if selected>=start+visible:start=selected-visible+1
        start=min(start,max(0,len(options)-visible))
        tail=options[selected][2]
        desc=textwrap.wrap(tail,width=width,break_long_words=True,break_on_hyphens=False)[:3]
        lines=[title[:width],"Panah atas/bawah | Enter | Esc | angka"[:width]]
        for i in range(start,min(start+visible,len(options))):
            key,label,_=options[i]
            line=("%s [%s] %s" % (">" if i==selected else " ",_number(options,i),label))[:width]
            if i==selected and color:line="\x1b[32;1m"+line+"\x1b[0m"
            lines.append(line)
        lines.append(("Opsi %d/%d" % (selected+1,len(options)))[:width])
        lines.append("Tujuan / cara kerja:")
        lines.extend(desc+[""]*(3-len(desc)))
        lines.append(("Nomor: "+typed+" (Enter untuk pilih)" if typed else "Esc kembali; Enter pilih sorotan." if help_mode else "Ketik angka atau gunakan panah; ? bantuan.")[:width])
        if old_count:emit("\r"+("\x1b[%dA"%(old_count-1) if old_count>1 else ""))
        emit("\r\n".join("\x1b[2K"+l for l in lines))
        old_count=len(lines)
    try:
        tty.setcbreak(fd)
        emit("\x1b[?25l")
        redraw()
        while True:
            k=_read_key(fd)
            if k==b"UP":selected=(selected-1)%len(options);typed=""
            elif k==b"DOWN":selected=(selected+1)%len(options);typed=""
            elif k in (b"HOME",b"PGUP"):selected=0 if k==b"HOME" else max(0,selected-visible);typed=""
            elif k in (b"END",b"PGDN"):selected=len(options)-1 if k==b"END" else min(len(options)-1,selected+visible);typed=""
            elif k in (b"?",b"h",b"H"):help_mode=not help_mode
            elif k in (b"\x7f",b"\x08"):typed=typed[:-1]
            elif k in (b"\n",b"\r"):
                if typed:
                    i=_match(options,typed)
                    if i is None:typed="";redraw();continue
                    selected=i
                answer=options[selected][0];break
            elif k==b"ESC":
                answer=_back(options)
                if answer is None:raise Cancelled()
                break
            elif k==b"\x03":raise KeyboardInterrupt()
            elif k==b"\x04":raise EOFError()
            elif len(k)==1 and k in b"0123456789":
                if len(typed)<5:typed+=k.decode("ascii")
                i=_match(options,typed)
                if i is not None:selected=i
            redraw()
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,saved)
        if old_count:
            emit("\r"+("\x1b[%dA"%(old_count-1) if old_count>1 else ""))
            emit("\r\n".join("\x1b[2K" for _ in range(old_count)))
            emit("\r"+("\x1b[%dA"%(old_count-1) if old_count>1 else ""))
        emit("\x1b[?25h")
    label=next(row[1] for row in options if row[0]==answer)
    print("Dipilih: "+label)
    return answer

def confirm_question(title,yes_desc="Lanjutkan pilihan ini.",no_desc="Lewati tanpa menjalankan tugas."):
    """Choice for non-final optional workflow decisions only."""
    return choose(title,(("NO","Tidak",no_desc),("YES","Ya",yes_desc)),default="NO")=="YES"

