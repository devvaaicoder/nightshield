import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from nightshield import terminal_ui, ui_text, missions, registry, projects

class MenuUXTests(unittest.TestCase):
    def test_numeric_fallback_and_descriptions(self):
        choices=(("1","Satu","Deskripsi satu."),("2","Dua","Deskripsi dua."))
        with patch.object(terminal_ui,"_can_arrow",return_value=False),patch("builtins.input",return_value="2"),patch("builtins.print") as out:
            self.assertEqual(terminal_ui.choose("Uji",choices),"2")
            self.assertIn("Deskripsi",str(out.call_args_list))
        with patch.object(terminal_ui,"_can_arrow",return_value=False),patch("builtins.input",return_value=""),patch("builtins.print"):
            self.assertEqual(terminal_ui.choose("Uji",choices,default="2"),"2")
    def test_catalog_coverage(self):
        self.assertEqual({x[0] for x in ui_text.PURPOSES}-{"0"},set(missions.PURPOSES))
        self.assertEqual({x[0] for x in ui_text.ENVIRONMENTS},set(projects.ENVIRONMENTS))
        self.assertEqual({x[0] for x in ui_text.TASKS},missions.KINDS)
        self.assertEqual({x[0] for x in ui_text.FORMATS},set(registry.IMPORT_FORMATS))
        self.assertGreaterEqual(len(ui_text.GLOSSARY),20)
        self.assertTrue(all(row[2] for row in ui_text.MAIN))
    @unittest.skipUnless(os.name=="posix","POSIX pty")
    def test_real_arrow_and_escape_restore_terminal(self):
        import fcntl, struct, termios, pty
        def exercise(keys,expected):
            master,slave=pty.openpty()
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",24,80,0,0))
            code="""import sys,termios
from nightshield.terminal_ui import choose
before=termios.tcgetattr(sys.stdin.fileno())
v=choose('UJI PANAH',(('1','Satu','Deskripsi satu'),('2','Dua','Deskripsi dua'),('0','Kembali','Kembali')))
print('CHOICE='+v)
print('RESTORED='+str(before==termios.tcgetattr(sys.stdin.fileno())))
"""
            env=dict(os.environ,TERM="xterm-256color")
            env.pop("NIGHTSHIELD_NUMERIC",None)
            child=subprocess.Popen([sys.executable,"-c",code],stdin=slave,stdout=slave,stderr=slave,env=env)
            os.close(slave);data=b""
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and b"Panah atas/bawah" not in data:
                    if select.select([master],[],[],.2)[0]:
                        try:data+=os.read(master,8192)
                        except OSError:break
                self.assertIn(b"Panah atas/bawah",data)
                os.write(master,keys)
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and b"RESTORED=True" not in data:
                    if select.select([master],[],[],.2)[0]:
                        try:data+=os.read(master,8192)
                        except OSError:break
                self.assertIn(("CHOICE="+expected).encode(),data)
                self.assertIn(b"RESTORED=True",data)
                self.assertEqual(child.wait(timeout=3),0)
            finally:
                if child.poll() is None:child.kill();child.wait()
                os.close(master)
        exercise(b"\x1b[B\r","2")
        exercise(b"\x1b","0")
        exercise(b"2\r","2")

if __name__=="__main__":unittest.main()
