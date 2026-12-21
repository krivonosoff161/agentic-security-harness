"""Run in the clean child process. Python audit checks are not an OS sandbox."""

import os
import runpy
import sys
import traceback
from pathlib import Path

root = Path(__file__).resolve().parent
home = Path.cwd().resolve()
venv = Path(sys.executable).absolute().parent.parent
packages = venv / "Lib" / "site-packages"
src = root.parents[1] / "src"
if not (
    sys.flags.no_site
    and sys.flags.isolated
    and sys.dont_write_bytecode
    and (venv / "pyvenv.cfg").is_file()
    and os.environ.get("HOME") == str(home)
):
    raise SystemExit("use check.py")

blocked = set()
socket_lib = str(Path(sys.base_prefix) / "Lib" / "socket.py").casefold()
platform_lib = str(Path(sys.base_prefix) / "Lib" / "platform.py").casefold()
urllib_probe = str(packages / "urllib3" / "util" / "connection.py").casefold()


def guard(event, args):
    kind = None
    if event in {
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.sendto",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.getnameinfo",
    }:
        frame = sys._getframe(1)
        if event in {"socket.connect", "socket.bind"} and isinstance(args[1], tuple):
            if (
                frame.f_code.co_filename.casefold() == socket_lib
                and frame.f_code.co_name == "socketpair"
                and args[1][0] == "127.0.0.1"
            ):
                return
            if (
                event == "socket.bind"
                and args[1][:2] == ("::1", 0)
                and frame.f_code.co_filename.casefold() == urllib_probe
                and frame.f_code.co_name == "_has_ipv6"
            ):
                raise PermissionError("offline import")
        kind = "network"
    elif event in {
        "subprocess.Popen",
        "os.system",
        "os.startfile",
        "os.exec",
        "os.spawn",
    }:
        kind = "spawn"
    elif event == "open" and not isinstance(args[0], int):
        p = Path(os.fsdecode(args[0]))
        if str(p).casefold() == "nul":
            f = sys._getframe(1)
            for _ in range(10):
                if f is None:
                    break
                if (
                    f.f_code.co_filename.casefold() == platform_lib
                    and f.f_code.co_name == "_syscmd_ver"
                ):
                    raise PermissionError("offline platform probe")
                f = f.f_back
        if p.name.lower() in {
            ".env",
            ".netrc",
            "_netrc",
            "credentials",
            "credentials.json",
        } or (p.name.lower().startswith(".env.") and not p.is_relative_to(packages)):
            kind = "private"
        elif args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            if not p.resolve().is_relative_to(home):
                kind = "write"
    elif event in {
        "os.mkdir",
        "os.remove",
        "os.rmdir",
        "os.rename",
        "os.link",
        "os.symlink",
    }:
        for i in range(2 if event in {"os.rename", "os.link", "os.symlink"} else 1):
            if not Path(os.fsdecode(args[i])).resolve().is_relative_to(home):
                kind = "write"
    if kind:
        blocked.add(kind)
        raise PermissionError("offline example: " + kind)


sys.addaudithook(guard)
sys.prefix = sys.exec_prefix = str(venv)
sys.path.extend([str(root), str(src), str(packages)])
try:
    runpy.run_path(str(root / "scoring.py"), run_name="__main__")
except Exception as error:
    frames = traceback.extract_tb(error.__traceback__)
    print(
        "DIAGNOSTIC", type(error).__name__, [(Path(f.filename).name, f.lineno) for f in frames[-6:]]
    )
    raise SystemExit(1) from None
finally:
    if blocked:
        print("DIAGNOSTIC blocked:", sorted(blocked))
if blocked:
    raise SystemExit(5)
