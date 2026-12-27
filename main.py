import os
import platform
import sys

# Automatically use local virtual environment if available (cross-platform)
_ROOT = os.path.dirname(os.path.abspath(__file__))
if platform.system().lower() == "windows":
    _VENV_CANDIDATES = [
        os.path.join(_ROOT, ".venv", "Scripts", "python.exe"),
        os.path.join(_ROOT, "venv", "Scripts", "python.exe"),
    ]
else:
    _VENV_CANDIDATES = [
        os.path.join(_ROOT, ".venv", "bin", "python3"),
        os.path.join(_ROOT, ".venv", "bin", "python"),
        os.path.join(_ROOT, "venv", "bin", "python3"),
        os.path.join(_ROOT, "venv", "bin", "python"),
    ]

for _venv_py in _VENV_CANDIDATES:
    if os.path.isfile(_venv_py) and os.path.abspath(sys.executable) != os.path.abspath(_venv_py):
        try:
            import rich  # noqa: F401
        except ImportError:
            os.execv(_venv_py, [_venv_py] + sys.argv)
        break

from canarypdf.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
