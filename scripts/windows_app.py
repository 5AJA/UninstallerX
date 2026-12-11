"""Release entry point: opens the desktop UI (each change still needs approval)."""
from multiprocessing import freeze_support

freeze_support()

from uninstallerx.app import ui

ui()
