"""Owner-only file helpers shared by public delivery tooling.

Kept independent of private lab/release modules so the exportable tool surface
does not import private operations code.
"""
import os
import stat

from common import Hold


def private(path, *, directory=False):
    st = path.lstat()
    if (st.st_uid != os.getuid() or st.st_mode & 0o077
            or not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))):
        raise Hold("expected owner-only lab input")
    return path
