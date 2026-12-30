"""Zero-code LockScope auto-installer triggered when LOCKSCOPE_AUTO_INSTALL=1."""

import os
import sys

if os.environ.get("LOCKSCOPE_AUTO_INSTALL") == "1":
    try:
        import lockscope_py

        lockscope_py.install(make_default=True)
    except Exception as exc:  # pragma: no cover - defensive startup guard
        if os.environ.get("LOCKSCOPE_DEBUG") == "1":
            sys.stderr.write(f"[lockscope sitecustomize] auto-install failed: {exc}\n")
