"""Prepare writable runtime paths, drop privileges, and launch the container command."""

from __future__ import annotations

import os
import pwd
import sys
from pathlib import Path


def main() -> None:
    if not sys.argv[1:]:
        raise SystemExit("A container command is required.")

    account = pwd.getpwnam("ids")
    log_directory = Path("/app/logs")
    log_directory.mkdir(parents=True, exist_ok=True)

    if os.geteuid() == 0:
        for path in (log_directory, *log_directory.rglob("*")):
            try:
                os.chown(path, account.pw_uid, account.pw_gid)
            except OSError:
                # Docker Desktop bind mounts can expose synthetic ownership.
                pass
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
