"""Turns on "open Firefox at sign-in" inside a running Firefox and reports where the entry went.

    uv run --no-project tools/probes/firefox_open_at_sign_in.py <"direct" | portable root>

Start Firefox with `-marionette` and MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 in its environment. The probe
calls the function behind Firefox's own setting, because Firefox turns it on by itself for some users
only.
It passes when a Firefox under ppm sees its entry while the host has none, or, with "direct", when
the host has it. Firefox does not create the host's Run key, so that key must exist. The second
case changes it: use a disposable machine.
"""

import json
import socket
import sys
import time
import winreg
from pathlib import Path

PORT = 2828
START_LIMIT_SECONDS = 60
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
PREFIX = "Mozilla-Firefox-"

TURN_ON = """
return (async () => {
  const { LaunchOnLogin } = ChromeUtils.importESModule("resource://gre/modules/LaunchOnLogin.sys.mjs");
  await LaunchOnLogin.enable();
  return { version: Services.appinfo.version, seen: await LaunchOnLogin.isEnabled() };
})();
"""


class Marionette:
    """Firefox's own remote control: length-prefixed JSON over a local socket."""

    def __init__(self) -> None:
        deadline = time.monotonic() + START_LIMIT_SECONDS
        while True:
            try:
                self._socket = socket.create_connection(("127.0.0.1", PORT), timeout=START_LIMIT_SECONDS)
                break
            except ConnectionRefusedError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
        self._stream = self._socket.makefile("rb")
        self._count = 0
        self._read()

    def _read(self) -> object:
        length = b""
        while (byte := self._stream.read(1)) != b":":
            if not byte:
                raise ConnectionError("Firefox closed the connection")
            length += byte
        return json.loads(self._stream.read(int(length)))

    def call(self, command: str, **parameters: object) -> object:
        self._count += 1
        body = json.dumps([0, self._count, command, parameters]).encode()
        self._socket.sendall(str(len(body)).encode() + b":" + body)
        _, _, error, result = self._read()
        if error:
            raise RuntimeError(f"{command}: {error}")
        return result


def host_entries() -> list[str]:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        count = winreg.QueryInfoKey(key)[1]
        values = [winreg.EnumValue(key, index) for index in range(count)]
    return [f"{name} = {value}" for name, value, _ in values if name.startswith(PREFIX)]


def journal_entries(root: Path) -> list[str]:
    lines = (root / "Profiles/default/system/registry.jsonl").read_text(encoding="utf-8").splitlines()
    return [line for line in lines if PREFIX in line and "CurrentVersion" in line]


def main() -> int:
    direct = sys.argv[1] == "direct"
    if host_entries():
        raise SystemExit(f"the host already has an entry: {host_entries()}")
    firefox = Marionette()
    firefox.call("WebDriver:NewSession")
    firefox.call("Marionette:SetContext", value="chrome")
    answer = firefox.call("WebDriver:ExecuteScript", script=TURN_ON, args=[])
    on_host = host_entries()
    print("Firefox answered:", answer)
    print("on the host:", on_host)
    if not direct:
        print("in the portable root:", journal_entries(Path(sys.argv[1])))
    seen = answer["value"]["seen"]
    passed = seen and bool(on_host) == direct
    print("PASSED" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
