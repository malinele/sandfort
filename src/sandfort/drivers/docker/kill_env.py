"""What the driver's kill exec runs with, independent of the image and the sandbox env.

The kill exec stops a timed-out or capped command tree. It must not look ``sh`` up through
the container ``PATH`` (from the image ``ENV`` or the create env) and must not inherit loader
variables, or a planted ``sh``, ``cat``, ``sleep`` or ``rm`` could replace the kill script.
The ``PATH`` is Docker's default, the same value the credentialed git calls pin.

``/bin/sh`` is tried first. An image that has ``sh`` only elsewhere (a Nix image, or ``/usr/bin``
only) fails that start, so the kill is tried again with ``sh`` looked up through the fixed
``PATH`` below, never the image's.
"""

KILL_SHELLS: tuple[str, ...] = ("/bin/sh", "sh")
KILL_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
KILL_ENV: dict[str, str] = {
    "PATH": KILL_PATH,
    "LD_PRELOAD": "",
    "LD_LIBRARY_PATH": "",
    "LD_AUDIT": "",
}
