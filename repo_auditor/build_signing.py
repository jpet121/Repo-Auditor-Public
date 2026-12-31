"""Local Ed25519 identity. No key path or verification key is read from a receipt."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

# Existing private installations may opt in to their original local identity.
PRIVATE_INSTALL = os.environ.get("REPO_AUDITOR_PRIVATE_INSTALL") == "1"
LOCAL_RUNTIME = Path.home().resolve() / ".local" / "share" / "repo-auditor" / "Runtime"
if PRIVATE_INSTALL:
    HOME = Path(__file__).resolve().parents[3] / "Runtime" / "BuildIdentity"
elif (LOCAL_RUNTIME / "BuildIdentity").is_dir() and not (Path.home() / ".repo-auditor-identity").exists():
    HOME = LOCAL_RUNTIME / "BuildIdentity"
else:
    HOME = Path.home().resolve() / ".repo-auditor-identity"
PUBLIC = HOME/'verify.pem'
PRIVATE = HOME/'sign.pem'


def crypto(*args):
    return subprocess.run(['/usr/bin/openssl',*args],env={'PATH':'/usr/bin:/bin'},
                          stdin=subprocess.DEVNULL,capture_output=True,timeout=10,check=True)


def initialize():
    if not HOME.parent.is_dir() or HOME.parent.resolve() != HOME.parent:
        raise ValueError("Install the local runner first")
    if not HOME.exists():
        with tempfile.TemporaryDirectory(dir=HOME.parent) as d:
            folder = Path(d) / "identity"
            folder.mkdir(mode=0o700)
            key = folder / "sign.pem"
            crypto("genpkey", "-algorithm", "ED25519", "-out", key)
            crypto("pkey", "-in", key, "-pubout", "-out", folder / "verify.pem")
            (folder / "verify.pem").chmod(0o644)
            folder.rename(HOME)
    _check_permissions()


def canonical(payload):
    return b'Repo Auditor build v1\n'+json.dumps(payload,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def sign(payload):
    initialize()
    with tempfile.TemporaryDirectory() as d:
        message=Path(d)/'message'
        message.write_bytes(canonical(payload))
        signature=crypto('pkeyutl','-sign','-inkey',PRIVATE,'-rawin','-in',message).stdout
    return dict(payload,signature=signature.hex())


def verify(receipt, snapshot, log=None):
    if not isinstance(receipt, dict) or not isinstance(receipt.get("signature"), str):
        raise ValueError("A signed build receipt is required")
    payload = dict(receipt)
    signature = payload.pop("signature")
    if payload.get("snapshot") != snapshot:
        raise ValueError("Stale build receipt")
    if not PUBLIC.is_file() or PUBLIC.resolve() != PUBLIC:
        raise ValueError("Trusted runner identity unavailable")
    _verify_signature(payload, signature)
    if log is not None and hashlib.sha256(log).hexdigest() != payload["log_sha256"]:
        raise ValueError("Build log does not match the receipt")
    return payload["stages"]


def _check_permissions():
    for path in (HOME, PRIVATE, PUBLIC):
        if path.resolve() != path or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
            raise ValueError("Unsafe build identity permissions")
    if PRIVATE.stat().st_mode & 0o077:
        raise ValueError("Signing key must be private")


def _verify_signature(payload, signature):
    try:
        with tempfile.TemporaryDirectory() as d:
            sig = Path(d) / "signature"
            message = Path(d) / "message"
            message.write_bytes(canonical(payload))
            sig.write_bytes(bytes.fromhex(signature))
            crypto("pkeyutl", "-verify", "-pubin", "-inkey", PUBLIC, "-rawin", "-in", message, "-sigfile", sig)
    except (ValueError, subprocess.SubprocessError, OSError) as e:
        raise ValueError("Build receipt authentication failed") from e
