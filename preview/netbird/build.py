"""Build the separate, reproducible NetBird test package. Never build a store release."""

from pathlib import Path
import argparse
import hashlib
import io
import stat
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAME = "UniFi-NetBird-0.1.0-beta.1.zip"
TARBALL = "7715a3e396af81231412bfe63dbbd5ce6d1121532b8a56d0302f8a811da5b065"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(archive, output):
    if archive.stat().st_size != 15218100:
        raise ValueError("Unexpected client archive size")
    client = archive.read_bytes()
    if digest(client) != TARBALL:
        raise ValueError("Client archive checksum mismatch")
    with tarfile.open(fileobj=io.BytesIO(client), mode="r:gz") as tg:
        notice = tg.extractfile("LICENSE").read()
    files = {
        "__main__.py": (HERE / "session.py").read_bytes(),
        "selector.py": (ROOT / "selector.py").read_bytes(),
        "compat.py": (ROOT / "compat.py").read_bytes(),
        "README.md": (HERE / "README.md").read_bytes(),
        "LICENSE-NetBird.txt": notice,
        "client.tar.gz": client,
    }
    files["SHA256SUMS"] = "".join(
        f"{digest(blob)}  {name}\n" for name, blob in files.items()
    ).encode()
    output.mkdir(parents=True, exist_ok=True)
    package = output / NAME
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_STORED) as z:
        for name, body in files.items():
            entry = zipfile.ZipInfo(name, (2026, 12, 28, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(entry, body)
    with zipfile.ZipFile(package) as z:
        if (
            z.testzip()
            or z.namelist() != list(files)
            or any(z.read(k) != v for k, v in files.items())
        ):
            raise ValueError("Invalid archive")
    value = digest(package.read_bytes())
    (output / (NAME + ".sha256")).write_text(f"{value}  {NAME}\n")
    return value


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(build(args.archive, args.output))
