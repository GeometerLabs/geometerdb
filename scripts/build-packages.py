"""Pack the native CLI alongside the pure SDKs, with no install-time downloads.

Run with Python 3.11+, wheel and npm. Inputs are already-built target binaries.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "sdk"
TARGETS = {
    "x86_64-unknown-linux-gnu": ("linux", "x64", "manylinux_2_35_x86_64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64", "manylinux_2_39_aarch64"),
    "x86_64-apple-darwin": ("darwin", "x64", "macosx_11_0_x86_64"),
    "aarch64-apple-darwin": ("darwin", "arm64", "macosx_11_0_arm64"),
}


def pack_npm(directory, dest):
    shutil.copyfile(ROOT / "LICENSE", directory / "LICENSE")
    subprocess.run(["npm", "pack", "--ignore-scripts", "--offline", "--pack-destination", dest],
                   cwd=directory, env={**os.environ, "npm_config_cache": str(directory.parent / "npm-cache")}, check=True)


def pack_wheel(directory, binary, platform, dest):
    meta = tomllib.loads((SDK / "python/pyproject.toml").read_text())["project"]
    version = meta["version"]
    dist = directory / f"geometerdb-{version}.dist-info"
    dist.mkdir(parents=True)
    package = directory / "geometerdb_bin"
    package.mkdir()
    (package / "__init__.py").touch()
    shutil.copy2(binary, package / "geometerdb")
    (package / "geometerdb").chmod(0o755)
    shutil.copy2(SDK / "python/geometerdb.py", directory)
    shutil.copy2(ROOT / "LICENSE", dist)
    (dist / "METADATA").write_text(
        f"Metadata-Version: 2.2\nName: geometerdb\nVersion: {version}\n"
        f"Summary: {meta['description']}\nLicense: Apache-2.0\n"
        f"Requires-Python: {meta['requires-python']}\nProject-URL: Source, {meta['urls']['Source']}\n\n"
    )
    (dist / "WHEEL").write_text(
        f"Wheel-Version: 1.0\nGenerator: geometerdb\nRoot-Is-Purelib: false\nTag: py3-none-{platform}\n"
    )
    (dist / "entry_points.txt").write_text("[console_scripts]\ngeometerdb = geometerdb:main\n")
    subprocess.run([sys.executable, "-m", "wheel", "pack", directory, "-d", dest], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    platform, cpu, wheel_platform = TARGETS[args.target]
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        pack_wheel(stage / "wheel", args.binary, wheel_platform, dest)
        client = stage / "client"
        client.mkdir()
        meta = json.loads((SDK / "typescript/package.json").read_text())
        for name in ["package.json", *meta["files"]]:
            shutil.copy2(SDK / "typescript" / name, client)
        shutil.copy2(ROOT / "README.md", client)
        pack_npm(client, dest)
        native = stage / "native"
        native.mkdir()
        package = f"@geometer/geometerdb-cli-{platform}-{cpu}"
        if meta["optionalDependencies"][package] != meta["version"]:
            raise ValueError("CLI and SDK package versions differ")
        native_meta = {"name": package, "version": meta["version"], "os": [platform],
                       "cpu": [cpu], "files": ["geometerdb"], "license": meta["license"],
                       "repository": meta["repository"]}
        if platform == "linux":
            native_meta["libc"] = ["glibc"]
        (native / "package.json").write_text(json.dumps(native_meta, indent=2))
        shutil.copy2(args.binary, native / "geometerdb")
        (native / "geometerdb").chmod(0o755)
        pack_npm(native, dest)


if __name__ == "__main__":
    main()
