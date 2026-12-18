"""Assemble checksums and a Homebrew formula from the exact release archives."""
import argparse
import hashlib
from pathlib import Path
import re

TARGETS = {
    "arm": "aarch64-apple-darwin",
    "intel": "x86_64-apple-darwin",
    "linux": "x86_64-unknown-linux-gnu",
    "linux_arm": "aarch64-unknown-linux-gnu",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assemble(directory: Path, tag: str, repository: str) -> None:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", tag):
        raise ValueError("Use a version tag such as v0.1.0 or v0.1.0-alpha.1")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+", repository):
        raise ValueError("Expected a GitHub owner/repository")
    archives = {kind: directory / f"geometerdb-{target}.tar.gz"
                for kind, target in TARGETS.items()}
    for path in archives.values():
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing binary archive {path.name}")
    website = f"https://github.com/{repository}"
    url = f"{website}/releases/download/{tag}"
    formula = directory / "geometerdb.rb"
    formula.write_text(f'''class Geometerdb < Formula
  desc "Check agent actions against live facts and verify signed receipts"
  homepage "{website}"
  version "{tag[1:]}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{url}/{archives['arm'].name}"
      sha256 "{sha256(archives['arm'])}"
    end

    on_intel do
      url "{url}/{archives['intel'].name}"
      sha256 "{sha256(archives['intel'])}"
    end
  end

  on_linux do
    on_arm do
      url "{url}/{archives['linux_arm'].name}"
      sha256 "{sha256(archives['linux_arm'])}"
    end

    on_intel do
      url "{url}/{archives['linux'].name}"
      sha256 "{sha256(archives['linux'])}"
    end
  end

  def install
    bin.install "geometerdb"
  end

  test do
    assert_match "Completed all 4 acts", shell_output("#{{bin}}/geometerdb demo")
  end
end
''', encoding="utf-8")
    files = [*archives.values(), formula, *directory.glob("*.whl"), *directory.glob("*.tgz")]
    lines = [f"{sha256(path)}  {path.name}\n" for path in sorted(files)]
    (directory / "SHA256SUMS.txt").write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repository", default="GeometerLabs/geometerdb")
    options = parser.parse_args()
    assemble(options.directory, options.tag, options.repository)
