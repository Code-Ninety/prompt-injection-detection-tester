"""Builds the package, checks its size, installs it in an empty environment and uses it."""

import json
import subprocess
import sys
import tempfile
import tomllib
import venv
from pathlib import Path

NAME = "prompt-injection-detection-tester"
MODULE = NAME.replace("-", "_")


def main() -> None:
    """Build, measure, install and use; the first failure stops with an error."""
    project = tomllib.loads(Path("pyproject.toml").read_text("utf-8"))["project"]
    budget = json.loads(Path("size-budget.json").read_text("utf-8"))
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        # Without --wheel the wheel is built from the source archive, so that is tested too.
        build = [sys.executable, "-m", "build", "--no-isolation", "--outdir", name]
        subprocess.run(build, check=True, stdout=subprocess.DEVNULL)
        [wheel] = folder.glob("*.whl")
        [archive] = folder.glob("*.tar.gz")
        sizes = {
            "wheel": wheel.stat().st_size,
            "archive": archive.stat().st_size,
            "dependencies": len(project["dependencies"]),
        }
        for what, size in sizes.items():
            print(f"{what}: {size} of {budget[what]}")
        if any(size > budget[what] for what, size in sizes.items()):
            sys.exit("Larger than size-budget.json allows.")

        venv.create(folder / "env", with_pip=True)
        scripts = folder / "env" / ("Scripts" if sys.platform == "win32" else "bin")
        pip = [str(scripts / "python"), "-m", "pip", "--disable-pip-version-check", "install", "-q"]
        subprocess.run([*pip, wheel], check=True)

        use = f"import {MODULE} as m; assert len(m.load_cases(['notinject'])) == 339"
        subprocess.run([scripts / "python", "-c", use], check=True, cwd=folder)
        test = ["test", "--baseline", "--set", "llmail"]
        result = "False alarms\n  llmail/emails  0 of 160  0.0%\n"
        expect([scripts / NAME, *test], 0, result)
        expect([scripts / NAME, *test, "--limit", "0"], 2, "")
        expect([scripts / "python", "-m", MODULE, "--version"], 0, f"{project['version']}\n")
    print("library and command work")


def expect(command: list[str | Path], code: int, stdout: str) -> None:
    """Run a command; stop when its exit code or output is another (blanks do not count)."""
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if (result.returncode, result.stdout.split()) != (code, stdout.split()):
        sys.exit(f"{command} gave {result}")


if __name__ == "__main__":
    main()
