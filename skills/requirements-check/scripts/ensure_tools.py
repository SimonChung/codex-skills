"""Locate and optionally provision the requirements-check tools. Python 3.10+."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import site
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

REF = Path(__file__).resolve().parents[1] / "references"
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""


def user_path(key, default):
    path = Path(os.environ.get(key) or default).expanduser()
    return path if path.is_absolute() else default


DATA = (user_path("LOCALAPPDATA", Path.home() / "AppData/Local") if WINDOWS
        else user_path("XDG_DATA_HOME", Path.home() / ".local/share"))
ROOT = DATA / "codex-skills" / "requirements-check"
ELAN_HOME = user_path("ELAN_HOME", Path.home() / ".elan")
TOOLCHAIN = "leanprover/lean4:v4.36.0"
MATHLIB = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842"
REPO = "https://github.com/leanprover-community/mathlib4.git"
ELAN_ASSETS = {
    "x86_64-pc-windows-msvc.zip": "299606d5465efeb44be5601366c4867e668ca0bad96cf3d4e25654f8e271853c",
    "aarch64-apple-darwin.tar.gz": "168e74a381e01c4d6d322f04dc72ab08fec416cbfb3aaa7805f209231f61acf6",
    "x86_64-apple-darwin.tar.gz": "bc2d0b6e303237480fe03080469f758748775a3f84d84c979e6ecce0517f425e",
    "aarch64-unknown-linux-gnu.tar.gz": "bcbd317af7c5b6a14c55cbaa601045f4bd2513ec36ae38cc0764bd894e270695",
    "x86_64-unknown-linux-gnu.tar.gz": "797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4",
}


def run(*cmd, cwd=REF, env=None, timeout=60, stdin=""):
    proc = subprocess.run(cmd, cwd=cwd, env=env, input=stdin, timeout=timeout,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode:
        details = (proc.stderr or proc.stdout).strip()[-800:]
        raise RuntimeError(f"{Path(cmd[0]).name} exited {proc.returncode}: {details}")
    return proc.stdout.strip()


def install_elan(target):
    print("Installing Elan 4.5.0 for this user...", file=sys.stderr, flush=True)
    arch = platform.machine().lower().replace("amd64", "x86_64").replace("arm64", "aarch64")
    suffix = {"Windows": "pc-windows-msvc.zip", "Darwin": "apple-darwin.tar.gz",
              "Linux": "unknown-linux-gnu.tar.gz"}.get(platform.system())
    asset = f"{arch}-{suffix}"
    if asset not in ELAN_ASSETS:
        raise RuntimeError(f"No pinned Elan installer for {platform.system()} {arch}")
    url = "https://github.com/leanprover/elan/releases/download/v4.5.0/elan-" + asset
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / asset
        with urllib.request.urlopen(url, timeout=90) as response:
            archive.write_bytes(response.read())
        if hashlib.sha256(archive.read_bytes()).hexdigest() != ELAN_ASSETS[asset]:
            raise RuntimeError("Elan installer SHA-256 mismatch")
        installer = Path(tmp) / ("elan-init" + EXE)
        if WINDOWS:
            with zipfile.ZipFile(archive) as bundle:
                installer.write_bytes(bundle.read(installer.name))
        else:
            with tarfile.open(archive) as bundle:
                member = next((m for m in bundle if m.isfile() and Path(m.name).name == installer.name), None)
                if not member:
                    raise RuntimeError("Elan installer missing from archive")
                installer.write_bytes(bundle.extractfile(member).read())
            installer.chmod(0o700)
        run(installer, "-y", "--no-modify-path", "--default-toolchain", "none",
            env={**os.environ, "ELAN_HOME": str(target)}, timeout=180)


def lean_tools(install, changes):
    elan = ELAN_HOME / "bin" / ("elan" + EXE)
    if not elan.is_file():
        found = shutil.which("elan")
        if found:
            elan = Path(found)
        elif install:
            install_elan(ELAN_HOME)
            changes.append("elan")
        else:
            raise RuntimeError("Elan missing")
    env = {**os.environ, "ELAN_HOME": str(ELAN_HOME)}
    version = run(elan, "--version", env=env)
    if not any(line.split(" ")[0] == TOOLCHAIN for line in run(elan, "toolchain", "list", env=env).splitlines()):
        if not install:
            raise RuntimeError(f"Missing {TOOLCHAIN}")
        print(f"Installing {TOOLCHAIN} with Lake...", file=sys.stderr, flush=True)
        run(elan, "toolchain", "install", TOOLCHAIN, timeout=1800, env=env)
        changes.append(TOOLCHAIN)
    prefix = Path(run(elan, "run", TOOLCHAIN, "lean", "--print-prefix", env=env))
    lean, lake = (prefix / "bin" / (tool + EXE) for tool in ("lean", "lake"))
    lean_version, lake_version = run(lean, "--version"), run(lake, "--version")
    if "version 4.36.0," not in lean_version or "Lean version 4.36.0" not in lake_version:
        raise RuntimeError(f"Unexpected Lean/Lake versions: {lean_version}, {lake_version}")
    return {"elan": str(elan), "elan_version": version, "lean": str(lean), "lean_version": lean_version,
            "lake": str(lake), "lake_version": lake_version}


Z3_PROBE = """
import z3
x = z3.Bool('x')
s = z3.Solver()
s.assert_and_track(x, 'A')
s.assert_and_track(z3.Not(x), 'B')
if s.check() != z3.unsat or set(map(str, s.unsat_core())) != {'A', 'B'}:
    raise RuntimeError('Z3 unsat core probe failed')
print(z3.get_version_string())
"""


def probe_z3(python, candidates):
    version = run(python, "-E", "-B", "-c", Z3_PROBE)
    for binary in candidates:
        if not binary or not Path(binary).is_file():
            continue
        try:
            cli = run(binary, "--version")
            if (cli.startswith("Z3 version " + version + " ")
                    and run(binary, "-in", "-smt2", stdin="(assert false)\n(check-sat)\n") == "unsat"):
                return {"python": str(python), "cli": str(binary), "version": version}
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            continue
    raise RuntimeError(f"No working Z3 CLI matching Python Z3 {version}")


def z3_tools(install, changes):
    binary = "z3" + EXE
    candidates = [Path(sys.prefix) / "bin" / binary, Path(sys.executable).parent / binary,
                  Path(site.getuserbase()) / "bin" / binary, shutil.which("z3")]
    executable = "Scripts/python.exe" if WINDOWS else "bin/python"
    try:
        return probe_z3(sys.executable, candidates)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        reason = str(exc)
    for home in sorted(ROOT.glob("z3-5.5.0*")):
        python = home / executable
        if not (home / "pyvenv.cfg").is_file() or not python.is_file() or (home / ".incomplete").exists():
            continue
        try:
            return probe_z3(python, [home / "bin" / binary, python.parent / binary])
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            reason = str(exc)
    if not install:
        raise RuntimeError(reason)
    print("Preparing a private Z3 environment...", file=sys.stderr, flush=True)
    # A venv embeds absolute paths. Create in place, never relocate or overwrite an older one.
    ROOT.mkdir(parents=True, exist_ok=True)
    home = Path(tempfile.mkdtemp(prefix="z3-5.5.0-", dir=ROOT))
    pending = home / ".incomplete"
    python = home / executable
    try:
        pending.touch()
        run(sys.executable, "-I", "-m", "venv", home, timeout=180)
        if (not (home / "pyvenv.cfg").is_file()
                or Path(run(python, "-I", "-c", "import sys; print(sys.prefix)")).resolve() != home.resolve()):
            raise RuntimeError(f"Not a usable private venv: {home}")
        run(python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
            "--no-input", "--only-binary=:all:", "--require-hashes",
            "--index-url", "https://pypi.org/simple", "-r", REF / "z3-requirements.txt", timeout=600)
        result = probe_z3(python, [home / "bin" / binary, python.parent / binary])
        pending.unlink()
    except Exception:
        if home.resolve().parent == ROOT.resolve() and home.name.startswith("z3-5.5.0-"):
            shutil.rmtree(home, ignore_errors=True)
        raise
    changes.append("z3-solver")
    return result


def inspect_mathlib(project):
    if (project / "lean-toolchain").read_text(encoding="utf-8-sig").strip() != TOOLCHAIN:
        raise ValueError("Lean version mismatch")
    lock = json.loads((project / "lake-manifest.json").read_text(encoding="utf-8-sig"))
    packages = project / ".lake/packages"
    source = packages / "mathlib"
    pinned = {p["name"]: p["rev"] for p in lock["packages"]}
    if pinned.get("mathlib") != MATHLIB or run("git", "rev-parse", "HEAD", cwd=source) != MATHLIB:
        raise ValueError("Mathlib revision mismatch")
    expected = json.loads((source / "lake-manifest.json").read_text(encoding="utf-8-sig"))
    for item in expected["packages"]:
        name = item["name"]
        if pinned.get(name) != item["rev"] or run("git", "rev-parse", "HEAD", cwd=packages / name) != item["rev"]:
            raise ValueError(f"Wrong dependency revision: {name}")
    if not (source / ".lake/build/lib/lean/Mathlib.olean").is_file():
        raise ValueError("Mathlib cache missing")


def check_proofs(tools, project):
    # Use the toolchain directly. Verification must not make Lake fetch missing packages.
    paths = [str(p) for p in (project / ".lake/packages").glob("*/.lake/build/lib/lean")]
    env = {**os.environ, "LEAN_PATH": os.pathsep.join(paths)}
    for file, theorems in (("approval.lean", ("'conflict'", "'revised'")),
                           ("check_mathlib.lean", ("'requirementsCheckSquare'",))):
        output = run(tools["lean"], REF / file, env=env, timeout=600)
        if not all(t in output for t in theorems) or "sorryAx" in output or "uses 'sorry'" in output:
            raise RuntimeError(f"Incomplete Lean proof: {file}")


def provision_mathlib(tools, project):
    print("Preparing Mathlib 4.36.0 and its precompiled cache...", file=sys.stderr, flush=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "2",
           "GIT_CONFIG_KEY_0": "core.autocrlf", "GIT_CONFIG_VALUE_0": "false",
           "GIT_CONFIG_KEY_1": "core.longpaths", "GIT_CONFIG_VALUE_1": "true",
           "PATH": str(Path(tools["lake"]).parent) + os.pathsep + os.environ.get("PATH", "")}
    if WINDOWS:
        env.setdefault("RAYON_NUM_THREADS", "4")
        env.setdefault("LEAN_NUM_THREADS", "4")
    (project / "lean-toolchain").write_text(TOOLCHAIN + "\n", encoding="utf-8")
    (project / "lakefile.toml").write_text(
        f'name = "Requirements"\n\n[[require]]\nname = "mathlib"\ngit = "{REPO}"\nrev = "{MATHLIB}"\n',
        encoding="utf-8")
    source = project / ".lake/packages/mathlib"
    run("git", "clone", "--branch", "v4.36.0", "--depth", "1", REPO, source,
        cwd=project, env=env, timeout=900)
    if run("git", "rev-parse", "HEAD", cwd=source) != MATHLIB:
        raise RuntimeError("Unexpected mathlib tag, stopping before Lake execution")
    run(tools["lake"], "update", cwd=project, env={**env, "MATHLIB_NO_CACHE_ON_UPDATE": "1"}, timeout=1200)
    run(tools["lake"], "exe", "cache", "get", cwd=project, env=env, timeout=3600)
    inspect_mathlib(project)
    check_proofs(tools, project)


def mathlib_tools(tools, install, changes):
    if not shutil.which("git"):
        raise RuntimeError("Git required to verify or fetch Mathlib")
    issues = []
    # Long .olean.private.hash paths can exceed MAX_PATH during leantar extraction.
    library = DATA / "Lean" if WINDOWS else ROOT
    projects = sorted(library.glob("rc-436-*")) + [DATA / "Lean/Requirements"]
    for project in projects:
        if not project.is_dir():
            continue
        try:
            inspect_mathlib(project)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
            issues.append(f"{project}: {exc}")
            continue
        return {"project": str(project), "revision": MATHLIB, "proofs_checked": False}
    if not install:
        raise RuntimeError("; ".join(issues) or "No matching Mathlib workspace")
    library.mkdir(parents=True, exist_ok=True)
    # Stage separately so a failed fetch never overwrites a project or looks ready.
    with tempfile.TemporaryDirectory(prefix="t-", dir=library) as tmp:
        staging = Path(tmp) / "p"
        project = library / ("rc-436-" + Path(tmp).name.removeprefix("t-"))
        if WINDOWS and len(str(project)) > 100:
            raise RuntimeError("Mathlib path too long for Windows cache extraction: " + str(library))
        staging.mkdir()
        provision_mathlib(tools, staging)
        staging.rename(project)
    changes.append("mathlib")
    return {"project": str(project), "revision": MATHLIB, "proofs_checked": True, "other_projects": issues}


def inspect_tools(install=False):
    changes, errors = [], {}
    result = {"installed": changes, "errors": errors}
    for key, action in (
        ("z3", lambda: z3_tools(install, changes)),
        ("lean", lambda: lean_tools(install, changes)),
        ("mathlib", lambda: mathlib_tools(result["lean"], install, changes)),
    ):
        if key == "mathlib" and "lean" not in result:
            errors[key] = "Lean unavailable"
            continue
        try:
            result[key] = action()
        except (OSError, RuntimeError, ValueError, tarfile.TarError, zipfile.BadZipFile,
                subprocess.SubprocessError) as exc:
            errors[key] = str(exc)
    return result


@contextmanager
def install_lock():
    """Let the OS release this per-user lock on exit, including an interrupted install."""
    ROOT.mkdir(parents=True, exist_ok=True)
    with (ROOT / "setup.lock").open("a+b") as handle:
        handle.seek(0)
        if WINDOWS:
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def ensure(install=False, verify=False):
    report = inspect_tools()
    if install and report["errors"]:
        try:
            with install_lock():
                # Another process may have completed setup after our first probe.
                report = inspect_tools(True)
        except OSError as exc:
            report["errors"]["setup"] = f"Cannot lock setup directory, check for another installer: {exc}"
    # A slow or failed proof is not evidence of a missing installation.
    if verify and "mathlib" in report and not report["mathlib"]["proofs_checked"]:
        try:
            check_proofs(report["lean"], Path(report["mathlib"]["project"]))
            report["mathlib"]["proofs_checked"] = True
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            report["errors"]["proofs"] = str(exc)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", action="store_true", help="Provision missing user tools")
    parser.add_argument("--verify", action="store_true", help="Also check Lean proofs and import Mathlib")
    args = parser.parse_args()
    report = ensure(args.install, args.verify)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int(bool(report["errors"]))


if __name__ == "__main__":
    sys.exit(main())
