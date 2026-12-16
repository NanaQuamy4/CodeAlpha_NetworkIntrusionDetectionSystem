"""Find and start Suricata, the program that inspects the packets."""

import ipaddress
import os
import shutil
import subprocess
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
RULES = PROJECT / "rules" / "local.rules"


class SuricataError(Exception):
    """Suricata is missing, or it would not start."""


def find_program():
    """Return the paths of Suricata and of its settings file."""
    folders = [Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
               / "Suricata"]
    program = os.environ.get("SURICATA") or shutil.which("suricata")
    if not program:
        for folder in folders:
            if (folder / "suricata.exe").exists():
                program = str(folder / "suricata.exe")
    if not program:
        raise SuricataError(
            "Suricata is not installed. Download the Windows 64-bit installer "
            "from https://suricata.io/download/ and run it.")

    for config in (Path(program).with_name("suricata.yaml"),
                   Path("/etc/suricata/suricata.yaml")):
        if config.exists():
            return program, str(config)
    raise SuricataError(f"Found {program}, but not its suricata.yaml file.")


def base_command(log_folder):
    program, config = find_program()
    # -S: use only our rules.  -l: where to write the logs.
    # -k none: accept wrong checksums. Windows lets the network card fill them
    #          in later, so our own outgoing packets always look wrong here.
    return [program, "-c", config, "-S", str(RULES), "-l", str(log_folder),
            "-k", "none"]


def run_and_wait(command):
    result = subprocess.run(command, capture_output=True, text=True,
                            errors="replace", check=False)
    output = (result.stdout + result.stderr).strip()
    if result.returncode != 0:
        raise SuricataError(f"Suricata reported a problem:\n{output}")
    return output


def version():
    program, _config = find_program()
    return run_and_wait([program, "-V"])


def test_rules(log_folder):
    """Ask Suricata to check the rules without capturing anything."""
    return run_and_wait(base_command(log_folder) + ["-T"])


def inspect_file(capture, log_folder):
    """Run Suricata over a saved capture instead of the live network.

    One thread only: with several, the counting rules sometimes counted too
    much, and the result changed from run to run.
    """
    return run_and_wait(base_command(log_folder)
                        + ["-r", str(capture), "--runmode", "single"])


def start_live(address, log_folder):
    """Start watching the network card that has this address."""
    command = base_command(log_folder) + ["-i", address]
    if not ipaddress.ip_address(address).is_private:
        # Suricata expects a home network to use private addresses.
        command += ["--set", f"vars.address-groups.HOME_NET=[{address}/32]"]
    console = (log_folder / "console.txt").open("w", encoding="utf-8")
    with console:  # Suricata keeps its own copy of the open file
        return subprocess.Popen(command, stdout=console,
                                stderr=subprocess.STDOUT)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
