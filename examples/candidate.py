import subprocess


def normalize_username(value: str) -> str:
    return value.strip().casefold()


def run_script(command: str) -> None:
    # Demonstration only: CodeGuard should flag shell=True.
    subprocess.run(command, shell=True, check=False)
