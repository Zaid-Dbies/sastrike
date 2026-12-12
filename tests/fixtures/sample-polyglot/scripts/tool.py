import subprocess

# NOTE: fake, pattern-matching only — not a real credential.
password = "hunter2hunter2"


def run(cmd: str) -> None:
    # Intentionally vulnerable: shell=True with interpolated input (fixture only).
    subprocess.run(cmd, shell=True, check=False)


if __name__ == "__main__":
    run("echo hello")
