from __future__ import annotations

import asyncio
import random
import shutil
import time
from dataclasses import dataclass, field

from .schemas import CommandTrace
from .validation import assert_no_shell_metacharacters, sanitize_display_text


@dataclass
class InterfaceCircuitBreaker:
    """Pauses execution briefly after N consecutive firmware/USB/HCI faults."""

    failure_threshold: int = 3
    cooldown_sec: float = 20.0
    consecutive_faults: dict[str, int] = field(default_factory=dict)
    open_until_mono: dict[str, float] = field(default_factory=dict)

    def is_open(self, iface: str) -> bool:
        deadline = self.open_until_mono.get(iface, 0.0)
        if deadline > time.monotonic():
            return True
        if deadline > 0.0:
            self.open_until_mono.pop(iface, None)
            self.consecutive_faults[iface] = 0
        return False

    def record_success(self, iface: str) -> None:
        self.consecutive_faults[iface] = 0
        self.open_until_mono.pop(iface, None)

    def record_fault(self, iface: str) -> bool:
        count = self.consecutive_faults.get(iface, 0) + 1
        self.consecutive_faults[iface] = count
        if count >= self.failure_threshold:
            self.open_until_mono[iface] = time.monotonic() + self.cooldown_sec
            return True
        return False

    def fault_count(self, iface: str) -> int:
        return self.consecutive_faults.get(iface, 0)


def which_binary(name: str) -> str | None:
    assert_no_shell_metacharacters(name, "binary")
    return shutil.which(name)


async def run_argv(
    argv: list[str],
    *,
    timeout_sec: float = 10.0,
    retries: int = 1,
    base_backoff_sec: float = 0.35,
    max_output_bytes: int = 512 * 1024,
) -> tuple[int | None, str, str, CommandTrace]:
    """Execute an explicit argv list without shell=True, with bounded retry + jitter."""
    if not argv:
        raise ValueError("argv cannot be empty")
    for idx, token in enumerate(argv):
        if "\x00" in token:
            raise ValueError(f"Null byte in argv[{idx}]")

    attempts = 0
    last_rc: int | None = None
    last_stdout = ""
    last_stderr = ""
    last_error: str | None = None
    timed_out = False
    start_total = time.monotonic()

    max_attempts = max(1, retries + 1)
    while attempts < max_attempts:
        attempts += 1
        timed_out = False
        last_error = None
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            last_rc = proc.returncode
            last_stdout = stdout_b[:max_output_bytes].decode("utf-8", errors="replace")
            last_stderr = stderr_b[:max_output_bytes].decode("utf-8", errors="replace")
            if last_rc == 0:
                break
        except asyncio.TimeoutError:
            timed_out = True
            last_error = f"Timed out after {timeout_sec:.1f}s"
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    pass
        except FileNotFoundError:
            last_error = f"Binary not found: {argv[0]}"
            last_rc = None
            break
        except OSError as exc:
            last_error = sanitize_display_text(exc, max_len=200)
            last_rc = None

        if attempts < max_attempts:
            jitter = random.uniform(0.05, 0.25)
            await asyncio.sleep(base_backoff_sec * (2 ** (attempts - 1)) + jitter)

    duration_ms = int((time.monotonic() - start_total) * 1000)
    trace = CommandTrace(
        argv=list(argv),
        return_code=last_rc,
        duration_ms=duration_ms,
        attempts=attempts,
        stdout_excerpt=sanitize_display_text(last_stdout, max_len=400),
        stderr_excerpt=sanitize_display_text(last_stderr, max_len=300),
        timed_out=timed_out,
        error=last_error,
    )
    return last_rc, last_stdout, last_stderr, trace
