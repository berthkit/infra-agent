# ruff: noqa: E402 - imports follow the platform assertion that narrows mypy
"""Windows process trees: start suspended, place in a Job Object, then resume.

Starting suspended closes the race in which the tool (or a launcher in front of
it) spawns children before it is in the job. The job has KILL_ON_JOB_CLOSE, so
the whole tree dies with infra even if infra itself crashes.
"""

import sys

assert sys.platform == "win32"  # noqa: S101 - narrows the platform for mypy

import ctypes
import subprocess
from collections.abc import Sequence
from ctypes import wintypes
from typing import Any

_CREATE_SUSPENDED = 0x00000004
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")

_kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
_kernel32.CreateJobObjectW.restype = wintypes.HANDLE
_kernel32.SetInformationJobObject.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.DWORD,
]
_kernel32.SetInformationJobObject.restype = wintypes.BOOL
_kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
_kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
_kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
_kernel32.TerminateJobObject.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
# Not in the documented Win32 API, but stable and widely used; Popen does not
# expose the main thread handle that ResumeThread would need.
_ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
_ntdll.NtResumeProcess.restype = ctypes.c_long


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    )


class _IoCounters(ctypes.Structure):
    _fields_ = tuple(
        (name, ctypes.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    )


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = (
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


class JobError(OSError):
    """The tool could not be placed in a job object; it was killed instead of run."""


def _new_job() -> int:
    job: int | None = _kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    info = _ExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _kernel32.SetInformationJobObject(
        job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info)
    ):
        error = ctypes.WinError(ctypes.get_last_error())
        close_job(job)
        raise error
    return job


def start_in_job(cmd: Sequence[str], **popen_kwargs: Any) -> tuple[subprocess.Popen[bytes], int]:
    """Start ``cmd`` suspended in a new process group, inside a new job, then resume it."""
    job = _new_job()
    flags = _CREATE_SUSPENDED | subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        proc: subprocess.Popen[bytes] = subprocess.Popen(cmd, creationflags=flags, **popen_kwargs)
    except BaseException:
        close_job(job)
        raise
    try:
        handle = int(proc._handle)  # type: ignore[attr-defined]  # Popen keeps it private
        if not _kernel32.AssignProcessToJobObject(job, handle) or _ntdll.NtResumeProcess(handle):
            msg = "could not place the tool in a job object"
            raise JobError(msg)
    except BaseException:
        # Also on Ctrl+C here: the process is still suspended and never ran the tool.
        _discard(proc)
        close_job(job)
        raise
    return proc, job


def _discard(proc: subprocess.Popen[bytes]) -> None:
    proc.kill()
    proc.wait()
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            pipe.close()


def terminate_job(job: int) -> None:
    _kernel32.TerminateJobObject(job, 1)


def close_job(job: int) -> None:
    _kernel32.CloseHandle(job)
