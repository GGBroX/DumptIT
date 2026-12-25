"""UI-independent export jobs, progress events, cancellation and metrics.

This module deliberately has no Tkinter dependency. Workers receive an immutable
ExportJob and an ExportObserver; all widget access remains in the UI thread.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
import queue
import threading
import time
from typing import Callable, Iterator

try:
    import resource as _resource
except ImportError:  # pragma: no cover - platform dependent
    _resource = None


IDLE = "IDLE"
PREPARING = "PREPARING"
RUNNING = "RUNNING"
CANCELLING = "CANCELLING"
CANCELLED = "CANCELLED"
COMPLETED = "COMPLETED"
FAILED = "FAILED"
TERMINAL_STATES = frozenset({CANCELLED, COMPLETED, FAILED})


class ExportCancelled(Exception):
    """Cooperative export cancellation, distinct from an export failure."""


@dataclass(frozen=True, slots=True)
class ExportJob:
    job_id: str
    project_root: Path
    output_path: Path
    profile_name: str
    include_patterns: tuple[str, ...]
    exclude_dirs: frozenset[str]
    exclude_files: frozenset[str]
    skip_binary: bool
    header_full_path: bool
    export_format: str
    compression: str
    zip_level: int
    add_timestamp: bool
    keep_old: int
    keep_original_extension: bool
    cold_ascii: bool = False
    archive_path: Path | None = None


@dataclass(frozen=True, slots=True)
class ExportResult:
    included: int
    skipped: int
    output_path: Path
    deleted_old: int = 0
    failed_delete: int = 0
    metrics: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class ExportProgressEvent:
    job_id: str
    sequence: int
    event_type: str
    phase: str
    completed_units: int | None = None
    total_units: int | None = None
    unit_name: str = ""
    current_item: str = ""
    elapsed_seconds: float = 0.0
    message: str = ""


def process_max_rss_bytes() -> int | None:
    """Return process high-water RSS, not Python allocated memory."""
    if _resource is None:
        return None
    value = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
    if value <= 0:
        return None
    import sys
    return int(value if sys.platform in {"darwin", "win32"} else value * 1024)


class ExportMetrics:
    """Mutable per-job measurements; never serialized into COLD payloads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[str, int | float] = {}
        self._max_rss_bytes = process_max_rss_bytes()

    def record_ns(self, name: str, elapsed_ns: int) -> None:
        if not name or elapsed_ns < 0:
            raise ValueError("Invalid export metric")
        with self._lock:
            self._values[name] = int(self._values.get(name, 0)) + int(elapsed_ns)
        # getrusage is deliberately sampled at initialization and snapshot, not
        # per token/posting. High-water RSS remains exact at snapshot while hot
        # path instrumentation does not multiply system calls by record count.

    def add_value(self, name: str, amount: int) -> None:
        if not name or amount < 0:
            raise ValueError("Invalid export counter")
        with self._lock:
            self._values[name] = int(self._values.get(name, 0)) + int(amount)

    def set_value(self, name: str, value: int | float) -> None:
        if not name or value < 0:
            raise ValueError("Invalid export metric")
        with self._lock:
            self._values[name] = value

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        started = time.perf_counter_ns()
        try:
            yield
        finally:
            self.record_ns(name, time.perf_counter_ns() - started)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            values = dict(sorted(self._values.items()))
            rss = self._max_rss_bytes
        current_rss = process_max_rss_bytes()
        if current_rss is not None:
            rss = max(rss or 0, current_rss)
        values["max_rss_bytes"] = rss
        values["memory_scope"] = "PROCESS_HIGH_WATER_RSS"
        values["python_allocated_memory"] = "NOT_MEASURED"
        return values


class ExportObserver:
    """Thread-safe event and measurement facade passed through the pipeline."""

    def __init__(
        self,
        job_id: str = "",
        callback: Callable[[ExportProgressEvent], None] | None = None,
        cancel_token: threading.Event | None = None,
        metrics: ExportMetrics | None = None,
    ) -> None:
        self.job_id = job_id
        self._callback = callback
        self.cancel_token = cancel_token
        self.metrics = metrics
        self._lock = threading.Lock()
        self._sequence = 0
        self._started_ns = time.perf_counter_ns()

    def emit(
        self,
        event_type: str,
        phase: str = "",
        *,
        completed_units: int | None = None,
        total_units: int | None = None,
        unit_name: str = "",
        current_item: str = "",
        message: str = "",
    ) -> ExportProgressEvent:
        with self._lock:
            self._sequence += 1
            sequence = self._sequence
        event = ExportProgressEvent(
            job_id=self.job_id,
            sequence=sequence,
            event_type=event_type,
            phase=phase,
            completed_units=completed_units,
            total_units=total_units,
            unit_name=unit_name,
            current_item=current_item,
            elapsed_seconds=(time.perf_counter_ns() - self._started_ns) / 1_000_000_000,
            message=message,
        )
        if self._callback is not None:
            self._callback(event)
        return event

    def checkpoint(self) -> None:
        if self.cancel_token is not None and self.cancel_token.is_set():
            raise ExportCancelled("Export cancellation requested")

    def phase_started(
        self, phase: str, total_units: int | None = None, unit_name: str = ""
    ) -> None:
        self.checkpoint()
        self.emit(
            "PHASE_STARTED", phase, total_units=total_units, unit_name=unit_name,
        )

    def progress(
        self,
        phase: str,
        completed_units: int,
        total_units: int | None,
        unit_name: str,
        current_item: str = "",
    ) -> None:
        self.checkpoint()
        self.emit(
            "PHASE_PROGRESS", phase,
            completed_units=completed_units,
            total_units=total_units,
            unit_name=unit_name,
            current_item=current_item,
        )

    def phase_completed(
        self, phase: str, completed_units: int, total_units: int | None, unit_name: str
    ) -> None:
        self.checkpoint()
        self.emit(
            "PHASE_COMPLETED", phase,
            completed_units=completed_units,
            total_units=total_units,
            unit_name=unit_name,
        )

    @contextmanager
    def measure(self, name: str) -> Iterator[None]:
        if self.metrics is None:
            yield
        else:
            with self.metrics.phase(name):
                yield

    def add_metric(self, name: str, amount: int = 1) -> None:
        if self.metrics is not None:
            self.metrics.add_value(name, amount)

    def set_metric(self, name: str, value: int | float) -> None:
        if self.metrics is not None:
            self.metrics.set_value(name, value)


_Transitions = {
    IDLE: frozenset({PREPARING}),
    PREPARING: frozenset({RUNNING, CANCELLING, CANCELLED, FAILED}),
    RUNNING: frozenset({CANCELLING, COMPLETED, CANCELLED, FAILED}),
    CANCELLING: frozenset({COMPLETED, CANCELLED, FAILED}),
    COMPLETED: frozenset(),
    CANCELLED: frozenset(),
    FAILED: frozenset(),
}


class ExportJobRuntime:
    """Own one non-daemon worker, its cancel event and its progress queue."""

    def __init__(
        self,
        job: ExportJob,
        worker: Callable[[ExportJob, ExportObserver], ExportResult],
        *,
        metrics: ExportMetrics | None = None,
    ) -> None:
        self.job = job
        self._worker = worker
        self.cancel_event = threading.Event()
        self.events: queue.Queue[ExportProgressEvent] = queue.Queue()
        self.metrics = metrics if metrics is not None else ExportMetrics()
        self.observer = ExportObserver(
            job_id=job.job_id,
            callback=self.events.put,
            cancel_token=self.cancel_event,
            metrics=self.metrics,
        )
        self._lock = threading.Lock()
        self._state = IDLE
        self._thread: threading.Thread | None = None
        self._result: ExportResult | None = None
        self._error: BaseException | None = None

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def result(self) -> ExportResult | None:
        with self._lock:
            return self._result

    @property
    def error(self) -> BaseException | None:
        with self._lock:
            return self._error

    @property
    def done(self) -> bool:
        with self._lock:
            thread = self._thread
            state = self._state
        return thread is not None and not thread.is_alive() and state in TERMINAL_STATES

    @property
    def active(self) -> bool:
        return self.state in {PREPARING, RUNNING, CANCELLING}

    def _transition_locked(self, new_state: str) -> None:
        if new_state not in _Transitions[self._state]:
            raise RuntimeError(f"Invalid export state transition: {self._state} -> {new_state}")
        self._state = new_state

    def start(self) -> None:
        with self._lock:
            self._transition_locked(PREPARING)
            self._thread = threading.Thread(
                target=self._run,
                name=f"DumpIt-export-{self.job.job_id[:12]}",
                daemon=False,
            )
            thread = self._thread
        thread.start()

    def cancel(self) -> bool:
        with self._lock:
            if self._state not in {PREPARING, RUNNING}:
                return False
            self._transition_locked(CANCELLING)
        self.cancel_event.set()
        self.observer.emit("PHASE_PROGRESS", "cancellation", message="Cancelling...")
        return True

    def _run(self) -> None:
        started = time.perf_counter_ns()
        try:
            self.observer.emit("JOB_STARTED", PREPARING)
            self.observer.checkpoint()
            with self._lock:
                if self._state == CANCELLING:
                    raise ExportCancelled("Export cancellation requested")
                self._transition_locked(RUNNING)
            result = self._worker(self.job, self.observer)
            with self._lock:
                # A returned result means publication committed. Commit wins over
                # a cancellation request received during the final commit.
                self._transition_locked(COMPLETED)
                self._result = result
        except ExportCancelled as exc:
            with self._lock:
                self._transition_locked(CANCELLED)
                self._error = exc
        except BaseException as exc:
            with self._lock:
                self._transition_locked(FAILED)
                self._error = exc
        finally:
            self.metrics.record_ns("total_ns", time.perf_counter_ns() - started)
            with self._lock:
                state = self._state
                result = self._result
                error = self._error
            if state == COMPLETED and result is not None:
                result = replace(result, metrics=self.metrics.snapshot())
                with self._lock:
                    self._result = result
                self.observer.emit(
                    "JOB_COMPLETED", "publication",
                    completed_units=result.included,
                    total_units=result.included,
                    unit_name="files",
                    current_item=str(result.output_path),
                )
            elif state == CANCELLED:
                self.observer.emit("JOB_CANCELLED", "cancellation", message=str(error))
            elif state == FAILED:
                self.observer.emit("JOB_FAILED", "failed", message=str(error))

    def drain_events(self) -> list[ExportProgressEvent]:
        drained: list[ExportProgressEvent] = []
        while True:
            try:
                drained.append(self.events.get_nowait())
            except queue.Empty:
                return drained

    def join(self) -> None:
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join()
