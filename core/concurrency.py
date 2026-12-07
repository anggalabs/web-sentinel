"""
Concurrency & cooperative cancellation helpers.
Provides ScanCancelled exception and ScanThreadPool that propagates thread-scoped
log sinks and cancellation events across worker threads.
"""

import threading
from concurrent.futures import ThreadPoolExecutor

_thread_sink_lock = threading.Lock()
_thread_sinks = {}  # thread_ident -> sink object


class ScanCancelled(Exception):
    """Raised when a scan is cooperatively cancelled mid-execution."""


def set_thread_sink(sink, ident: int = None):
    """Attach a log sink to the current (or given) thread."""
    tid = ident if ident is not None else threading.get_ident()
    with _thread_sink_lock:
        if sink is None:
            _thread_sinks.pop(tid, None)
        else:
            _thread_sinks[tid] = sink


def get_thread_sink(ident: int = None):
    """Retrieve the log sink for the current (or given) thread, or None."""
    tid = ident if ident is not None else threading.get_ident()
    with _thread_sink_lock:
        return _thread_sinks.get(tid)


def check_cancelled(cancel_event: threading.Event = None):
    """Raise ScanCancelled if cancel_event is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled("Scan dibatalkan oleh pengguna.")


class ScanThreadPool:
    """ThreadPoolExecutor wrapper that propagates the calling thread's log sink
    to every worker task and respects an optional cooperative cancel_event."""

    def __init__(self, max_workers: int = 15, cancel_event: threading.Event = None):
        self.max_workers = max(1, int(max_workers or 1))
        self.cancel_event = cancel_event
        self._parent_sink = get_thread_sink()
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers)

    def submit(self, fn, *args, **kwargs):
        sink = self._parent_sink
        cancel_ev = self.cancel_event

        def _wrapped():
            if cancel_ev is not None and cancel_ev.is_set():
                return None
            if sink is not None:
                set_thread_sink(sink)
            try:
                return fn(*args, **kwargs)
            finally:
                if sink is not None:
                    set_thread_sink(None)

        return self._executor.submit(_wrapped)

    def shutdown(self, wait: bool = True, cancel_futures: bool = False):
        try:
            self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)
        except TypeError:  # Python 3.8 fallback
            self._executor.shutdown(wait=wait)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        cancel = self.cancel_event is not None and self.cancel_event.is_set()
        self.shutdown(wait=True, cancel_futures=cancel)
