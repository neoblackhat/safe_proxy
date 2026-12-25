from __future__ import annotations

import ctypes
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from pathlib import Path


class ProxyDirective(IntEnum):
    FORWARD_LLM = 1
    ASK_HUMAN = 2
    BLOCK = 3


class AuditStatus(IntEnum):
    PASS = 0
    REVIEW = 1
    FAIL = 2


class DeidBitmask(IntFlag):
    NONE = 0
    PERSON = 1 << 0
    ADDRESS = 1 << 1
    PHONE = 1 << 2
    EMAIL = 1 << 3
    SNILS = 1 << 4
    INN = 1 << 5
    OMS = 1 << 6
    PASSPORT = 1 << 7
    DATE = 1 << 8
    ID = 1 << 9
    SECRETS = 1 << 10
    NER_PER = 1 << 11
    NER_LOC = 1 << 12
    FLT_ICD10 = 1 << 32
    FLT_MED_STOP = 1 << 33
    FLT_LOC_STOP = 1 << 34


class _CProxyDecision(ctypes.Structure):
    _fields_ = [
        ("directive", ctypes.c_int),
        ("audit_status", ctypes.c_int),
        ("http_status", ctypes.c_int),
        ("need_stream_unmask", ctypes.c_int),
        ("guard_score", ctypes.c_float),
        ("active_mask", ctypes.c_uint64),
        ("target_url", ctypes.c_char * 256),
        ("target_model", ctypes.c_char * 128),
        ("audit_reason", ctypes.c_char * 256),
        ("out_payload", ctypes.c_void_p),
        ("vault_id", ctypes.c_uint64),
    ]


@dataclass(frozen=True, slots=True)
class Decision:
    directive: ProxyDirective
    audit_status: AuditStatus
    http_status: int
    need_stream_unmask: bool
    guard_score: float
    active_mask: DeidBitmask
    target_url: str
    target_model: str
    audit_reason: str
    out_payload: bytes
    vault_id: int


class SafeProxyBridge:
    def __init__(self, so_path: str | Path = "build/libsafe_proxy.so") -> None:
        resolved = Path(so_path).resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"C core library not found: {resolved}")

        self._lib = ctypes.CDLL(str(resolved))
        self._bind_signatures()
        self._initialized = False

    def _bind_signatures(self) -> None:
        self._lib.proxy_init.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._lib.proxy_init.restype = ctypes.c_int

        self._lib.proxy_reload.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._lib.proxy_reload.restype = ctypes.c_int

        self._lib.proxy_shutdown.argtypes = []
        self._lib.proxy_shutdown.restype = None

        self._lib.proxy_inspect_ingress.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.proxy_inspect_ingress.restype = ctypes.POINTER(_CProxyDecision)

        self._lib.proxy_unmask_egress.argtypes = [
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self._lib.proxy_unmask_egress.restype = ctypes.c_void_p

        self._lib.proxy_free_str.argtypes = [ctypes.c_void_p]
        self._lib.proxy_free_str.restype = None

        self._lib.proxy_free_decision.argtypes = [ctypes.POINTER(_CProxyDecision)]
        self._lib.proxy_free_decision.restype = None

    def init(
        self,
        proxy_ini: str | Path = "configs/proxy.ini",
        profiles_ini: str | Path = "configs/profiles.ini",
    ) -> None:
        rc = self._lib.proxy_init(
            str(Path(proxy_ini).resolve()).encode("utf-8"),
            str(Path(profiles_ini).resolve()).encode("utf-8"),
        )
        if rc != 0:
            raise RuntimeError(f"proxy_init failed with code {rc}")
        self._initialized = True

    def reload(
        self,
        proxy_ini: str | Path = "configs/proxy.ini",
        profiles_ini: str | Path = "configs/profiles.ini",
    ) -> None:
        rc = self._lib.proxy_reload(
            str(Path(proxy_ini).resolve()).encode("utf-8"),
            str(Path(profiles_ini).resolve()).encode("utf-8"),
        )
        if rc != 0:
            raise RuntimeError(f"proxy_reload failed with code {rc}")

    def shutdown(self) -> None:
        if self._initialized:
            self._lib.proxy_shutdown()
            self._initialized = False

    @contextmanager
    def inspect(
        self,
        raw_json: bytes,
        pipeline: str = "default",
        profile: str | None = None,
        override_include: str | None = None,
        override_exclude: str | None = None,
    ) -> Iterator[Decision]:
        if not self._initialized:
            raise RuntimeError("SafeProxyBridge is not initialized")

        ptr = self._lib.proxy_inspect_ingress(
            raw_json,
            len(raw_json),
            pipeline.encode("utf-8") if pipeline else None,
            profile.encode("utf-8") if profile else None,
            override_include.encode("utf-8") if override_include else None,
            override_exclude.encode("utf-8") if override_exclude else None,
        )
        if not ptr:
            raise MemoryError("proxy_inspect_ingress returned NULL")

        try:
            raw_dec = ptr.contents
            payload = (
                ctypes.string_at(raw_dec.out_payload) if raw_dec.out_payload else b""
            )
            yield Decision(
                directive=ProxyDirective(raw_dec.directive),
                audit_status=AuditStatus(raw_dec.audit_status),
                http_status=int(raw_dec.http_status),
                need_stream_unmask=bool(raw_dec.need_stream_unmask),
                guard_score=float(raw_dec.guard_score),
                active_mask=DeidBitmask(raw_dec.active_mask),
                target_url=raw_dec.target_url.decode("utf-8", errors="replace"),
                target_model=raw_dec.target_model.decode("utf-8", errors="replace"),
                audit_reason=raw_dec.audit_reason.decode("utf-8", errors="replace"),
                out_payload=payload,
                vault_id=int(raw_dec.vault_id),
            )
        finally:
            self._lib.proxy_free_decision(ptr)

    def unmask_chunk(
        self, vault_id: int, chunk: bytes, is_final: bool = False
    ) -> bytes:
        if vault_id == 0:
            return chunk
        str_ptr = self._lib.proxy_unmask_egress(vault_id, chunk, int(is_final))
        if not str_ptr:
            return b""
        try:
            return ctypes.string_at(str_ptr)
        finally:
            self._lib.proxy_free_str(str_ptr)
