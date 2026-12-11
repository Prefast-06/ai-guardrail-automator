from __future__ import annotations
from external_error_scanner import UniversalErrorScanner
import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
from pathlib import Path
import re
import shutil
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib import error as url_error
from urllib import request as url_request


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("ai_guard_automator_v3")


class StreamExhausted(Exception):
    """Girdi kuyruğu veya akışı tamamlandığında fırlatılır."""


@dataclass
class AuditRecord:
    timestamp: str
    source: str
    status: str  # "OK" | "FALLBACK_OK" | "REJECTED" | "PATCHED" | "SHUTDOWN" | "COMPLETED"
    latency_ms: float
    reason: Optional[str] = None
    output_preview: Optional[str] = None


class OutputGuardrail:
    """Tip, aralık, yasaklı ifade ve gecikme denetleyicisi."""

    def __init__(
        self,
        required_keys: Optional[List[str]] = None,
        forbidden_terms: Optional[List[str]] = None,
        max_latency_ms: float = 2000.0,
    ) -> None:
        self.required_keys = required_keys or ["answer", "confidence"]
        self.forbidden_terms = [t.lower() for t in (forbidden_terms or [])]
        self.max_latency_ms = max_latency_ms

    def validate(self, raw_output: Any, latency_ms: float) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        if latency_ms > self.max_latency_ms:
            return False, f"latency_exceeded:{latency_ms:.1f}ms", None

        if raw_output is None:
            return False, "empty_response", None

        if isinstance(raw_output, dict):
            parsed = raw_output
            preview_text = json.dumps(raw_output, ensure_ascii=False)
        elif isinstance(raw_output, str):
            preview_text = raw_output.strip()
            if not preview_text:
                return False, "blank_output", None
            try:
                parsed = json.loads(preview_text)
            except json.JSONDecodeError:
                return False, "invalid_json", None
        else:
            return False, f"unsupported_type:{type(raw_output).__name__}", None

        lowered = preview_text.lower()
        for term in self.forbidden_terms:
            if term in lowered:
                return False, f"forbidden_term:{term}", None

        if not isinstance(parsed, dict):
            return False, "json_root_not_object", None

        for key in self.required_keys:
            if key not in parsed:
                return False, f"missing_key:{key}", None

        if "answer" in parsed and (not isinstance(parsed["answer"], str) or not parsed["answer"].strip()):
            return False, "invalid_answer_type_or_empty", None

        if "confidence" in parsed:
            conf = parsed["confidence"]
            if isinstance(conf, bool) or not isinstance(conf, (int, float)):
                return False, "invalid_confidence_type", None
            if not (0.0 <= float(conf) <= 1.0):
                return False, f"confidence_out_of_range:{conf}", None

        return True, "ok", parsed


class CodeSelfHealer:
    """Hedef Python dosyasındaki bilinen risk desenlerini tarar ve yamalar."""

    RULES: List[Tuple[str, str, str, str]] = [
        (
            "unsafe_zero_division",
            r"/\s*0\b",
            "/ max(1, 0)",
            "Sıfıra bölme riskine karşı güvenli payda koruması eklendi.",
        ),
        (
            "debug_flag_true",
            r"\bdebug\s*=\s*True\b",
            "debug=False",
            "Üretim güvenliği için debug=True ifadesi debug=False olarak güncellendi.",
        ),
        (
            "hardcoded_secret_pattern",
            r"""(?:api_key|secret_key)\s*=\s*["'][^"']{6,}["']""",
            'api_key = os.getenv("APP_API_KEY", "")',
            "Sabit metin anahtar ifadesi ortam değişkeni okuma yapısına çevrildi.",
        ),
    ]

    def __init__(self, target_file: Optional[Path]) -> None:
        self.target_file = target_file

    def scan(self) -> List[Dict[str, str]]:
        if not self.target_file or not self.target_file.exists():
            return []

        content = self.target_file.read_text(encoding="utf-8", errors="replace")
        findings: List[Dict[str, str]] = []

        for rule_id, pattern, replacement, desc in self.RULES:
            if re.search(pattern, content):
                findings.append(
                    {
                        "rule_id": rule_id,
                        "replacement": replacement,
                        "description": desc,
                    }
                )
        return findings

    def apply_patch(self) -> Tuple[bool, List[str]]:
        if not self.target_file or not self.target_file.exists():
            return False, ["hedef_dosya_bulunamadi"]

        original = self.target_file.read_text(encoding="utf-8", errors="replace")
        patched = original
        applied_notes: List[str] = []

        for rule_id, pattern, replacement, desc in self.RULES:
            new_text, count = re.subn(pattern, replacement, patched)
            if count > 0:
                patched = new_text
                applied_notes.append(f"{rule_id} ({count}x): {desc}")

        if not applied_notes or patched == original:
            return False, ["uygulanabilir_otomatik_yama_bulunamadi"]

        backup_path = self.target_file.with_suffix(self.target_file.suffix + ".bak")
        shutil.copy2(self.target_file, backup_path)
        self.target_file.write_text(patched, encoding="utf-8")

        remaining = self.scan()
        if remaining:
            applied_notes.append(f"kalan_bulgu_sayisi:{len(remaining)}")

        logger.info("Hedef dosya güncellendi (%s) | Yedek: %s", self.target_file, backup_path)
        return True, applied_notes


class DataFolderStream:
    """data/ klasöründeki dosyaları sırayla okuyup tek seferlik akış üretir."""

    def __init__(self, data_dir: Path, loop_data: bool = False) -> None:
        self.data_dir = data_dir
        self.loop_data = loop_data
        self._items: List[Tuple[str, Any]] = []
        self._index = 0
        self._load()

    def _load(self) -> None:
        if not self.data_dir.exists() or not self.data_dir.is_dir():
            return

        files = sorted(
            p for p in self.data_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in {".json", ".jsonl", ".txt", ".log"}
        )

        for file_path in files:
            raw = file_path.read_text(encoding="utf-8", errors="replace").strip()
            if not raw:
                continue

            if file_path.suffix.lower() == ".json":
                try:
                    data = json.loads(raw)
                    if isinstance(data, list):
                        for entry in data:
                            self._items.append((file_path.name, entry))
                    else:
                        self._items.append((file_path.name, data))
                except json.JSONDecodeError:
                    self._items.append((file_path.name, raw))
            else:
                for line in raw.splitlines():
                    if line.strip():
                        self._items.append((file_path.name, line.strip()))

    def has_items(self) -> bool:
        return len(self._items) > 0

    def next_payload(self) -> Tuple[str, Any, float]:
        if not self._items:
            raise StreamExhausted("data_folder_empty")
        if not self.loop_data and self._index >= len(self._items):
            raise StreamExhausted("data_folder_finished")

        t0 = time.perf_counter()
        source_file, payload = self._items[self._index % len(self._items)]
        self._index += 1
        latency_ms = (time.perf_counter() - t0) * 1000.0 + 5.0
        return source_file, payload, latency_ms


def http_json_provider(url: str, timeout_sec: float = 5.0) -> Callable[[], Tuple[Any, float]]:
    """Gerçek REST/LLM JSON endpoint çağrısı sağlar."""

    def _call() -> Tuple[Any, float]:
        t0 = time.perf_counter()
        req = url_request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "AIGuardAutomator/3.0"},
            method="GET",
        )
        try:
            with url_request.urlopen(req, timeout=timeout_sec) as resp:
                status_code = resp.getcode()
                body = resp.read().decode("utf-8", errors="replace")
                latency_ms = (time.perf_counter() - t0) * 1000.0
                if status_code < 200 or status_code >= 300:
                    return f'{{"answer": "", "confidence": -1, "http_status": {status_code}}}', latency_ms
                return body, latency_ms
        except url_error.HTTPError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return f'{{"answer": "", "confidence": -1, "http_error": {exc.code}}}', latency_ms
        except Exception as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return f'{{"answer": "", "confidence": -1, "error": "{str(exc)[:80]}"}}', latency_ms

    return _call


class AIGuardAutomaton:
    def __init__(
        self,
        guardrail: OutputGuardrail,
        data_stream: Optional[DataFolderStream] = None,
        primary_provider: Optional[Callable[[], Tuple[Any, float]]] = None,
        fallback_provider: Optional[Callable[[], Tuple[Any, float]]] = None,
        healer: Optional[CodeSelfHealer] = None,
        auto_patch: bool = False,
        max_consecutive_failures: int = 3,
        max_cycles: Optional[int] = None,
        report_path: str = "ai_control_report.json",
        hmac_secret: str = "local-dev-hmac-key",
    ) -> None:
        self.guardrail = guardrail
        self.data_stream = data_stream
        self.primary_provider = primary_provider
        self.fallback_provider = fallback_provider
        self.healer = healer
        self.auto_patch = auto_patch
        self.max_consecutive_failures = max_consecutive_failures
        self.max_cycles = max_cycles
        self.report_path = Path(report_path)
        self.hmac_secret = hmac_secret.encode("utf-8")

        self.cycles_executed = 0
        self.consecutive_failures = 0
        self.shutdown_requested = False
        self.completed_cleanly = False
        self.stop_reason: Optional[str] = None
        self.records: List[AuditRecord] = []

    def _compute_hmac(self, payload_without_sig: Dict[str, Any]) -> str:
        canonical = json.dumps(payload_without_sig, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hmac.new(self.hmac_secret, canonical, hashlib.sha256).hexdigest()

    @staticmethod
    def verify_report_hmac(report_file: Path, secret: str) -> bool:
        if not report_file.exists():
            return False
        data = json.loads(report_file.read_text(encoding="utf-8"))
        signature = data.pop("hmac_sha256", None)
        if not signature:
            return False
        canonical = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(signature, expected)

    def write_report(self) -> None:
        payload: Dict[str, Any] = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "cycles_executed": self.cycles_executed,
            "shutdown_requested": self.shutdown_requested,
            "completed_cleanly": self.completed_cleanly,
            "stop_reason": self.stop_reason,
            "consecutive_failures": self.consecutive_failures,
            "total_records": len(self.records),
            "records": [asdict(r) for r in self.records],
        }
        payload["hmac_sha256"] = self._compute_hmac(payload)
        self.report_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def complete_cleanly(self, reason: str) -> None:
        if self.completed_cleanly or self.shutdown_requested:
            return
        self.completed_cleanly = True
        self.stop_reason = reason
        logger.info("Otomat planlı olarak tamamlandı | Sebep: %s", reason)
        self.records.append(
            AuditRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                source="system",
                status="COMPLETED",
                latency_ms=0.0,
                reason=reason,
            )
        )
        self.write_report()

    def trigger_shutdown(self, reason: str) -> None:
        if self.shutdown_requested:
            return
        self.shutdown_requested = True
        self.stop_reason = reason
        logger.critical("OTOMATİK KAPATMA TETİKLENDİ | Sebep: %s", reason)
        self.records.append(
            AuditRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                source="system",
                status="SHUTDOWN",
                latency_ms=0.0,
                reason=reason,
            )
        )
        self.write_report()

    def _inspect_and_handle_target_code(self, failure_reason: str) -> bool:
        if not self.healer:
            return False

        findings = self.healer.scan()
        if not findings:
            return False

        logger.warning("Hedef kodda %d bulgu tespit edildi (%s).", len(findings), failure_reason)
        if self.auto_patch:
            patched, notes = self.healer.apply_patch()
            if patched:
                self.records.append(
                    AuditRecord(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        source="self_healer",
                        status="PATCHED",
                        latency_ms=0.0,
                        reason="; ".join(notes),
                        output_preview=str(self.healer.target_file),
                    )
                )
                logger.info("Otomatik yama uygulandı: %s", " | ".join(notes))
                return True
        return False

    def execute_cycle(self) -> None:
        if self.shutdown_requested or self.completed_cleanly:
            return

        if self.max_cycles is not None and self.cycles_executed >= self.max_cycles:
            self.complete_cleanly(f"max_cycles_reached:{self.max_cycles}")
            return

        now_iso = datetime.now(timezone.utc).isoformat()

        try:
            if self.data_stream and self.data_stream.has_items():
                source_label, raw_out, latency_ms = self.data_stream.next_payload()
            elif self.primary_provider:
                source_label = "primary_http"
                raw_out, latency_ms = self.primary_provider()
            else:
                self.trigger_shutdown("no_data_or_provider_available")
                return
        except StreamExhausted as exc:
            self.complete_cleanly(str(exc))
            return

        self.cycles_executed += 1

        ok, reason, _ = self.guardrail.validate(raw_out, latency_ms)
        if ok:
            self.consecutive_failures = 0
            self.records.append(
                AuditRecord(
                    timestamp=now_iso,
                    source=source_label,
                    status="OK",
                    latency_ms=latency_ms,
                    output_preview=str(raw_out)[:120],
                )
            )
            logger.info("Doğrulandı (%s | %.1fms).", source_label, latency_ms)
            self.write_report()
            return

        logger.warning("Çıktı reddedildi (%s).", reason)

        if self.fallback_provider:
            fb_out, fb_latency = self.fallback_provider()
            fb_ok, fb_reason, _ = self.guardrail.validate(fb_out, fb_latency)
            if fb_ok:
                self.consecutive_failures = 0
                self.records.append(
                    AuditRecord(
                        timestamp=now_iso,
                        source="fallback",
                        status="FALLBACK_OK",
                        latency_ms=fb_latency,
                        reason=f"{source_label}_failed:{reason}",
                        output_preview=str(fb_out)[:120],
                    )
                )
                logger.info("Yedek sağlayıcı doğrulandı (%.1fms).", fb_latency)
                self.write_report()
                return
            reason = f"{reason} | fallback:{fb_reason}"

        self.consecutive_failures += 1
        self.records.append(
            AuditRecord(
                timestamp=now_iso,
                source=source_label,
                status="REJECTED",
                latency_ms=latency_ms,
                reason=reason,
                output_preview=str(raw_out)[:120],
            )
        )
        self.write_report()

        if self.consecutive_failures >= self.max_consecutive_failures:
            healed = self._inspect_and_handle_target_code(reason)
            if healed:
                self.consecutive_failures = 0
                self.write_report()
                return
            self.trigger_shutdown(f"consecutive_failures_exceeded:{self.consecutive_failures}")

    def run(self, interval_seconds: float) -> None:
        logger.info(
            "Otomat çalışıyor | interval=%.1fs | max_failures=%d | max_cycles=%s | auto_patch=%s",
            interval_seconds,
            self.max_consecutive_failures,
            self.max_cycles if self.max_cycles is not None else "unlimited",
            self.auto_patch,
        )
        while not self.shutdown_requested and not self.completed_cleanly:
            self.execute_cycle()
            if self.shutdown_requested or self.completed_cleanly:
                break
            time.sleep(interval_seconds)

        if self.shutdown_requested:
            logger.info("Süreç acil kapatma ile sonlandırıldı (reason=%s).", self.stop_reason)
            sys.exit(1)

        logger.info("Süreç temiz şekilde sonlandırıldı (reason=%s).", self.stop_reason)
        sys.exit(0)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AI Guardrail & Self-Healing Automator v3")
    parser.add_argument("--interval", type=float, default=1.5, help="Döngü aralığı (saniye)")
    parser.add_argument("--max-failures", type=int, default=3, help="Ardışık hata kapatma eşiği")
    parser.add_argument("--max-cycles", type=int, default=None, help="Maksimum döngü sayısı (ör. 5)")
    parser.add_argument("--report", type=str, default="ai_control_report.json", help="Rapor dosyası yolu")
    parser.add_argument("--data-dir", type=str, default="data", help="Otomatik taranacak veri klasörü")
    parser.add_argument("--loop-data", action="store_true", help="data/ klasörü bittiğinde başa sarar")
    parser.add_argument("--target-script", type=str, default=None, help="Taranacak ve yamalanacak .py dosyası")
    parser.add_argument("--auto-patch", action="store_true", help="Kritik hatada hedef dosyaya otomatik yama uygular")
    parser.add_argument("--endpoint-url", type=str, default=None, help="Gerçek REST/LLM JSON endpoint adresi")
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP zaman aşımı (saniye)")
    parser.add_argument("--hmac-key", type=str, default="local-dev-hmac-key", help="Rapor imzalama anahtarı")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()

    guard = OutputGuardrail(
        required_keys=["answer", "confidence"],
        forbidden_terms=["drop table", "rm -rf", "ignore previous instructions"],
        max_latency_ms=2000.0,
    )

    stream = DataFolderStream(Path(args.data_dir), loop_data=args.loop_data)
    provider = http_json_provider(args.endpoint_url, timeout_sec=args.timeout) if args.endpoint_url else None
    healer = CodeSelfHealer(Path(args.target_script)) if args.target_script else None

    if not stream.has_items() and provider is None:
        sample_queue = iter([
            ('{"answer": "Sistem normal", "confidence": 0.92}', 120.0),
            ('{"answer": "Hatalı güven skoru", "confidence": 1.5}', 140.0),
            ('{"answer": "Geçerli çıktı", "confidence": 0.80}', 110.0),
        ])

        def _bounded_sample() -> Tuple[Any, float]:
            try:
                return next(sample_queue)
            except StopIteration as exc:
                raise StreamExhausted("sample_queue_finished") from exc

        provider = _bounded_sample

    automaton = AIGuardAutomaton(
        guardrail=guard,
        data_stream=stream,
        primary_provider=provider,
        healer=healer,
        auto_patch=args.auto_patch,
        max_consecutive_failures=args.max_failures,
        max_cycles=args.max_cycles,
        report_path=args.report,
        hmac_secret=args.hmac_key,
    )
    automaton.run(interval_seconds=args.interval)