from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Tuple


@dataclass
class ExternalErrorHit:
    timestamp: str
    program_name: str
    file_path: str
    line_number: int
    category: str
    severity: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    matched_text: str
    suggested_fix: str


class UniversalErrorScanner:
    """Klasör veya dosya listesindeki dış program/log/çıktı dosyalarındaki hataları tarar."""

    ERROR_PATTERNS: List[Tuple[str, str, str, str]] = [
        (
            "unhandled_exception",
            r"\b(?:Traceback \(most recent call last\)|Exception:|Error:|Segfault|Segmentation fault)\b",
            "HIGH",
            "Yakalanmamış istisna veya çökme kaydı bulundu; try/except ve hata sınırı ekleyin.",
        ),
        (
            "zero_division",
            r"(?:/\s*0\b|ZeroDivisionError)",
            "HIGH",
            "Sıfıra bölme hatası/riski tespit edildi; paydayı sıfırdan büyük tutun.",
        ),
        (
            "timeout_or_connection",
            r"\b(?:TimeoutError|ConnectionRefusedError|ReadTimeout|HTTP\s*5\d\d|ECONNREFUSED)\b",
            "MEDIUM",
            "Ağ/zaman aşımı hatası algılandı; timeout süresi, retry ve fallback kuralı tanımlayın.",
        ),
        (
            "auth_or_permission",
            r"\b(?:PermissionError|Unauthorized|Forbidden|HTTP\s*40[13]|Access denied)\b",
            "MEDIUM",
            "Yetki veya erişim hatası tespit edildi; kimlik bilgilerini ve dosya/API izinlerini kontrol edin.",
        ),
        (
            "sql_or_schema_failure",
            r"\b(?:OperationalError|IntegrityError|SQLSTATE|invalid_json|schema_mismatch)\b",
            "HIGH",
            "Veri veya şema hatası tespit edildi; girdi şemasını ve veritabanı kısıtlarını doğrulayın.",
        ),
    ]

    TARGET_EXTENSIONS = {".py", ".log", ".txt", ".json", ".jsonl", ".out", ".err"}
    SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv", "node_modules"}
    SKIP_FILES = {"ai_guard_automator_v3.py",
        "external_error_scanner.py",
        "test_automator.py",
        "ai_control_report.json",
        "external_errors_report.json",
    }

    SELF_RULE_MARKERS = (
        "ERROR_PATTERNS",
        "SKIP_FILES",
        "SELF_RULE_MARKERS",
        'r"',
        "r'",
        "re.compile",
        "re.search",
    )

    def __init__(
        self,
        watch_paths: Iterable[Path],
        ignore_patterns: Optional[List[str]] = None,
        exclude_self: bool = True,
        extra_skip_files: Optional[Iterable[str]] = None,
    ) -> None:
        self.watch_paths = [Path(p) for p in watch_paths]
        self.ignore_regexes = [re.compile(pat, re.IGNORECASE) for pat in (ignore_patterns or [])]
        self.exclude_self = exclude_self
        self.skip_files = set(self.SKIP_FILES)
        if extra_skip_files:
            self.skip_files.update(extra_skip_files)

    def _is_skipped_file(self, path: Path) -> bool:
        if not self.exclude_self:
            return False
        if path.name in self.skip_files:
            return True
        if path.name.startswith("test_") and path.suffix.lower() == ".py":
            return True
        return False

    def _iter_target_files(self) -> List[Path]:
        collected: List[Path] = []
        for root in self.watch_paths:
            if not root.exists():
                continue
            if root.is_file():
                if not self._is_skipped_file(root) and root.suffix.lower() in self.TARGET_EXTENSIONS:
                    collected.append(root)
                continue

            for path in root.rglob("*"):
                if any(part in self.SKIP_DIRS for part in path.parts):
                    continue
                if self._is_skipped_file(path):
                    continue
                if path.is_file() and path.suffix.lower() in self.TARGET_EXTENSIONS:
                    collected.append(path)
        return sorted(set(collected))

    def _is_self_rule_line(self, file_path: Path, line: str) -> bool:
        """Kendi tarayıcı veya doğrulama kodundaki kural/regex tanım satırlarını ayıklar."""
        if not self.exclude_self or file_path.suffix.lower() != ".py":
            return False
        return any(marker in line for marker in self.SELF_RULE_MARKERS)

    def _is_ignored(self, file_path: Path, line: str) -> bool:
        if self._is_self_rule_line(file_path, line):
            return True
        return any(rx.search(line) for rx in self.ignore_regexes)

    def scan_all(self) -> List[ExternalErrorHit]:
        hits: List[ExternalErrorHit] = []
        now_iso = datetime.now(timezone.utc).isoformat()

        for file_path in self._iter_target_files():
            program_name = file_path.parent.name if file_path.parent.name else file_path.stem
            content = file_path.read_text(encoding="utf-8", errors="replace")

            for line_no, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or self._is_ignored(file_path, stripped):
                    continue

                for category, pattern, severity, fix_hint in self.ERROR_PATTERNS:
                    match = re.search(pattern, stripped, flags=re.IGNORECASE)
                    if match:
                        hits.append(
                            ExternalErrorHit(
                                timestamp=now_iso,
                                program_name=program_name,
                                file_path=str(file_path),
                                line_number=line_no,
                                category=category,
                                severity=severity,
                                matched_text=match.group(0)[:120],
                                suggested_fix=fix_hint,
                            )
                        )
                        break

        return hits

    def export_scan_report(self, output_path: Path, hits: List[ExternalErrorHit]) -> Path:
        by_severity: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for hit in hits:
            by_severity[hit.severity] = by_severity.get(hit.severity, 0) + 1

        payload = {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "watched_targets": [str(p) for p in self.watch_paths],
            "exclude_self": self.exclude_self,
            "total_errors_found": len(hits),
            "severity_breakdown": by_severity,
            "findings": [asdict(h) for h in hits],
        }
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return output_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tüm Programlar İçin Dış Hata Tarayıcı Paketi")
    parser.add_argument(
        "--paths",
        nargs="+",
        default=["."],
        help="Taranacak program klasörleri veya dosya yolları (ör. --paths programs/ logs/)",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="external_errors_report.json",
        help="Dış hata tarama raporu çıktısı",
    )
    parser.add_argument(
        "--ignore",
        nargs="*",
        default=[],
        help="Yok sayılacak ek regex kalıpları",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Tarayıcı, test ve rapor dosyalarını da taramaya dahil eder",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="HIGH veya CRITICAL hata bulunursa çıkış kodu 1 döndürür",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    scanner = UniversalErrorScanner(
        watch_paths=[Path(p) for p in args.paths],
        ignore_patterns=args.ignore,
        exclude_self=not args.include_self,
    )
    hits = scanner.scan_all()
    report_file = scanner.export_scan_report(Path(args.out), hits)

    print(
        f"Taranan hedef sayısı: {len(args.paths)} | "
        f"Öz-tarama filtresi: {'AÇIK' if not args.include_self else 'KAPALI'} | "
        f"Bulunan hata: {len(hits)} | Rapor: {report_file}"
    )
    for h in hits[:15]:
        print(f"[{h.severity}] {h.file_path}:{h.line_number} ({h.category}) -> {h.matched_text}")

    has_high = any(h.severity in {"HIGH", "CRITICAL"} for h in hits)
    if args.fail_on_high and has_high:
        raise SystemExit(1)


if __name__ == "__main__":
    main()