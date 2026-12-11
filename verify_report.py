from __future__ import annotations

import argparse
from pathlib import Path
import sys

from ai_guard_automator_v3 import AIGuardAutomaton


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HMAC-SHA256 Denetim Raporu Doğrulayıcı")
    parser.add_argument(
        "--report",
        type=str,
        default="ai_control_report.json",
        help="Doğrulanacak rapor JSON dosyasının yolu",
    )
    parser.add_argument(
        "--hmac-key",
        type=str,
        default="local-dev-hmac-key",
        help="Rapor imzalanırken kullanılan gizli anahtar",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report_path = Path(args.report)

    if not report_path.exists():
        print(f"[HATA] Rapor dosyası bulunamadı: {report_path.resolve()}")
        sys.exit(2)

    is_valid = AIGuardAutomaton.verify_report_hmac(report_path, args.hmac_key)
    if is_valid:
        print(f"[VALID] Rapor imzası geçerli ve bütünlüğü bozulmamış: {report_path}")
        sys.exit(0)

    print(f"[TAMPERED] Rapor değiştirilmiş veya anahtar uyuşmuyor: {report_path}")
    sys.exit(1)


if __name__ == "__main__":
    main()