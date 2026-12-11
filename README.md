# AI Guardrail & Self-Healing Automator

A zero-dependency Python automation and safety-verification toolkit for validating structured model/data outputs, scanning external programs and logs for runtime/code errors, automatically patching risky Python patterns with backups, and writing `HMAC-SHA256` signed audit reports.

## How It Works

The toolkit operates as a closed verification and control loop across four main components:

1. **Output Guardrail & Execution Loop (`ai_guard_automator_v3.py`)**
   - Reads incoming payloads from a data stream (`DataFolderStream` watching a `data/` directory) or a primary provider.
   - Validates JSON structure, required keys, confidence bounds (`0.0` to `1.0`), forbidden terms, and latency limits (`OutputGuardrail`).
   - Tracks consecutive failures and cycle limits (`--max-cycles`). When the failure threshold is reached, it inspects the target script (`CodeSelfHealer`), applies safe automated patches with a `.bak` backup when `--auto-patch` is enabled, or triggers a controlled shutdown (`kill-switch`).
   - Exports an execution and audit summary to `ai_control_report.json` signed with `HMAC-SHA256`.

2. **External Error Scanner (`external_error_scanner.py`)**
   - Recursively scans target files and directories (`.py`, `.log`, `.txt`, `.json`, `.jsonl`, `.out`, `.err`) using `UniversalErrorScanner` to detect unhandled exceptions, division-by-zero risks, network/timeout errors, permission/auth issues, and schema/SQL failures.
   - Applies a **self-scan filter** by default (`exclude_self=True`) to skip the package's own scripts, tests, reports, and regex rule definitions so internal code does not create false positives.
   - Exports findings with severity levels and remediation hints to `external_errors_report.json`.

3. **Report Integrity Verifier (`verify_report.py`)**
   - Recomputes the `HMAC-SHA256` signature of `ai_control_report.json` using the secret key and compares it against the stored signature to confirm whether the report is `VALID` or `TAMPERED`.

4. **Automated Unit Tests (`test_automator.py`)**
   - Verifies guardrail rules, `data/` stream completion, `--max-cycles` enforcement, `--auto-patch` backup and code healing, and `HMAC-SHA256` tamper detection using Python's `unittest` framework.

## Project Structure

- `ai_guard_automator_v3.py` — Guardrail validation, `data/` stream loop, self-healing target patcher, shutdown controller, and signed report writer.
- `external_error_scanner.py` — Multi-file/folder external error scanner with self-scan filtering and JSON report export.
- `verify_report.py` — CLI/script utility for verifying `HMAC-SHA256` report integrity.
- `test_automator.py` — Unit test suite covering core workflows and edge cases.
- `README.md` — Project overview and usage guide.

## Usage

### 1. Run the Automator on a Data Folder
```bash
python ai_guard_automator_v3.py --data-dir data --max-cycles 5 --interval 1.5 --report ai_control_report.json