# IDA LLM Exporter

Python script for IDA Pro 7.x–9.x that exports structured metadata and Hex-Rays pseudocode to make reverse-engineered binaries easier to consume with large language models or other tooling.

## Features
- Works across multiple IDA API generations (7.x through 9.x) with defensive fallbacks
- Captures binary overview (architecture, entry point, image base, MD5, imports, string samples)
- Walks every discovered function and emits JSONL plus human-friendly text summaries
- Optionally saves Hex-Rays pseudocode for each function when the decompiler is available
- Handles common failure modes gracefully so one bad function will not stop the export

## Requirements
- IDA Pro 7.0 or newer with Python support (tested with both Python 3.8 and 3.10 delivered by IDA)
- Hex-Rays decompiler is optional; pseudocode is skipped automatically when unavailable
- Script is intended to run inside IDA (no external dependencies)

## Usage
1. Copy `llm.py` into your IDA user scripts directory or open it from any accessible location.
2. In IDA, choose `File -> Script file...` and select `llm.py`.
3. Wait for the console to display the export summary:
   ```
   [+] Export complete -> /path/to/ida_llm_export
     overview: /path/to/ida_llm_export/overview.json
     functions jsonl: /path/to/ida_llm_export/functions.jsonl
     per-function text: /path/to/ida_llm_export/functions/
     pseudocode (if any): /path/to/ida_llm_export/pseudocode/
   ```
4. Review the generated files outside of IDA or feed them into downstream tooling.

## Output Layout
- `overview.json`: Binary-wide metadata and quick samples (imports, strings).
- `functions.jsonl`: One JSON object per function with prototype, CFG stats, callers, callees, strings, and pseudocode path (if present).
- `functions/*.txt`: Per-function plaintext summaries with addresses, graph stats, and string references.
- `pseudocode/*.c`: Hex-Rays pseudocode exported when available.

By default the exporter writes to `idaapi.get_user_idadir()/llm_export`. If IDA cannot determine that location, it falls back to `~/ida_llm_export`. You can change the base folder by editing the `user_idadir()` helper or setting `OUT_DIR` to an absolute path near the top of `llm.py`.

## Configuration
- `MAX_STRING_LEN`: Limits captured string length to avoid overly large outputs (default: 256).
- `IMPORTS_LIMIT`: Maximum number of import entries recorded (default: 500).
- `_hexrays_inited`: Cached state to avoid re-initializing Hex-Rays repeatedly; leave untouched unless customizing decompiler behavior.

Feel free to fork and adapt the exporter for your own workflows. If you intend to redistribute, choose and add a license file that fits your project.
