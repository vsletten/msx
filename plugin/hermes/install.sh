#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'msx-operator Hermes install failed: %s\n' "$*" >&2
  exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/../.." && pwd -P)
skills_root="$repo_root/skills"
hermes_home=${HERMES_HOME:-$HOME/.hermes}
hermes_bin=${HERMES_BIN:-hermes}
uv_bin=${UV_BIN:-uv}

[[ -f "$repo_root/pyproject.toml" ]] || fail "repository root has no pyproject.toml: $repo_root"
command -v "$hermes_bin" >/dev/null 2>&1 || fail "Hermes CLI not found: $hermes_bin"
command -v "$uv_bin" >/dev/null 2>&1 || fail "uv not found: $uv_bin"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

skills=(m365-diagnose m365-vuln-remediation m365-patch-intelligence m365-fleet-brief)
for skill in "${skills[@]}"; do
  [[ -f "$skills_root/$skill/SKILL.md" ]] || fail "missing source skill: $skill"
done

# The server-side SDK must exist in the repository environment.
if ! "$uv_bin" run --project "$repo_root" python -c 'import mcp' >/dev/null 2>&1; then
  fail "the msx-agent environment cannot import the required 'mcp' package; run 'uv sync' in $repo_root"
fi

# Hermes treats its MCP SDK as optional and otherwise disables MCP silently.
# Check the exact interpreter backing the installed Hermes runtime before writes.
hermes_python=${HERMES_PYTHON:-}
if [[ -z "$hermes_python" ]]; then
  for candidate in \
    "$hermes_home/hermes-agent/venv/bin/python" \
    "$HOME/.hermes/hermes-agent/venv/bin/python"; do
    if [[ -x "$candidate" ]]; then
      hermes_python=$candidate
      break
    fi
  done
fi
if [[ -z "$hermes_python" ]]; then
  hermes_launcher=$(command -v "$hermes_bin")
  hermes_python=$(python3 - "$hermes_launcher" <<'PY'
import re
import sys
from pathlib import Path

launcher = Path(sys.argv[1])
try:
    text = launcher.read_text(errors="replace")
except OSError:
    raise SystemExit(0)
first = text.splitlines()[0] if text.splitlines() else ""
if first.startswith("#!") and "python" in first.lower():
    print(first[2:].strip().split()[0])
    raise SystemExit(0)
match = re.search(r"exec\s+[\"']([^\"']*/venv/bin/)hermes[\"']", text)
if match:
    print(match.group(1) + "python")
PY
)
fi
[[ -n "$hermes_python" && -x "$hermes_python" ]] || fail "cannot locate the Hermes Python runtime; set HERMES_PYTHON explicitly"
if ! "$hermes_python" -c 'import mcp' >/dev/null 2>&1; then
  fail "the Hermes runtime cannot import optional package 'mcp'; install Hermes MCP support before retrying"
fi

mkdir -p "$hermes_home"
changes=0

# Keep the repository as the single source of truth. Hermes scans this directory
# in place, so plugin updates never leave copied or rewritten skills behind.
external_dirs_json=$(HERMES_HOME="$hermes_home" "$hermes_bin" config get skills.external_dirs --json)
external_dirs_payload=$(python3 - "$skills_root" "$external_dirs_json" <<'PY'
import json
import sys
from pathlib import Path

skills_root = str(Path(sys.argv[1]).resolve())
try:
    current = json.loads(sys.argv[2])
except json.JSONDecodeError as exc:
    raise SystemExit(f"invalid skills.external_dirs JSON: {exc}") from exc
if current is None:
    current = []
if not isinstance(current, list) or any(not isinstance(item, str) for item in current):
    raise SystemExit("skills.external_dirs must be a list of paths")
updated = list(current)
if skills_root not in updated:
    updated.append(skills_root)
print("changed" if updated != current else "exact")
print(json.dumps(updated))
PY
)
external_dirs_state=${external_dirs_payload%%$'\n'*}
external_dirs_update=${external_dirs_payload#*$'\n'}
if [[ "$external_dirs_state" == changed ]]; then
  HERMES_HOME="$hermes_home" "$hermes_bin" config set skills.external_dirs "$external_dirs_update" >/dev/null
  changes=$((changes + 1))
fi

config_path=$(HERMES_HOME="$hermes_home" "$hermes_bin" config path)
expected_args=(run --project "$repo_root" msx mcp)
mcp_state=$(
  "$hermes_python" - "$config_path" "$uv_bin" "$repo_root" <<'PY'
import sys
from pathlib import Path

import yaml

path = Path(sys.argv[1])
expected_command = sys.argv[2]
expected_args = ["run", "--project", sys.argv[3], "msx", "mcp"]
try:
    config = yaml.safe_load(path.read_text()) or {}
except (OSError, yaml.YAMLError):
    print("absent")
    raise SystemExit(0)
server = (config.get("mcp_servers") or {}).get("msx")
if not isinstance(server, dict):
    print("absent")
elif server.get("command") == expected_command and server.get("args") == expected_args and server.get("enabled", True) is not False:
    print("exact")
else:
    print("replace")
PY
)

if [[ "$mcp_state" == replace ]]; then
  printf 'y\n' | HERMES_HOME="$hermes_home" "$hermes_bin" mcp remove msx >/dev/null
fi
if [[ "$mcp_state" != exact ]]; then
  # --args consumes the rest of argv and therefore must remain last.
  printf '\n' | HERMES_HOME="$hermes_home" "$hermes_bin" mcp add msx \
    --command "$uv_bin" --args "${expected_args[@]}" >/dev/null
  changes=$((changes + 1))
fi

verified_state=$(
  "$hermes_python" - "$config_path" "$uv_bin" "$repo_root" "$skills_root" <<'PY'
import sys
from pathlib import Path

import yaml

config = yaml.safe_load(Path(sys.argv[1]).read_text()) or {}
server = (config.get("mcp_servers") or {}).get("msx") or {}
expected_args = ["run", "--project", sys.argv[3], "msx", "mcp"]
external_dirs = (config.get("skills") or {}).get("external_dirs") or []
server_ok = server.get("command") == sys.argv[2] and server.get("args") == expected_args and server.get("enabled", True) is not False
skills_ok = str(Path(sys.argv[4]).resolve()) in external_dirs
print("exact" if server_ok and skills_ok else "wrong")
PY
)
[[ "$verified_state" == exact ]] || fail "Hermes configuration did not persist the expected external skills and MCP server"

skills_output=$(COLUMNS=240 HERMES_HOME="$hermes_home" "$hermes_bin" skills list 2>&1)
for skill in "${skills[@]}"; do
  [[ "$skills_output" == *"$skill"* ]] || fail "Hermes did not discover external skill '$skill': $skills_output"
done

mcp_test_output=$(HERMES_HOME="$hermes_home" "$hermes_bin" mcp test msx 2>&1)
[[ "$mcp_test_output" == *"msx_get_context"* && "$mcp_test_output" == *"msx_diagnose_access"* ]] || fail "Hermes could not discover msx MCP tools: $mcp_test_output"

if (( changes == 0 )); then
  printf 'msx-operator for Hermes already exact; no changes (%s; MCP server msx verified)\n' "$skills_root"
else
  printf 'Installed msx-operator for Hermes: external skills %s; MCP server msx verified\n' "$skills_root"
fi
