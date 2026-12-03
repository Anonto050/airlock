# Sourced by scripts/bootstrap.sh and scripts/setup_agentdojo.sh.
# Prints the Python to use: $PYTHON if set, else the newest of python3.15, 3.14, 3.13, 3.12 on PATH,
# else an unlinked Homebrew python@3.15. Fails (status 1) if the result is older than 3.12.
find_python() {
  local py=""
  if [ -n "${PYTHON:-}" ]; then
    py="$PYTHON"
  else
    for v in 3.15 3.14 3.13 3.12; do
      if command -v "python$v" >/dev/null 2>&1; then py="$(command -v "python$v")"; break; fi
    done
    if [ -z "$py" ] && command -v brew >/dev/null 2>&1; then
      local keg; keg="$(brew --prefix python@3.15 2>/dev/null || true)"
      [ -n "$keg" ] && [ -x "$keg/bin/python3.15" ] && py="$keg/bin/python3.15"
    fi
  fi
  if [ -z "$py" ]; then
    echo "no Python 3.12+ found (looked for python3.15, python3.14, python3.13, python3.12)." >&2
    echo "Install Python 3.12 or newer, or set PYTHON=/path/to/python3" >&2
    return 1
  fi
  if ! "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
    echo "$py is $("$py" -V 2>&1); AIRLOCK needs Python 3.12 or newer (set PYTHON=/path/to/python3)." >&2
    return 1
  fi
  echo "$py"
}
