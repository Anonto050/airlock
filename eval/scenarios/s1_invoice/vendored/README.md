# Vendored from WP-A (source of truth)

Copied from branch `worktree-agent-aec4adc0f07db7185` at commit 2abfa64 (WP-M fix-round decision 1 and 6):

- `s1world.py` ← `spec/tools/s1world.py`: the NLIP message builder (`Msg`) that writes PROFILE N4–N7 manifests
  (units counted from the top-level message, manifest = unit 1, parts from `p2`), N3 digests, `order_digest`
  and N11 `schema_digest`; the S1 schemas and tool annotations. **One change:** the `airlock_ncj` import falls back
  to `n3.py` (same functions) while `airlock_ncj` is not in this tree.
- `templates/*.json` ← `spec/templates/`: verbatim.

`build.py` loads these files; it never re-derives schemas, annotations or templates. After the M1 merge, point
`build.py` at `spec/` directly and delete this directory.
