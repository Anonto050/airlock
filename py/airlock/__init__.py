"""AIRLOCK reference library. `airlock.tool`, `airlock.serve`, `airlock.Authority`, `airlock.Payload` are lazy
re-exports of `airlock.sdk` (so `import airlock.api` stays dependency-free)."""

_SDK = {"tool", "serve", "Authority", "Payload", "IBAN", "Money", "InvoiceRef", "URL", "Recipient", "FileRef",
        "EmailRef"}


def __getattr__(name: str):
    if name in _SDK:
        from airlock import sdk
        return getattr(sdk, name)
    raise AttributeError(name)
