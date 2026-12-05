"""
redact.py

Removes secrets and PII from log text. One source of truth, used by:
  - drain_templates.py   (before clustering)
  - watch.py             (fingerprints, signatures, incident descriptions, console output)
  - the log ingestor     (call redact() before inserting into ClickHouse)
  - anything that builds an LLM prompt from logs

    "ERROR Login failed for user tark@gmail.com"   -> "ERROR Login failed for user <EMAIL>"
    "API_KEY=sk_live_abc123xyz"                    -> "API_KEY=<SECRET>"
    "password=MySecretPassword123"                 -> "password=<SECRET>"
    "Authorization: Bearer eyJhbGciOi..."          -> "Authorization: Bearer <TOKEN>"

Redaction is one-way. Rules run in order, most specific first.
"""

import re

_KEYS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"secret[_-]?key|client[_-]?secret|private[_-]?key"
)

_RULES = [
    # JWT: three dot-separated base64url parts
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "<JWT>"),

    # Authorization: Bearer xxx / Basic xxx  (keeps the word Bearer / Basic)
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 <TOKEN>"),

    # password=xxx, "api_key": "xxx", token: xxx   (keeps the key name, hides the value)
    (re.compile(
        rf"(?i)(?<![A-Za-z0-9])({_KEYS})([\"']?\s*[=:]\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"
    ), r"\1\2<SECRET>"),

    # well-known key formats that show up without a key name in front
    (re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+"), "<API_KEY>"),   # Stripe-style
    (re.compile(r"\bgsk_[A-Za-z0-9]{20,}"), "<API_KEY>"),                      # Groq
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<AWS_KEY>"),                        # AWS access key id
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"), "<API_KEY>"),                # GitHub

    # email address
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "<EMAIL>"),
]


def redact(text):
    """Return text with secrets / emails replaced by placeholders. Safe on None / empty."""
    if not text:
        return text
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text


if __name__ == "__main__":
    samples = [
        "ERROR Login failed for user tark@gmail.com",
        "API_KEY=sk_live_abc123xyz",
        "password=MySecretPassword123",
        "Authorization: Bearer eyJhbGciOi...",
    ]
    for s in samples:
        print(f"{s}\n  -> {redact(s)}")