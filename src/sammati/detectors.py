"""Detectors for Indian personal identifiers: Aadhaar, PAN, UPI handles, mobile numbers, email.

Detection is structural, not statistical: a candidate must pass the real checksum or format rule for its kind
(Aadhaar: 12 digits, first digit 2-9, Verhoeff check digit; PAN: the 5-letter, 4-digit, 1-letter layout with a valid
holder-type letter). That keeps false positives low, but it is not zero: about 1 in 10 random 12-digit numbers passes the
Verhoeff check, so a long numeric id column can look like Aadhaar. Callers get a confidence level and should combine it
with column names and ratios (see discover.py).

Nothing here stores or returns raw values beyond the match itself; use `mask()` before showing any of it to a person.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence

KINDS = ("aadhaar", "pan", "upi", "phone", "email")

# ---------------------------------------------------------------------------------------------------- Verhoeff
_D = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
      (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1), (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
      (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_P = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
      (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1), (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(digits: str) -> bool:
    if not digits.isascii() or not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> int:
    """The digit to append to `digits` so that the whole string passes `verhoeff_valid`."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return _INV[c]


# ---------------------------------------------------------------------------------------------------- patterns
PAN_HOLDER_TYPES = "ABCFGHLJPT"            # 4th character: A association, B body of individuals, C company, F firm, G government, H HUF, L local authority, J juridical person, P person, T trust
# Handles seen in UPI virtual payment addresses. Not exhaustive and it changes; extend it for your traffic.
UPI_HANDLES = ("okaxis", "oksbi", "okhdfcbank", "okicici", "ybl", "ibl", "axl", "paytm", "upi", "apl", "fbl", "sbi", "hdfcbank", "icici", "axisbank",
               "pnb", "boi", "cnrb", "ptyes", "ptaxis", "pthdfc", "ptsbi", "yapl", "fifederal", "freecharge", "airtel", "postbank", "idfcfirst", "kotak", "barodampay",
               "unionbank", "ikwik", "abfspay", "waaxis", "wahdfcbank", "wasbi", "waicici")

# Not part of a longer digit run: a 16-digit card number written 4-4-4-4 must not yield an Aadhaar-shaped prefix or suffix.
_AADHAAR = re.compile(r"(?<![\w-])(?<!\d[ -])([2-9]\d{3})([ -]?)(\d{4})\2(\d{4})(?![\w-])(?![ -]\d)")
_PAN = re.compile(r"(?<![\w-])([A-Z]{3}[" + PAN_HOLDER_TYPES + r"][A-Z]\d{4}[A-Z])(?![\w-])")
_UPI = re.compile(r"(?<![\w.@-])([A-Za-z0-9][A-Za-z0-9._-]{1,63})@([A-Za-z][A-Za-z0-9]{1,23})(?![\w@-]|\.[A-Za-z])")
_PHONE = re.compile(r"(?<![\w-])((?:(?:\+|00)91[ -]?|91[ -]?|0)?)([6-9]\d{4})([ -]?)(\d{5})(?![\w-])")
_EMAIL = re.compile(r"(?<![\w.%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5})(?![\w-]|\.[A-Za-z0-9])")
_PHONE_HINT = re.compile(r"(?i)(phone|mobile|msisdn|contact|cell|whatsapp|\btel\b|\bph\b|call)")
# Words that precede reference numbers (UPI UTR and RRN are 12 digits, and about 1 in 10 random ones pass the Aadhaar checksum).
_REF_CONTEXT = re.compile(r"(?i)(\bref\b|reference|\btxn|transaction|\butr\b|\brrn\b|\border|invoice|\bawb\b|tracking|receipt|settlement|payout|cheque|\bchq\b)")
_UPI_SET = frozenset(UPI_HANDLES)


@dataclass(frozen=True)
class Hit:
    kind: str
    start: int
    end: int
    text: str
    confidence: str          # high | medium


def find_all(text: str, hint: str = "", kinds: Sequence[str] = KINDS, upi_handles: Optional[frozenset] = None) -> List[Hit]:
    """Every identifier in `text` that passes its rule. `hint` is a column name or nearby words used for mobile numbers and to raise confidence."""
    out: List[Hit] = []
    handles = upi_handles or _UPI_SET
    if len(text) > 5_000_000:
        text = text[:5_000_000]
    if "aadhaar" in kinds:
        for m in _AADHAAR.finditer(text):
            digits = m.group(1) + m.group(3) + m.group(4)
            if verhoeff_valid(digits) and len(set(digits)) > 1:
                near = text[max(0, m.start() - 24):m.start()] + " " + hint
                strong = bool(re.search(r"(?i)aadhaar|aadhar|uidai|\buid\b", near))
                if not strong and _REF_CONTEXT.search(near):
                    continue                                   # a payment or order reference that happens to pass the checksum
                out.append(Hit("aadhaar", m.start(), m.end(), m.group(0), "high" if strong or m.group(2) else "medium"))
    if "pan" in kinds:
        for m in _PAN.finditer(text):
            out.append(Hit("pan", m.start(), m.end(), m.group(1), "high" if re.search(r"(?i)\bpan\b|permanent.?account", hint) else "medium"))
    if "upi" in kinds:
        for m in _UPI.finditer(text):
            if m.group(2).lower() in handles:
                out.append(Hit("upi", m.start(), m.end(), m.group(0), "high"))
    if "phone" in kinds:
        for m in _PHONE.finditer(text):
            prefix = m.group(1)
            near = text[max(0, m.start() - 24):m.start()] + " " + hint
            has_hint = bool(_PHONE_HINT.search(near))
            if prefix == "91" and not has_hint:
                continue                                          # twelve digits starting 91 with no separator and no phone word: more likely an id
            if prefix or has_hint:                                    # a bare 10-digit number is too often an order id or a timestamp
                out.append(Hit("phone", m.start(), m.end(), m.group(0), "high" if (prefix and prefix.strip("0 -")) or has_hint else "medium"))
    if "email" in kinds:
        for m in _EMAIL.finditer(text):
            out.append(Hit("email", m.start(), m.end(), m.group(0), "high"))
    out.sort(key=lambda h: (h.start, h.kind))
    return _dedupe(out)


def _dedupe(hits: List[Hit]) -> List[Hit]:
    """If two kinds claim overlapping text (a PAN-shaped local part inside an email), keep the longer match."""
    out: List[Hit] = []
    for h in hits:
        if out and h.start < out[-1].end:
            if (h.end - h.start) > (out[-1].end - out[-1].start):
                out[-1] = h
            continue
        out.append(h)
    return out


def mask(kind: str, text: str) -> str:
    """A form safe to show: enough to recognise which value it is, not enough to use it."""
    t = text.strip()
    if kind == "aadhaar":
        d = re.sub(r"\D", "", t)
        return "XXXX XXXX " + d[-4:]
    if kind == "pan":
        return t[:3] + "****" + t[-1:]
    if kind == "upi":
        local, _, handle = t.partition("@")
        return local[:1] + "***@" + handle
    if kind == "phone":
        d = re.sub(r"\D", "", t)
        return "XXXXXX" + d[-4:]
    if kind == "email":
        local, _, dom = t.partition("@")
        return local[:1] + "***@" + dom
    return "***"
