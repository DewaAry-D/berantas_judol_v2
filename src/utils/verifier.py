"""Exact-Match, Normalization, Semantic Proximity, and Fact-Set Grounding Verification Gate."""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from typing import Any

from src.utils.redactor import redact_text

_WS_RE = re.compile(r"\s+")
_DIGIT_RE = re.compile(r"\D+")
_LONG_DIGITS_RE = re.compile(r"(?<!\d)\d{6,15}(?!\d)")
_NMID_RE = re.compile(r"\bID\d{10,20}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|id|xyz|io|info|biz|site|online|vip|top|club|win|bet|co)\b", re.IGNORECASE)


def normalize_for_match(text: str) -> str:
    """Decode HTML entities, casefold, and collapse consecutive whitespace."""
    if not text:
        return ""
    unescaped = html.unescape(text)
    return _WS_RE.sub(" ", unescaped).casefold().strip()


def digits_only(text: str) -> str:
    """Strip all non-digit characters (spaces, dashes, dots) for account/NMID matching."""
    return _DIGIT_RE.sub("", text or "")


@dataclass(slots=True)
class VerificationCorpus:
    """Combined corpus built from raw HTTP, rendered DOM, XHR JSON, and QRIS decoded data."""

    normalized_text: str
    digits_text: str
    xhr_object_texts: list[str] = field(default_factory=list)
    redaction_tags: list[str] = field(default_factory=list)


def _flatten_json_objects(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        out.append(normalize_for_match(json.dumps(obj, ensure_ascii=False)))
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _flatten_json_objects(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _flatten_json_objects(item, out)


def build_verification_corpus(
    raw_http: str | list[str] = "",
    rendered_dom: str = "",
    xhr_json_list: list[Any] | None = None,
    extra_texts: list[str] | None = None,
) -> VerificationCorpus:
    """Build redacted, normalized verification corpus combining raw HTTP, DOM, and XHR."""
    parts: list[str] = []
    tags: set[str] = set()

    if isinstance(raw_http, list):
        raw_joined = "\n".join(str(x) for x in raw_http if x)
    else:
        raw_joined = str(raw_http or "")

    for chunk in (raw_joined, rendered_dom or "", *(extra_texts or [])):
        if chunk:
            red, rtags = redact_text(chunk, redact_pii=False)
            tags.update(rtags)
            parts.append(red)

    xhr_object_texts: list[str] = []
    for entry in xhr_json_list or []:
        if isinstance(entry, str):
            red_xhr, rtags = redact_text(entry, redact_pii=False)
            tags.update(rtags)
            parts.append(red_xhr)
            try:
                parsed = json.loads(red_xhr)
                _flatten_json_objects(parsed, xhr_object_texts)
            except Exception:
                xhr_object_texts.append(normalize_for_match(red_xhr))
        else:
            dumped = json.dumps(entry, ensure_ascii=False)
            red_xhr, rtags = redact_text(dumped, redact_pii=False)
            tags.update(rtags)
            parts.append(red_xhr)
            try:
                _flatten_json_objects(json.loads(red_xhr), xhr_object_texts)
            except Exception:
                xhr_object_texts.append(normalize_for_match(red_xhr))

    combined = "\n".join(parts)
    norm = normalize_for_match(combined)
    return VerificationCorpus(
        normalized_text=norm,
        digits_text=digits_only(combined),
        xhr_object_texts=xhr_object_texts,
        redaction_tags=sorted(tags),
    )


def verify_exact_token(corpus: VerificationCorpus, token: str) -> bool:
    """Verify a literal or whitespace/HTML-entity-normalized token exists in corpus."""
    norm_tok = normalize_for_match(token)
    if not norm_tok:
        return False
    if norm_tok in corpus.normalized_text:
        return True
    tok_digits = digits_only(token)
    if len(tok_digits) >= 6 and tok_digits in corpus.digits_text:
        return True
    return False


def verify_payment_pair(
    corpus: VerificationCorpus,
    bank_or_provider: str,
    account_number: str,
    *,
    max_distance_chars: int = 300,
) -> bool:
    """Verify bank/provider name and account number appear in the same JSON object or <= 300 chars apart."""
    provider_norm = normalize_for_match(bank_or_provider)
    acct_digits = digits_only(account_number)
    acct_norm = normalize_for_match(account_number)

    if not provider_norm or (not acct_digits and not acct_norm):
        return False

    # 1. Check same JSON object from XHR first
    for obj_txt in corpus.xhr_object_texts:
        if provider_norm in obj_txt:
            if (acct_norm and acct_norm in obj_txt) or (
                len(acct_digits) >= 6 and acct_digits in digits_only(obj_txt)
            ):
                return True

    # 2. Check proximity window (<= max_distance_chars) in combined normalized text
    text = corpus.normalized_text
    start = 0
    while True:
        idx = text.find(provider_norm, start)
        if idx == -1:
            break
        win_start = max(0, idx - max_distance_chars)
        win_end = min(len(text), idx + len(provider_norm) + max_distance_chars)
        window = text[win_start:win_end]
        if acct_norm and acct_norm in window:
            return True
        if len(acct_digits) >= 6 and acct_digits in digits_only(window):
            return True
        start = idx + len(provider_norm)

    return False


def verify_narrative_grounding(
    narrative: str,
    corpus: VerificationCorpus,
    allowed_facts: set[str] | None = None,
) -> tuple[bool, list[str]]:
    """Ensure numbers, NMIDs, and domains cited in AI narrative exist in verified fact-set/corpus."""
    if not narrative or not narrative.strip():
        return True, []

    fact_blob = " ".join(sorted(allowed_facts or set()))
    fact_norm = normalize_for_match(fact_blob)
    fact_digits = digits_only(fact_blob)
    ungrounded: list[str] = []

    for num in _LONG_DIGITS_RE.findall(narrative):
        if num not in corpus.digits_text and num not in fact_digits:
            ungrounded.append(f"NUMBER:{num}")

    for nmid in _NMID_RE.findall(narrative):
        n_low = nmid.casefold()
        if n_low not in corpus.normalized_text and n_low not in fact_norm:
            ungrounded.append(f"NMID:{nmid}")

    for dom in _DOMAIN_RE.findall(narrative):
        d_low = dom.casefold()
        if d_low not in corpus.normalized_text and d_low not in fact_norm:
            ungrounded.append(f"DOMAIN:{dom}")

    return len(ungrounded) == 0, sorted(set(ungrounded))


def verify_claim_items(
    items: list[dict[str, Any]],
    corpus: VerificationCorpus,
    *,
    ai_narrative: str = "",
    allowed_facts: set[str] | None = None,
) -> dict[str, Any]:
    """Filter claim items through Exact-Match & Proximity Gate; audit narrative grounding."""
    verified: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for item in items:
        code = str(item.get("item_code", ""))
        claim_class = str(item.get("claim_class", "AUTO"))
        excerpt = str(item.get("evidence_excerpt", ""))
        provider = item.get("provider")
        account = item.get("account_number")

        passed = False
        reason = "passed"

        if code in {"PAY_BANK", "PAY_EWALLET", "PAY_VA"} and provider and account:
            passed = verify_payment_pair(corpus, str(provider), str(account))
            if not passed:
                reason = f"Pasangan pembayaran ({provider}, {account}) gagal proximity check <=300 char"
        elif code == "PAY_QRIS" and account:
            passed = verify_exact_token(corpus, str(account))
            if not passed:
                reason = f"NMID QRIS {account} tidak ditemukan di corpus"
        elif code in {"ACT_TICKET", "ACT_ADUAN", "ACT_ACK", "ACT_MULTIRAIL"} and item.get("ref_id"):
            passed = True
        elif claim_class == "SEMI" and item.get("evidence_anchor"):
            passed = verify_exact_token(corpus, str(item["evidence_anchor"]))
            if not passed:
                reason = "Anchor SEMI tidak ditemukan di corpus"
        else:
            anchor = str(item.get("evidence_anchor") or excerpt)
            passed = verify_exact_token(corpus, anchor)
            if not passed:
                reason = "Exact-match anchor/excerpt tidak ditemukan di corpus"

        enriched = dict(item)
        enriched["verified_by_gate"] = passed
        if passed:
            verified.append(enriched)
        else:
            enriched["drop_reason"] = reason
            dropped.append(enriched)

    narrative_ok, ungrounded = verify_narrative_grounding(ai_narrative, corpus, allowed_facts)
    return {
        "verified_items": verified,
        "dropped_items": dropped,
        "narrative_grounded": narrative_ok,
        "ungrounded_entities": ungrounded,
    }
