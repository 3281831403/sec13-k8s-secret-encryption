"""Stored secret envelope review: routing, sealing, rotation and reopening."""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid encryption configuration"
STAGES = ("parse", "route", "seal", "rotate", "open")
API_VERSION = "apiserver.config.k8s.io/v1"
KIND = "EncryptionConfiguration"
PROVIDERS = ("identity", "secretbox", "kms")
KEYED = ("secretbox", "kms")
PREFIX = "k8s:enc:"
VERSION = "v1"
MAX_RULES = 4
MAX_RESOURCES = 3
MAX_PROVIDERS = 3
MAX_KEYS = 3
MAX_PAYLOAD = 96
MAX_RECORDS = 6
HEX = frozenset("0123456789abcdef")
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-_"


def _label(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _ident(value, limit=24):
    text = _label(value, limit)
    if len(text) < 2 or not text[0].islower():
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _payload(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= MAX_PAYLOAD:
        raise ValueError(ERROR)
    for char in value:
        if ord(char) < 32 or ord(char) > 126:
            raise ValueError(ERROR)
    return value


def _xor(data, stream):
    return bytes(left ^ right for left, right in zip(data, stream))


def _stream(secret, nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(secret + nonce + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _tag(secret, nonce, body):
    return hashlib.sha256(b"k8s-enc" + secret + nonce + body).hexdigest()[:32]


def profile():
    """Report the provider vocabulary and the envelope budgets."""
    return {
        "stages": list(STAGES),
        "api_version": API_VERSION,
        "kind": KIND,
        "providers": list(PROVIDERS),
        "version": VERSION,
        "prefix": PREFIX,
        "max_keys": MAX_KEYS,
        "max_payload": MAX_PAYLOAD,
    }


def _parse_keys(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_KEYS:
        raise ValueError(ERROR)
    keys = []
    names = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"name", "secret"}:
            raise ValueError(ERROR)
        name = _ident(item["name"])
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        keys.append({"name": name, "secret": _hex(item["secret"], 64)})
    return keys


def _parse_providers(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_PROVIDERS:
        raise ValueError(ERROR)
    providers = []
    for position, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"type", "config"}:
            raise ValueError(ERROR)
        kind = item["type"]
        if kind not in PROVIDERS:
            raise ValueError(ERROR)
        config = item["config"]
        if not isinstance(config, dict):
            raise ValueError(ERROR)
        if kind == "identity":
            if set(config) != {"name"} or config["name"] != "identity":
                raise ValueError(ERROR)
            if position != len(raw) - 1:
                raise ValueError(ERROR)
            providers.append({"type": "identity", "name": "identity", "keys": []})
            continue
        if set(config) != {"name", "keys"}:
            raise ValueError(ERROR)
        providers.append(
            {
                "type": kind,
                "name": _ident(config["name"]),
                "keys": _parse_keys(config["keys"]),
            }
        )
    return providers


def parse_config(document):
    """Validate one encryption configuration and normalize every provider."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"apiVersion", "kind", "resources"}:
        raise ValueError(ERROR)
    if document["apiVersion"] != API_VERSION or document["kind"] != KIND:
        raise ValueError(ERROR)
    rules = document["resources"]
    if not isinstance(rules, list) or not 1 <= len(rules) <= MAX_RULES:
        raise ValueError(ERROR)
    out = []
    for item in rules:
        if not isinstance(item, dict) or set(item) != {"resources", "providers"}:
            raise ValueError(ERROR)
        names = item["resources"]
        if not isinstance(names, list) or not 1 <= len(names) <= MAX_RESOURCES:
            raise ValueError(ERROR)
        clean = []
        for name in names:
            text = _ident(name, 40)
            if text in clean:
                raise ValueError(ERROR)
            clean.append(text)
        out.append({"resources": clean, "providers": _parse_providers(item["providers"])})
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "rules": out,
        "apiVersion": document["apiVersion"],
    }


def route_resource(parsed, resource):
    """Route one resource to the first rule that lists it."""
    if parsed.get("state") != "parsed":
        return parsed
    name = _ident(resource, 40)
    match = None
    for index, rule in enumerate(parsed["rules"]):
        if name in rule["resources"]:
            match = index
            break
    if match is None:
        raise ValueError(ERROR)
    rule = parsed["rules"][match]
    return {
        "state": "routed",
        "stage": "route",
        "stages": list(STAGES[:2]),
        "index": match,
        "resource": name,
        "providers": [dict(item) for item in rule["providers"]],
        "rules": len(parsed["rules"]),
    }


def _active(providers):
    if not providers:
        raise ValueError(ERROR)
    return providers[0]


def _usable(state):
    return state.get("state") in ("routed", "rotated")


def seal_payload(routed, plaintext):
    """Seal one payload with the first provider of the routed rule."""
    if not _usable(routed):
        return routed
    text = _payload(plaintext)
    provider = _active(routed["providers"])
    if provider["type"] == "identity":
        return {
            "stored": PREFIX + "identity:" + VERSION + ":" + text,
            "provider": "identity",
            "key": "identity",
        }
    keys = provider["keys"]
    if not keys:
        raise ValueError(ERROR)
    key = keys[0]
    secret = bytes.fromhex(key["secret"])
    data = text.encode("ascii")
    nonce = hashlib.sha256(secret + data).hexdigest()[:16]
    nonce_bytes = bytes.fromhex(nonce)
    body = _xor(data, _stream(secret, nonce_bytes, len(data)))
    stored = "%s%s:%s:%s:%s:%s:%s" % (
        PREFIX,
        provider["type"],
        VERSION,
        key["name"],
        nonce,
        body.hex(),
        _tag(secret, nonce_bytes, body),
    )
    return {"stored": stored, "provider": provider["type"], "key": key["name"]}


def open_payload(routed, stored):
    """Reopen one stored envelope, trying every provider and key in order."""
    if not _usable(routed):
        return routed
    if not isinstance(stored, str) or not stored.isascii():
        raise ValueError(ERROR)
    plain = PREFIX + "identity:" + VERSION + ":"
    if stored.startswith(plain):
        if not any(item["type"] == "identity" for item in routed["providers"]):
            raise ValueError(ERROR)
        return {
            "plaintext": _payload(stored[len(plain):]),
            "provider": "identity",
            "key": "identity",
        }
    parts = stored.split(":")
    if len(parts) != 8 or parts[0] != "k8s" or parts[1] != "enc":
        raise ValueError(ERROR)
    kind = parts[2]
    version = parts[3]
    keyname = parts[4]
    nonce = parts[5]
    cipher = parts[6]
    tag = parts[7]
    if kind not in PROVIDERS or version != VERSION:
        raise ValueError(ERROR)
    if len(nonce) != 16 or len(tag) != 32 or len(cipher) % 2:
        raise ValueError(ERROR)
    _hex(nonce, 16)
    _hex(tag, 32)
    _hex(cipher, len(cipher))
    nonce_bytes = bytes.fromhex(nonce)
    body = bytes.fromhex(cipher)
    for provider in routed["providers"]:
        for key in provider["keys"]:
            secret = bytes.fromhex(key["secret"])
            if not hmac.compare_digest(_tag(secret, nonce_bytes, body), tag):
                continue
            text = _xor(body, _stream(secret, nonce_bytes, len(body))).decode("ascii")
            return {"plaintext": _payload(text), "provider": provider["type"], "key": key["name"]}
    raise ValueError(ERROR)


def rotate_config(routed, name, secret):
    """Prepend a fresh key to the active provider so old envelopes stay readable."""
    if not _usable(routed):
        return routed
    ident = _ident(name)
    material = _hex(secret, 64)
    providers = [
        {"type": item["type"], "name": item["name"], "keys": [dict(key) for key in item["keys"]]}
        for item in routed["providers"]
    ]
    target = None
    for position, item in enumerate(providers):
        if item["type"] in KEYED:
            target = position
            break
    if target is None:
        raise ValueError(ERROR)
    provider = providers[target]
    keys = provider["keys"]
    if len(keys) + 1 > MAX_KEYS:
        raise ValueError(ERROR)
    for key in keys:
        if key["name"] == ident:
            raise ValueError(ERROR)
    providers[target] = {
        "type": provider["type"],
        "name": provider["name"],
        "keys": [{"name": ident, "secret": material}] + [dict(item) for item in keys],
    }
    state = dict(routed)
    state["state"] = "rotated"
    state["stage"] = "rotate"
    state["stages"] = list(STAGES[:4])
    state["providers"] = providers
    state["active"] = ident
    state["readable"] = len(providers[target]["keys"])
    state["resource"] = routed["resource"]
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "stored": [],
        "opened": [],
        "active": "",
        "resource": "",
    }


def run_encryption(config, resource, payloads, new_key=None):
    """Drive parse, route, seal, rotate and open over one payload batch."""
    if not isinstance(payloads, list) or not 1 <= len(payloads) <= MAX_RECORDS:
        raise ValueError(ERROR)
    if new_key is not None:
        if not isinstance(new_key, (tuple, list)) or len(new_key) != 2:
            raise ValueError(ERROR)
    try:
        parsed = parse_config(config)
    except ValueError:
        return _reject("parse", "malformed_config")
    try:
        routed = route_resource(parsed, resource)
    except ValueError:
        return _reject("route", "unrouted_resource")
    sealed = []
    try:
        for item in payloads:
            sealed.append(seal_payload(routed, item)["stored"])
    except ValueError:
        return _reject("seal", "payload_rejected")
    active = routed
    if new_key is not None:
        try:
            active = rotate_config(routed, new_key[0], new_key[1])
        except ValueError:
            return _reject("rotate", "rotation_denied")
    opened = []
    try:
        for item in sealed:
            opened.append(open_payload(active, item)["plaintext"])
    except ValueError:
        return _reject("open", "envelope_rejected")
    key_name = "identity"
    if active["providers"][0]["type"] in KEYED:
        key_name = active["providers"][0]["keys"][0]["name"]
    return {
        "state": "roundtrip",
        "stage": "open",
        "reason": "",
        "stages": list(STAGES),
        "stored": list(sealed),
        "opened": opened,
        "active": key_name,
        "resource": routed["resource"],
        "readable": len(active["providers"][0]["keys"]),
    }
