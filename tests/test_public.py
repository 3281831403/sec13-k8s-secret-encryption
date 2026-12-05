"""Public acceptance tests for stored secret envelope review."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from secretenc import (
    STAGES,
    open_payload,
    parse_config,
    profile,
    rotate_config,
    route_resource,
    run_encryption,
    seal_payload,
)

K1 = "1" * 64
K2 = "2" * 64
K3 = "3" * 64
ID = "4" * 64
API = "apiserver.config.k8s.io/v1"


def keys(*pairs):
    return [{"name": name, "secret": material} for name, material in pairs]


def provider(kind, name="box", pairs=(("k1", K1),)):
    if kind == "identity":
        return {"type": "identity", "config": {"name": "identity"}}
    return {"type": kind, "config": {"name": name, "keys": keys(*pairs)}}


def config(rules=None):
    if rules is None:
        rules = [{"resources": ["secrets"], "providers": [provider("secretbox")]}]
    return {"apiVersion": API, "kind": "EncryptionConfiguration", "resources": rules}


def routed(rules=None, resource="secrets"):
    return route_resource(parse_config(config(rules)), resource)


def expected(provider_type, name, secret, plaintext):
    material = bytes.fromhex(secret)
    data = plaintext.encode("ascii")
    nonce = hashlib.sha256(material + data).hexdigest()[:16]
    nonce_bytes = bytes.fromhex(nonce)
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(material + nonce_bytes + counter.to_bytes(4, "big")).digest()
        counter += 1
    body = bytes(left ^ right for left, right in zip(data, stream))
    tag = hashlib.sha256(b"k8s-enc" + material + nonce_bytes + body).hexdigest()[:32]
    return "k8s:enc:%s:v1:%s:%s:%s:%s" % (provider_type, name, nonce, body.hex(), tag)


def test_profile_and_config_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["api_version"] == API and front["kind"] == "EncryptionConfiguration"
    assert front["providers"] == ["identity", "secretbox", "kms"]
    assert front["max_keys"] == 3 and front["max_payload"] == 96
    assert parse_config(config())["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_config({"apiVersion": "v1", "kind": "EncryptionConfiguration", "resources": []})

    with pytest.raises(ValueError):
        parse_config(
            config(
                [
                    {
                        "resources": ["secrets"],
                        "providers": [provider("identity"), provider("secretbox")],
                    }
                ]
            )
        )

    with pytest.raises(ValueError):
        parse_config(
            config([{"resources": ["secrets"], "providers": [provider("secretbox", "box", (("k1", "AB" * 32),))]}])
        )

    with pytest.raises(ValueError):
        parse_config(
            config(
                [
                    {"resources": ["secrets"], "providers": [provider("secretbox", "box")]},
                    {"resources": ["secrets"], "providers": [provider("kms", "vault")]},
                    {"resources": ["configmaps"], "providers": [provider("kms", "vault")]},
                    {"resources": ["pods"], "providers": [provider("kms", "vault")]},
                    {"resources": ["nodes"], "providers": [provider("kms", "vault")]},
                ]
            )
        )


def test_route_takes_the_first_matching_rule():
    rules = [
        {"resources": ["secrets"], "providers": [provider("secretbox", "first", (("k1", K1),))]},
        {"resources": ["configmaps", "secrets"], "providers": [provider("kms", "second", (("k2", K2),))]},
    ]
    first = routed(rules)
    assert first["state"] == "routed" and first["index"] == 0 and first["stages"] == list(STAGES[:2])
    assert first["providers"][0]["name"] == "first"

    swapped = routed(list(reversed(rules)))
    assert swapped["index"] == 0 and swapped["providers"][0]["name"] == "second"

    with pytest.raises(ValueError):
        routed(rules, "secret")

    with pytest.raises(ValueError):
        routed(rules, "pods")

    assert routed(rules, "configmaps")["index"] == 1


def test_seal_format_and_tamper_detection():
    box = routed()
    sealed = seal_payload(box, "a" * 40)
    assert sealed["provider"] == "secretbox" and sealed["key"] == "k1"
    assert sealed["stored"] == expected("secretbox", "k1", K1, "a" * 40)
    assert sealed["stored"].count(":") == 7

    plain = seal_payload(box, "short")
    assert plain["stored"] == expected("secretbox", "k1", K1, "short")

    tampered = sealed["stored"][:-2] + "00"
    with pytest.raises(ValueError):
        open_payload(box, tampered)

    defaced = sealed["stored"].split(":")
    defaced[3] = "v2"
    with pytest.raises(ValueError):
        open_payload(box, ":".join(defaced))

    assert open_payload(box, sealed["stored"])["plaintext"] == "a" * 40

    with pytest.raises(ValueError):
        seal_payload(box, "bad\x01payload")

    ident = routed([{"resources": ["secrets"], "providers": [provider("identity")]}])
    assert seal_payload(ident, "plain")["stored"] == "k8s:enc:identity:v1:plain"
    assert open_payload(ident, "k8s:enc:identity:v1:plain")["plaintext"] == "plain"


def test_rotation_prepends_and_keeps_history():
    box = routed()
    older = seal_payload(box, "first record")["stored"]
    rotated = rotate_config(box, "k2", K2)
    assert rotated["state"] == "rotated" and rotated["stages"] == list(STAGES[:4])
    assert rotated["active"] == "k2" and rotated["readable"] == 2
    assert [item["name"] for item in rotated["providers"][0]["keys"]] == ["k2", "k1"]

    fresh = seal_payload(rotated, "second record")
    assert fresh["key"] == "k2"
    assert fresh["stored"] == expected("secretbox", "k2", K2, "second record")
    assert open_payload(rotated, older)["plaintext"] == "first record"

    full = rotate_config(rotate_config(box, "k2", K2), "k3", K3)
    assert full["readable"] == 3
    with pytest.raises(ValueError):
        rotate_config(full, "k5", ID)

    with pytest.raises(ValueError):
        rotate_config(box, "k1", K1)

    only = routed([{"resources": ["secrets"], "providers": [provider("identity")]}])
    with pytest.raises(ValueError):
        rotate_config(only, "k2", K2)


def test_roundtrip_pipeline_and_stage_refusals():
    out = run_encryption(config(), "secrets", ["alpha", "beta" * 10], new_key=("k2", K2))
    assert out["state"] == "roundtrip" and out["stages"] == list(STAGES)
    assert out["opened"] == ["alpha", "beta" * 10] and out["active"] == "k2"
    assert out["readable"] == 2 and out["resource"] == "secrets"

    again = run_encryption(config(), "secrets", ["alpha", "beta" * 10], new_key=("k2", K2))
    assert again == out

    with pytest.raises(ValueError):
        run_encryption(config(), "secrets", [])

    refused = run_encryption(config(), "pods", ["alpha"])
    assert refused["stage"] == "route" and refused["stages"] == list(STAGES[:2])

    bad_payload = run_encryption(config(), "secrets", ["ok", "\x00bad"])
    assert bad_payload["stage"] == "seal" and bad_payload["stages"] == list(STAGES[:3])

    full = run_encryption(
        config([{"resources": ["secrets"], "providers": [provider("secretbox", "box", (("k1", K1), ("k2", K2), ("k3", K3)))]}]),
        "secrets",
        ["one"],
        new_key=("k4", ID),
    )
    assert full["stage"] == "rotate" and full["stages"] == list(STAGES[:4])
