import hashlib
import hmac
import json
from pathlib import Path

KEY_FILE = Path(__file__).resolve().parent.parent / "keys" / "device_keys.json"


def load_keys():
    return json.loads(KEY_FILE.read_text(encoding="utf-8"))


def canonical_message(payload):
    message = {
        "device": payload["device"],
        "seq": payload["seq"],
        "sent_at": payload["sent_at"],
        "temp_c": payload["temp_c"]
    }
    return json.dumps(
        message,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True
    ).encode("utf-8")


def calculate_hmac(payload, key):
    return hmac.new(
        bytes.fromhex(key),
        canonical_message(payload),
        hashlib.sha256
    ).hexdigest()


def verify_hmac(payload, key):
    received_tag = payload.get("hmac")

    if not isinstance(received_tag, str):
        return False

    expected_tag = calculate_hmac(payload, key)

    return hmac.compare_digest(expected_tag, received_tag)
