"""DeepSeek chat wrapper with the same call shape SyzGPT's generator expects."""

from __future__ import annotations

import os
import socket
from pathlib import Path

from openai import OpenAI

MAX_TOKEN = {
    "deepseek-flash": 8192,
    "gpt-3.5-turbo-16k-0613": 2560,
}
BASE_URL = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1")
MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-flash")
KEY_FILE = Path.home() / ".config/implicitfuzz/deepseek.env"

_orig = socket.getaddrinfo


def _ipv4(host, port, family=0, type=0, proto=0, flags=0):
    return _orig(host, port, socket.AF_INET, type, proto, flags)


socket.getaddrinfo = _ipv4


def load_key() -> str:
    if os.environ.get("DEEPSEEK_API_KEY"):
        return os.environ["DEEPSEEK_API_KEY"]
    for line in KEY_FILE.read_text().splitlines():
        if line.startswith("DEEPSEEK_API_KEY="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise SystemExit("DEEPSEEK_API_KEY missing")


def client() -> OpenAI:
    return OpenAI(api_key=load_key(), base_url=BASE_URL)


def thinking_mode() -> str:
    return os.environ.get("DEEPSEEK_THINKING", "disabled")


def send_messages(messages, model=MODEL, temperature=0.5, freq_penalty=0):
    response = client().chat.completions.create(
        model=model,
        messages=messages,
        temperature=temperature,
        frequency_penalty=freq_penalty,
        max_tokens=MAX_TOKEN[model],
        extra_body={"thinking": {"type": thinking_mode()}},
    )
    usage = response.usage
    text = response.choices[0].message.content or ""
    return text, usage


def query_with_history(messages, query, model=MODEL, temperature=0.5):
    messages.append({"role": "user", "content": query})
    text, usage = send_messages(messages, model=model, temperature=temperature)
    messages.append({"role": "assistant", "content": text})
    return text, usage
