#!/usr/bin/env python3
"""Client for a local OpenAI-compatible model endpoint.

Works with Ollama, llama.cpp server, or vLLM running on the same machine.
Configure with:
  LAB_LLM_BASE_URL  default http://127.0.0.1:11434/v1  (Ollama)
  LAB_LLM_MODEL     default qwen2.5-coder:7b
  LAB_LLM_API_KEY   default "local" (local servers usually ignore it)

chat() returns the assistant content string (legacy API).
chat_meta() returns content plus measured latency and response metadata
(usage, response model, finish reason) for formal provenance logging.
"""
import json
import os
import time
import urllib.request
import urllib.error

BASE_URL = os.environ.get("LAB_LLM_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
MODEL = os.environ.get("LAB_LLM_MODEL", "qwen2.5-coder:7b")
API_KEY = os.environ.get("LAB_LLM_API_KEY", "local")
_TEMP = os.environ.get("LAB_LLM_TEMPERATURE")
_TOP_P = os.environ.get("LAB_LLM_TOP_P")
_SEED = os.environ.get("LAB_LLM_SEED")
TOP_P = float(_TOP_P) if _TOP_P not in (None, "") else None
SEED = int(_SEED) if _SEED not in (None, "") else None


class ModelUnavailable(Exception):
    pass


def _nonneg_int(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _parse_usage(data):
    raw = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return None
    in_tok = raw.get("prompt_tokens", raw.get("input_tokens"))
    out_tok = raw.get("completion_tokens", raw.get("output_tokens"))
    in_tok = _nonneg_int(in_tok)
    out_tok = _nonneg_int(out_tok)
    total = _nonneg_int(raw.get("total_tokens"))
    if in_tok is None and out_tok is None:
        return None
    return {
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "total_tokens": total,
        "raw": dict(raw),
    }


def chat_meta(messages, temperature=0.0, timeout=None):
    """Call the endpoint once and return content plus provenance metadata."""
    if timeout is None:
        timeout = int(os.environ.get("LAB_LLM_TIMEOUT", "180"))
    payload_obj = {
        "model": MODEL,
        "messages": messages,
        "temperature": temperature,
    }
    if TOP_P is not None:
        payload_obj["top_p"] = TOP_P
    if SEED is not None:
        payload_obj["seed"] = SEED
    payload = json.dumps(payload_obj).encode()
    req = urllib.request.Request(
        BASE_URL + "/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {API_KEY}"},
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"]
        if not isinstance(content, str):
            raise ValueError("assistant content is not a string")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError,
            KeyError, IndexError, TypeError, ValueError) as e:
        raise ModelUnavailable(f"model endpoint unavailable: {BASE_URL} ({e})")
    latency_ms = round((time.perf_counter() - started) * 1000, 1)
    usage = _parse_usage(data)
    return {
        "content": content,
        "latency_ms": latency_ms,
        "usage": usage,
        "response_model": data.get("model"),
        "finish_reason": ((data.get("choices") or [{}])[0] or {}).get("finish_reason"),
        "response_id": data.get("id"),
        "endpoint": BASE_URL,
    }


def chat(messages, temperature=0.0, timeout=None):
    return chat_meta(messages, temperature=temperature, timeout=timeout)["content"]
