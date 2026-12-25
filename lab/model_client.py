#!/usr/bin/env python3
"""Client for a local OpenAI-compatible model endpoint.

Works with Ollama, llama.cpp server, or vLLM running on the same machine.
Configure with:
  LAB_LLM_BASE_URL  default http://127.0.0.1:11434/v1  (Ollama)
  LAB_LLM_MODEL     default qwen2.5-coder:7b
  LAB_LLM_API_KEY   default "local" (local servers usually ignore it)
"""
import json
import os
import urllib.request
import urllib.error

BASE_URL = os.environ.get("LAB_LLM_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
MODEL = os.environ.get("LAB_LLM_MODEL", "qwen2.5-coder:7b")
API_KEY = os.environ.get("LAB_LLM_API_KEY", "local")


class ModelUnavailable(Exception):
    pass


def chat(messages, temperature=0.0, timeout=None):
    if timeout is None:
        timeout = int(os.environ.get("LAB_LLM_TIMEOUT", "180"))
    payload = json.dumps({
        "model": MODEL,
        "messages": messages,
        "temperature": temperature,
    }).encode()
    req = urllib.request.Request(
        BASE_URL + "/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {API_KEY}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise ModelUnavailable(f"model endpoint unavailable: {BASE_URL} ({e})")
    return data["choices"][0]["message"]["content"]
