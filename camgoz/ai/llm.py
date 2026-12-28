"""
Ollama istemcisi: bilgisayarda yerel olarak çalışan dil modeliyle konuşur.
Hiçbir log verisi internete gönderilmez.
"""

import json

import requests

from .. import config


class LLMUnavailable(RuntimeError):
    pass


def status() -> dict:
    try:
        r = requests.get(f"{config.OLLAMA_URL}/api/tags", timeout=2)
        r.raise_for_status()
        models = [m["name"] for m in r.json().get("models", [])]
        return {"online": True, "model": config.OLLAMA_MODEL,
                "model_ready": config.OLLAMA_MODEL in models, "models": models}
    except requests.RequestException:
        return {"online": False, "model": config.OLLAMA_MODEL, "model_ready": False, "models": []}


def chat(system: str, prompt: str, json_mode: bool = False, temperature: float = 0.2) -> str:
    body = {
        "model": config.OLLAMA_MODEL,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": temperature},
    }
    if json_mode:
        body["format"] = "json"
    try:
        r = requests.post(f"{config.OLLAMA_URL}/api/chat", json=body, timeout=config.OLLAMA_TIMEOUT)
        r.raise_for_status()
    except requests.RequestException as exc:
        raise LLMUnavailable(str(exc)) from exc
    return r.json()["message"]["content"].strip()


def chat_json(system: str, prompt: str) -> dict:
    text = chat(system, prompt, json_mode=True)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start:end + 1])
        raise
