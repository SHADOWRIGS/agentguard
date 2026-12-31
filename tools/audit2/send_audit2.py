"""Аудит № 2: промпт + код Marshall X → DeepSeek, Grok, Qwen, Gemini (OpenAI-совместимые API).

Ключи: из окружения (DEEPSEEK_API_KEY, XAI_API_KEY, DASHSCOPE_API_KEY, GEMINI_API_KEY)
или скрытым вводом. Пустой ввод = модель пропускается. Ключи никуда не сохраняются.
Отправляется только PROMPT.md и код marshall_x/*.py + policies/* (git ls-files)."""
from __future__ import annotations

import getpass
import json
import os
import pathlib
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

PROVIDERS = {
    "deepseek": ("DEEPSEEK_API_KEY", "https://api.deepseek.com/chat/completions", "deepseek-chat"),
    "grok": ("XAI_API_KEY", "https://api.x.ai/v1/chat/completions", "grok-4"),
    "qwen": ("DASHSCOPE_API_KEY",
             "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions", "qwen-max"),
    "gemini": ("GEMINI_API_KEY",
               "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
               "gemini-2.5-pro"),
}


def build_bundle() -> str:
    files = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "marshall_x/*.py", "policies/*"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    parts = []
    for f in files:
        lines = (REPO / f).read_text(errors="replace").splitlines()
        numbered = "\n".join(f"{i:5d}  {line}" for i, line in enumerate(lines, 1))
        parts.append(f"===== FILE: {f} =====\n{numbered}")
    return "\n\n".join(parts)


def ask(name: str, url: str, model: str, key: str, content: str) -> str:
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": content}]}).encode()
    req = urllib.request.Request(
        url, body, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.load(r)["choices"][0]["message"]["content"]


def main() -> None:
    content = (HERE / "PROMPT.md").read_text() + "\n\n---\nКОД (номера строк слева):\n\n" + build_bundle()
    print(f"Пакет: {len(content):,} знаков")
    keys = {}
    for name, (env, _, _) in PROVIDERS.items():
        keys[name] = os.environ.get(env) or getpass.getpass(f"{name} ключ ({env}), Enter = пропуск: ").strip()
    out = HERE / "answers"
    out.mkdir(exist_ok=True)

    def run(name: str) -> str:
        _, url, model = PROVIDERS[name]
        if not keys[name]:
            return f"{name}: пропуск (нет ключа)"
        try:
            text = ask(name, url, model, keys[name], content)
            (out / f"{name}.md").write_text(text)
            return f"{name}: готово, {len(text):,} знаков → {out / (name + '.md')}"
        except Exception as e:  # noqa: BLE001 — report per-provider failure, keep others
            return f"{name}: ошибка {e}"

    with ThreadPoolExecutor(4) as pool:
        for line in pool.map(run, PROVIDERS):
            print(line)


if __name__ == "__main__":
    main()
