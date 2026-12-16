"""LLM 统一适配器 (DESIGN.md §5.1) —— OpenAI 兼容协议.

- 全部槽共用一个客户端实现; 模型绑定来自 configs/models.yaml;
- 切换 = 改 yaml 的 profile/slot, 零代码改动;
- 无 key / 无网 / 超时 -> LLMUnavailable, 槽自行降级为规则版 (不阻塞分析);
- 试验版约束: 输出强制 confidence <= trial_max_confidence (0.6), 推测性
  结论加「推测_」前缀 (由槽实现, 适配器只透传约束).
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "configs" / "models.yaml"


class LLMUnavailable(RuntimeError):
    """LLM 槽不可用 (无 key/无网/超时) —— 调用方应降级为规则版."""


def _load_config(path: Path = CONFIG_PATH) -> dict:
    """极简 YAML 子集解析; fresh clone 缺 models.yaml 时回退到 .example.

    configs/models.yaml 含可能的密钥, 被 .gitignore 忽略, 仓库只带 .example.
    没有回退时 LLMAdapter 构造即 FileNotFoundError, /api/ask 在 clone 后会失败.
    """
    if not path.exists() and path.name == "models.yaml":
        example = path.with_name("models.yaml.example")
        if example.exists():
            path = example
    if not path.exists():
        return {}
    try:
        import yaml  # type: ignore
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except ImportError:
        pass

    cfg: dict = {}
    stack: list[tuple[int, dict]] = [(-1, cfg)]
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        key, _, val = line.strip().partition(":")
        val = val.strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if val == "":
            d: dict = {}
            parent[key] = d
            stack.append((indent, d))
        else:
            if val in ("true", "false"):
                parent[key] = val == "true"
            elif val.startswith('"') and val.endswith('"'):
                parent[key] = val[1:-1]
            else:
                try:
                    parent[key] = float(val) if "." in val else int(val)
                except ValueError:
                    parent[key] = val
    return cfg


class LLMAdapter:
    def __init__(self, slot: str, config_path: str | Path | None = None):
        cfg = _load_config(Path(config_path) if config_path else CONFIG_PATH)
        slot_cfg = (cfg.get("slots") or {}).get(slot) or {}
        self.slot = slot
        self.enabled = bool(slot_cfg.get("enabled", True))
        self.temperature = float(slot_cfg.get("temperature", 0.2))
        self.max_tokens = int(slot_cfg.get("max_tokens", 700))
        self.trial_max_confidence = float(cfg.get("trial_max_confidence", 0.6))
        self.speculative_prefix = str(cfg.get("trial_speculative_prefix", "推测_"))
        self.profile = str(cfg.get("profile", "trial"))
        provider_chain = [slot_cfg.get("provider"), slot_cfg.get("fallback")]
        self.providers = []
        for p in provider_chain:
            pcfg = (cfg.get("providers") or {}).get(p)
            if pcfg:
                key = os.environ.get(pcfg.get("api_key_env") or "", "")
                self.providers.append({
                    "name": p,
                    "base_url": pcfg["base_url"].rstrip("/"),
                    "model": pcfg["model"],
                    "api_key": key or None,
                })

    @property
    def configured(self) -> bool:
        return self.enabled and any(p["api_key"] or "127.0.0.1" in p["base_url"]
                                    for p in self.providers)

    def chat(self, messages: list[dict], timeout: int = 45) -> dict:
        """调 OpenAI 兼容 chat/completions, 带 provider 回退链.
        返回 {"content", "provider", "model", "latency_ms", "usage"}."""
        if not self.enabled:
            raise LLMUnavailable(f"槽 {self.slot} 已禁用")
        last_err = None
        for p in self.providers:
            if not p["api_key"] and "127.0.0.1" not in p["base_url"]:
                continue    # 云端 provider 无 key -> 跳过
            body = json.dumps({
                "model": p["model"],
                "messages": messages,
                "temperature": self.temperature,
                "max_tokens": self.max_tokens,
            }).encode("utf-8")
            req = urllib.request.Request(
                f"{p['base_url']}/chat/completions", data=body,
                headers={"Content-Type": "application/json",
                         "Authorization": f"Bearer {p['api_key'] or 'ollama'}"})
            t0 = time.time()
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                return {
                    "content": (data.get("choices") or [{}])[0].get("message", {}).get("content", ""),
                    "provider": p["name"],
                    "model": p["model"],
                    "latency_ms": int((time.time() - t0) * 1000),
                    "usage": data.get("usage"),
                }
            except (urllib.error.URLError, TimeoutError, OSError, KeyError, json.JSONDecodeError) as e:
                last_err = e
                continue
        raise LLMUnavailable(f"槽 {self.slot} 全部 provider 不可用: {last_err}")
