"""Cliente OpenAI-compatible único para todos los proveedores IA.

Cubre Unsloth Studio, llama-server (Orin) y APIs públicas (Mistral, etc.):
POST {base_url}/chat/completions con mensajes system+user y, si el proveedor
lo admite, `response_format={"type": "json_object"}`.
"""
from __future__ import annotations

import logging
import os
from typing import Any

import httpx

logger = logging.getLogger("siem.ai")

DEFAULT_TIMEOUT = 300.0


class ProviderError(RuntimeError):
    """Error de comunicación o de formato con un proveedor IA."""


class AiProvider:
    def __init__(self, name: str, cfg: dict[str, Any], *, http_client: Any = None) -> None:
        self.name = name
        self.base_url = str(cfg.get("base_url") or "").rstrip("/")
        if not self.base_url:
            raise ValueError(f"proveedor {name}: falta base_url")
        self.api_key_env = str(cfg.get("api_key_env") or "")
        raw_key = os.environ.get(self.api_key_env, "") if self.api_key_env else ""
        self.api_key = "" if raw_key.strip() == "change_me" else raw_key.strip()
        self.privacy = str(cfg.get("privacy") or "local")
        self.redact = bool(cfg.get("redact", self.privacy == "public"))
        self.timeout = float(cfg.get("timeout") or DEFAULT_TIMEOUT)
        self.http = http_client  # inyectable en tests (httpx.Client con MockTransport)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": "siem-lxc-ai"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _post(self, body: dict[str, Any]) -> Any:
        url = f"{self.base_url}/chat/completions"
        if self.http is not None:
            return self.http.post(url, json=body, headers=self._headers(), timeout=self.timeout)
        return httpx.post(url, json=body, headers=self._headers(), timeout=self.timeout)

    def chat(
        self,
        system: str,
        user: str,
        model: str,
        temperature: float,
        json_mode: bool = True,
    ) -> str:
        """Envía la conversación y devuelve el texto del primer choice."""
        body: dict[str, Any] = {
            "model": model,
            "temperature": float(temperature),
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        try:
            resp = self._post(body)
            # Algunos servidores locales (llama-server antiguos) no soportan response_format
            if resp.status_code == 400 and json_mode:
                logger.info("proveedor %s rechazó response_format; reintentando sin él", self.name)
                retry = dict(body)
                retry.pop("response_format", None)
                resp = self._post(retry)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise ProviderError(f"HTTP {exc.response.status_code} de {self.name}") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"error de red con {self.name}: {type(exc).__name__}") from exc
        except ValueError as exc:
            raise ProviderError(f"respuesta no JSON de {self.name}") from exc
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"respuesta inesperada de {self.name}: sin choices[0].message.content") from exc
        if not isinstance(content, str) or not content.strip():
            raise ProviderError(f"respuesta vacía de {self.name}")
        return content
