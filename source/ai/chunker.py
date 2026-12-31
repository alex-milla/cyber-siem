"""Troceado de contexto por presupuesto de tokens para los agentes IA.

Garantiza que ninguna llamada supere la ventana del modelo: calcula el hueco
disponible (ventana - system - salida reservada - margen), empaqueta elementos
en trozos que caben y ofrece troceado recursivo de texto. Si la ventana no se
conoce (0) usa un valor conservador configurable (`AI_DEFAULT_WINDOW`, 8192).
"""
from __future__ import annotations

import json
import os
from typing import Any, Callable, Iterable, TypeVar

from ai.transport import estimate_tokens

T = TypeVar("T")
DEFAULT_LOCAL_WINDOW = 8192


def effective_window(window: int | None) -> int:
    """Ventana efectiva para presupuestar: la detectada o un valor conservador."""
    try:
        value = int(window or 0)
    except (TypeError, ValueError):
        value = 0
    if value > 0:
        return value
    try:
        fallback = int(os.environ.get("AI_DEFAULT_WINDOW", str(DEFAULT_LOCAL_WINDOW)))
    except ValueError:
        fallback = DEFAULT_LOCAL_WINDOW
    return max(512, fallback)


def input_budget(window: int | None, system: str, max_output_tokens: int = 800) -> int:
    """Tokens disponibles para el mensaje de usuario en una llamada."""
    win = effective_window(window)
    sys_tokens = estimate_tokens(system)
    # Mismo cálculo conservador que window_fit: reserva de salida hasta el 40 %
    # (mínimo 256) y nunca más de max_output_tokens.
    cap_out = max(256, int(win * 0.40))
    out = min(max(1, int(max_output_tokens)), cap_out)
    budget = win - 64 - sys_tokens - out
    if budget < 128:
        raise ValueError(
            f"La ventana del modelo ({win} tokens) es demasiado pequeña para el prompt del agente "
            f"(system≈{sys_tokens}, salida reservada≈{out}). Sube context_tokens o usa otro modelo."
        )
    return int(budget)


def _default_dumps(obj: Any) -> str:
    # Misma serialización que usan los agentes al construir el mensaje de usuario.
    return json.dumps(obj, ensure_ascii=False)


def estimate_obj_tokens(obj: Any) -> int:
    return estimate_tokens(_default_dumps(obj))


def pack_items(
    items: Iterable[T],
    budget_tokens: int,
    *,
    dumps: Callable[[Any], str] | None = None,
) -> list[list[T]]:
    """Empaqueta elementos en trozos cuyo JSON no supere `budget_tokens`.

    Si un elemento individual no cabe, se devuelve solo en su propio trozo para
    que el llamador lo trunque o lo parta (nunca se pierde silenciosamente).
    """
    dump = dumps or _default_dumps
    budget = max(64, int(budget_tokens))
    chunks: list[list[T]] = []
    current: list[T] = []
    for item in items:
        candidate = current + [item]
        if current and estimate_tokens(dump(candidate)) > budget:
            chunks.append(current)
            current = [item]
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def split_text(text: str, budget_tokens: int) -> list[str]:
    """Parte un texto en bloques que caben en `budget_tokens` (por líneas y frases)."""
    raw = str(text or "")
    budget = max(64, int(budget_tokens))
    if estimate_tokens(raw) <= budget:
        return [raw] if raw else []

    def _split_block(block: str, depth: int = 0) -> list[str]:
        if not block:
            return []
        if estimate_tokens(block) <= budget:
            return [block]
        if depth > 12 or len(block) < 16:
            # Último recurso: corte por caracteres proporcional al presupuesto.
            max_chars = max(128, int(budget * 3.0))
            return [block[i:i + max_chars] for i in range(0, len(block), max_chars)]
        # 1) por líneas 2) por frases 3) por mitad de caracteres
        for parts in (
            [line for line in block.splitlines() if line.strip()],
            [p for p in block.replace("\n", " ").split(". ") if p.strip()],
        ):
            if len(parts) > 1:
                out: list[str] = []
                cur = ""
                for part in parts:
                    piece = part if not cur else ("\n" if "\n" in block else ". ") + part
                    if cur and estimate_tokens(cur + piece) > budget:
                        out.extend(_split_block(cur, depth + 1))
                        cur = part
                    else:
                        cur += piece
                if cur:
                    out.extend(_split_block(cur, depth + 1))
                return out
        mid = len(block) // 2
        return _split_block(block[:mid], depth + 1) + _split_block(block[mid:], depth + 1)

    return _split_block(raw)


def split_text_half(text: str, min_chars: int = 800) -> list[str]:
    """Parte un texto en dos mitades por un separador natural (una sola división).

    Devuelve [] si el texto es demasiado corto para dividirlo con sentido.
    """
    raw = str(text or "").strip()
    if len(raw) < max(2, int(min_chars)):
        return []
    mid = len(raw) // 2
    cut = -1
    for sep in ("\n\n", "\n", ". ", " "):
        pos = raw.rfind(sep, 0, mid)
        if pos >= max(1, len(raw) // 4):
            cut = pos + len(sep)
            break
    if cut <= 0 or cut >= len(raw) - 1:
        cut = mid
    left, right = raw[:cut].strip(), raw[cut:].strip()
    if not left or not right:
        return []
    return [left, right]


def pack_text_blocks(blocks: Iterable[str], budget_tokens: int, *, separator: str = "\n\n") -> list[str]:
    """Empaqueta bloques de texto ya troceados en trozos que caben en el presupuesto."""
    budget = max(64, int(budget_tokens))
    chunks: list[str] = []
    current = ""
    for block in blocks:
        for piece in split_text(block, budget):
            if not piece:
                continue
            candidate = piece if not current else current + separator + piece
            if current and estimate_tokens(candidate) > budget:
                chunks.append(current)
                current = piece
            else:
                current = candidate
    if current:
        chunks.append(current)
    return chunks


def chunks_to_json(chunk: list[Any]) -> str:
    return json.dumps(chunk, ensure_ascii=False)
