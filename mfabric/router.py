"""Presence, battery, VRAM, and load-aware OpenAI mesh router."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .runtimes import ServedModel


@dataclass(frozen=True)
class PeerNodeSnapshot:
    peer_id: str
    peer_label: str
    is_local: bool
    healthy: bool
    revoked: bool
    host: str
    port: int
    cert_sha256: str
    peer_sign_public_b64: str
    models: tuple[ServedModel, ...]
    telemetry: dict[str, Any]
    active_requests: int = 0
    ewma_tok_per_s: float = 0.0


@dataclass(frozen=True)
class RouteCandidate:
    node: PeerNodeSnapshot
    model: ServedModel
    route_mode: str        # "auto" | "fast" | "pinned" | "explicit_model"
    pinned: bool
    score: float
    reasons: tuple[str, ...]

    def public(self) -> dict[str, Any]:
        return {
            "peer_id": self.node.peer_id,
            "peer_label": self.node.peer_label,
            "is_local": self.node.is_local,
            "model_id": self.model.id,
            "backend": self.model.backend,
            "route_mode": self.route_mode,
            "pinned": self.pinned,
            "score": round(self.score, 2),
            "reasons": list(self.reasons),
        }


def parse_model_selector(selector: str) -> tuple[str | None, str, str]:
    """Parse `@peer/model`, `auto`, `fast`, or `<model_id>`.

    Returns `(pinned_peer_id_or_None, target_model, route_mode)`.
    """
    raw = str(selector or "").strip()
    if not raw or raw in {"auto", "mfabric"}:
        return None, "auto", "auto"
    if raw == "fast":
        return None, "fast", "fast"
    if raw.startswith("@") and "/" in raw:
        peer_part, model_part = raw[1:].split("/", 1)
        peer_clean = peer_part.strip()
        model_clean = model_part.strip() or "auto"
        if peer_clean:
            return peer_clean, model_clean, "pinned"
    return None, raw, "explicit_model"


def score_candidate(
    node: PeerNodeSnapshot,
    model: ServedModel,
    *,
    route_mode: str,
    pinned: bool,
) -> tuple[bool, float, tuple[str, ...]]:
    """Compute eligibility and deterministic routing score for `(node, model)`."""
    if node.revoked or not node.healthy:
        return False, -1e9, ("node_unavailable",)
    telem = node.telemetry or {}
    if telem.get("allow_compute") is False:
        return False, -1e9, ("compute_paused_by_owner",)

    on_battery = bool(telem.get("on_battery"))
    batt_pct = telem.get("battery_percent")
    if not pinned and on_battery and isinstance(batt_pct, (int, float)) and batt_pct < 20:
        return False, -1e9, ("battery_critical_below_20pct",)

    score = 100.0
    reasons: list[str] = ["healthy"]

    if model.loaded_in_vram:
        score += 35.0
        reasons.append("warm_in_vram(+35)")

    vram_mb = float(telem.get("vram_total_mb") or 0)
    if vram_mb > 0:
        vram_bonus = min(30.0, vram_mb / 1024.0)
        score += vram_bonus
        reasons.append(f"vram({vram_bonus:+.1f})")

    tok_s = float(node.ewma_tok_per_s or 0.0)
    if tok_s > 0:
        speed_weight = 0.5 if route_mode == "fast" else 0.25
        speed_bonus = min(40.0 if route_mode == "fast" else 25.0, tok_s * speed_weight)
        score += speed_bonus
        reasons.append(f"speed_{tok_s:.1f}tps({speed_bonus:+.1f})")

    if on_battery:
        score -= 55.0
        reasons.append("on_battery(-55)")

    state = str(telem.get("state") or "idle")
    gpu_util = telem.get("gpu_util_percent")
    if state == "foreground" and isinstance(gpu_util, (int, float)) and gpu_util >= 70:
        score -= 45.0
        reasons.append(f"foreground_heavy_gpu_{int(gpu_util)}pct(-45)")
    elif state == "foreground":
        score -= 12.0
        reasons.append("foreground_active(-12)")

    if node.active_requests > 0:
        load_pen = 18.0 * int(node.active_requests)
        score -= load_pen
        reasons.append(f"in_flight_{node.active_requests}({-load_pen:+.1f})")

    return True, score, tuple(reasons)


def select_routes(
    nodes: list[PeerNodeSnapshot],
    requested_model: str,
) -> list[RouteCandidate]:
    """Return ordered eligible `RouteCandidate`s (best score first)."""
    pinned_peer, target_model, route_mode = parse_model_selector(requested_model)
    candidates: list[RouteCandidate] = []

    for node in nodes:
        if pinned_peer is not None and node.peer_id != pinned_peer and node.peer_label != pinned_peer:
            continue
        for model in node.models:
            if target_model not in {"auto", "fast"}:
                if model.id != target_model and model.id.lower() != target_model.lower():
                    continue
            ok, score, reasons = score_candidate(
                node,
                model,
                route_mode=route_mode,
                pinned=(pinned_peer is not None),
            )
            if ok:
                candidates.append(
                    RouteCandidate(
                        node=node,
                        model=model,
                        route_mode=route_mode,
                        pinned=(pinned_peer is not None),
                        score=score,
                        reasons=reasons,
                    )
                )

    candidates.sort(key=lambda c: (-c.score, c.node.active_requests, not c.node.is_local, c.node.peer_id, c.model.id))
    return candidates
