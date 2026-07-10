"""Explicabilité des modèles (feature importance + contributions locales)."""
from __future__ import annotations

from typing import Any

import numpy as np

from core.model_store import try_load, load_meta


def explain_vector(
    model_name: str,
    feature_names: list[str],
    vector: list[float],
    top_k: int = 8,
) -> dict[str, Any]:
    """
    Importance globale du modèle RF + contribution locale approx
    (valeur feature × importance).
    """
    model = try_load(model_name)
    meta = load_meta(model_name)
    if model is None:
        return {
            "available": False,
            "message": f"Modèle {model_name} absent",
            "top_features": [],
        }

    importances = None
    if hasattr(model, "feature_importances_"):
        importances = np.array(model.feature_importances_, dtype=float)
    elif hasattr(model, "estimators_") and model.estimators_:
        # IsolationForest: use mean feature importances if available
        try:
            importances = np.mean(
                [getattr(e, "feature_importances_", np.zeros(len(feature_names))) for e in model.estimators_],
                axis=0,
            )
        except Exception:
            importances = None

    if importances is None or len(importances) != len(feature_names):
        # fallback: magnitude of values
        vec = np.array(vector, dtype=float)
        order = np.argsort(-np.abs(vec))[:top_k]
        tops = [
            {
                "feature": feature_names[i],
                "value": float(vec[i]),
                "importance": abs(float(vec[i])),
                "contribution": float(vec[i]),
            }
            for i in order
        ]
        return {
            "available": True,
            "method": "value_magnitude",
            "top_features": tops,
            "meta": meta,
        }

    vec = np.array(vector, dtype=float)
    # normalize values for contribution sense
    contrib = importances * np.abs(vec)
    # if all zero
    if contrib.sum() == 0:
        contrib = importances.copy()
    order = np.argsort(-contrib)[:top_k]
    tops = []
    for i in order:
        tops.append(
            {
                "feature": feature_names[int(i)],
                "value": float(vec[i]) if i < len(vec) else 0.0,
                "importance": float(importances[i]),
                "contribution": float(contrib[i]),
            }
        )
    return {
        "available": True,
        "method": "rf_importance_x_value",
        "top_features": tops,
        "meta": meta,
        "summary": ", ".join(
            f"{t['feature']}={t['value']:.3g} (imp {t['importance']:.3f})"
            for t in tops[:5]
        ),
    }
