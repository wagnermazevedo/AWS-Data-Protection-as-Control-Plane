"""Estimativa do custo do Amazon Macie a partir de tamanho e quantidade de objetos dos buckets.

Sem chamar a AWS: recebe os números e o arquivo de preços (config/macie_pricing.yaml).
É uma ORDEM DE GRANDEZA. O Macie só lê buckets que você escolher, e a descoberta automática
analisa uma amostra, não tudo; por isso o percentual da amostra é um parâmetro.
"""

from typing import Any, Dict, List

GB = 1024 ** 3


def estimate(buckets: List[Dict[str, Any]], pricing: Dict[str, Any], sample_pct: float = 10.0) -> Dict[str, Any]:
    """buckets: [{"name", "bytes", "objects"}]. Devolve os três cenários, em US$."""
    n = len(buckets)
    objects = sum(b.get("objects") or 0 for b in buckets)
    total_gb = sum(b.get("bytes") or 0 for b in buckets) / GB

    monitoring = n * pricing["bucket_per_month"] + objects / 100_000 * pricing["objects_per_100k_per_month"]
    one_job = total_gb * pricing["gb_inspected"]
    sample_gb = total_gb * sample_pct / 100
    automated = monitoring + max(sample_gb - pricing.get("automated_free_gb", 0), 0) * pricing["gb_inspected"]

    return {
        "buckets": n,
        "objects": objects,
        "totalGB": round(total_gb, 2),
        "samplePct": sample_pct,
        "scenarios": {
            "monitoring_only": {"perMonth": round(monitoring, 2),
                                "what": "Só inventário e avaliação dos buckets. Não lê nenhum objeto, então não acha PII."},
            "one_targeted_job": {"once": round(one_job, 2), "perMonthMonitoring": round(monitoring, 2),
                                 "what": "Um job que lê TODOS os objetos uma vez (US$ por GB). Acha PII; o custo é único, mais o monitoramento."},
            "automated_discovery": {"perMonth": round(automated, 2),
                                    "what": f"Descoberta automática contínua, hipótese de {sample_pct:g}% do volume analisado por mês."},
        },
        "trial": {"days": pricing.get("trial_days"), "inspectedGB": pricing.get("trial_inspected_gb"),
                  "coversOneJob": total_gb <= (pricing.get("trial_inspected_gb") or 0)},
    }


def top_buckets(buckets: List[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    return sorted(buckets, key=lambda b: b.get("bytes") or 0, reverse=True)[:limit]
