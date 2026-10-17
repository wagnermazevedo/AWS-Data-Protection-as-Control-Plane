#!/usr/bin/env python3
"""[03] ESTIMATIVA DE CUSTO DO MACIE: quanto custaria descobrir PII nos buckets. Somente leitura.

Lê a lista de buckets e, no CloudWatch, o tamanho e a quantidade de objetos de cada um (métricas
diárias do S3, de graça). Não lê nenhum objeto e não liga o Macie. Os preços ficam em
config/macie_pricing.yaml: confira na página da AWS antes de decidir.

  python3 scripts/03_macie_cost_estimate.py --region us-east-1             # só buckets do escopo (dp-lab=true)
  python3 scripts/03_macie_cost_estimate.py --region us-east-1 --all       # todos os buckets da região
  python3 scripts/03_macie_cost_estimate.py --region us-east-1 --all --sample-pct 25

Saída: <output-dir>/<timestamp>/macie_cost_estimate.{json,md}
"""

import argparse
import os
from datetime import datetime, timedelta, timezone

import _bootstrap  # noqa: F401
from botocore.exceptions import ClientError

from lib import API_VERSION, mask
from lib.aws import client, session
from lib.io import DEFAULT_OUTPUTS, load_yaml, new_run_dir, repo_path, utc_timestamp, write_json, write_text
from lib.macie_cost import estimate, top_buckets
from lib.rules import RulesError, load_rules
from lib.scope import LAB_PREFIXES, in_scope, partition
from scanner.inventory import list_buckets

# Classes de armazenamento que o Macie consegue ler (Glacier fica de fora).
READABLE_STORAGE = ("StandardStorage", "StandardIAStorage", "OneZoneIAStorage",
                    "IntelligentTieringFAStorage", "IntelligentTieringIAStorage", "IntelligentTieringAAStorage")


def metric(cw, bucket, name, storage):
    """Último ponto diário da métrica (ela só existe para buckets com mais de um dia de vida)."""
    now = datetime.now(timezone.utc)
    points = cw.get_metric_statistics(
        Namespace="AWS/S3", MetricName=name, StartTime=now - timedelta(days=3), EndTime=now, Period=86400, Statistics=["Average"],
        Dimensions=[{"Name": "BucketName", "Value": bucket}, {"Name": "StorageType", "Value": storage}]).get("Datapoints", [])
    return max(points, key=lambda p: p["Timestamp"])["Average"] if points else 0


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)
    parser = argparse.ArgumentParser(description="Estimativa de custo do Macie (somente leitura)")
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--rules", default=repo_path("config", "protection_map.yaml"))
    parser.add_argument("--pricing", default=repo_path("config", "macie_pricing.yaml"), help="Padrão: config/macie_pricing.yaml")
    parser.add_argument("--all", action="store_true", help="Todos os buckets da região, não só os do escopo do mapa")
    parser.add_argument("--sample-pct", type=float, default=10.0, help="Hipótese de % do volume analisado na descoberta automática (padrão 10)")
    parser.add_argument("--output-dir", default=DEFAULT_OUTPUTS)
    args = parser.parse_args()

    try:
        targets = load_rules(args.rules)["targets"]
    except (RulesError, FileNotFoundError) as err:
        raise SystemExit(f"[ERRO] Mapa de proteção inválido: {err}")
    pricing = load_yaml(args.pricing)

    sess = session(args.profile, args.region)
    s3, cw = client(sess, "s3"), client(sess, "cloudwatch")
    ctx = {"region": args.region, "partition": partition(args.region)}
    every = list_buckets({"s3": s3}, ctx["region"])
    chosen = every if args.all else [b for b in every if in_scope(b["tags"], targets)]

    buckets = []
    try:
        for b in chosen:
            size = sum(metric(cw, b["name"], "BucketSizeBytes", st) for st in READABLE_STORAGE)
            buckets.append({"name": b["name"], "bytes": size, "objects": metric(cw, b["name"], "NumberOfObjects", "AllStorageTypes")})
    except ClientError as err:
        raise SystemExit(f"[ERRO] Sem acesso às métricas do CloudWatch ({err.response['Error']['Code']}): preciso de cloudwatch:GetMetricStatistics")
    mask.learn([b["name"] for b in buckets], "bucket")

    result = estimate(buckets, pricing, args.sample_pct)
    result["pricing"] = {k: pricing[k] for k in ("region", "checked_at", "bucket_per_month", "objects_per_100k_per_month", "gb_inspected")}
    result["scope"] = "todos os buckets da região" if args.all else "buckets do escopo do mapa"
    result["biggest"] = [{"name": b["name"], "GB": round(b["bytes"] / 1024 ** 3, 3), "objects": int(b["objects"])} for b in top_buckets(buckets)]

    timestamp = utc_timestamp()
    out_dir = new_run_dir(args.output_dir, timestamp)
    write_json(os.path.join(out_dir, "macie_cost_estimate.json"),
               {"apiVersion": API_VERSION, "kind": "MacieCostEstimate", "metadata": {"generatedAt": timestamp, "region": args.region}, "spec": result})

    sc = result["scenarios"]
    lines = [
        f"# Estimativa de custo do Macie · {timestamp}", "",
        f"Região `{args.region}` · {result['scope']}: **{result['buckets']} bucket(s)**, {result['objects']} objetos, **{result['totalGB']} GB**.", "",
        "| Cenário | Custo (US$) | O que é |", "|---|---|---|",
        f"| Só monitoramento | {sc['monitoring_only']['perMonth']}/mês | {sc['monitoring_only']['what']} |",
        f"| Um job em tudo | {sc['one_targeted_job']['once']} (uma vez) + {sc['one_targeted_job']['perMonthMonitoring']}/mês | {sc['one_targeted_job']['what']} |",
        f"| Descoberta automática | {sc['automated_discovery']['perMonth']}/mês | {sc['automated_discovery']['what']} |", "",
        f"Preços de {pricing['checked_at']} ({pricing['region']}). Ordem de grandeza: confira em https://aws.amazon.com/macie/pricing/ antes de decidir.",
    ]
    if result["trial"]["coversOneJob"]:
        lines.append(f"Os primeiros {pricing['trial_days']} dias são grátis (até {pricing['trial_inspected_gb']} GB inspecionados), "
                     "mas jobs direcionados não entram no teste grátis.")
    write_text(os.path.join(out_dir, "macie_cost_estimate.md"), "\n".join(lines) + "\n")

    print(f"[OK] Estimativa do Macie: {out_dir}/macie_cost_estimate.md")
    print(f" Escopo: {result['scope']} · {result['buckets']} bucket(s) · {result['objects']} objetos · {result['totalGB']} GB")
    print(f" - Só monitoramento     : US$ {sc['monitoring_only']['perMonth']}/mês (não acha PII)")
    print(f" - Um job em tudo       : US$ {sc['one_targeted_job']['once']} uma vez + US$ {sc['one_targeted_job']['perMonthMonitoring']}/mês")
    print(f" - Descoberta automática: US$ {sc['automated_discovery']['perMonth']}/mês (hipótese de {args.sample_pct:g}% do volume)")
    for b in result["biggest"]:
        print(f"   maior: {b['name']:<34} {b['GB']} GB · {b['objects']} objetos")
    print(" Ordem de grandeza, com preços de config/macie_pricing.yaml. Nada foi ligado e nenhum objeto foi lido.")


if __name__ == "__main__":
    main()
