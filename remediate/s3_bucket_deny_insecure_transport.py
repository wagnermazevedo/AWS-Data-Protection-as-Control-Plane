"""DP.2: junta o statement DenyInsecureTransport à bucket policy.

A policy existente é lida ao vivo e NUNCA perde statements: o nosso entra pelo
Sid (se já existir um com o mesmo Sid, ele é trocado pelo nosso). Rodar duas
vezes dá a mesma policy.
"""

from typing import Any, Dict

from lib import policies
from scanner.checks import bucket_policy


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    bucket = res["locator"]
    current = bucket_policy(clients["s3"], bucket)
    kept = [s for s in policies.statements(current) if s.get("Sid") != policies.TLS_SID]
    merged = policies.merge_statement(current, policies.tls_statement(bucket, ctx.get("partition", "aws")))
    body = policies.compact(merged)
    if len(body.encode("utf-8")) > policies.BUCKET_POLICY_MAX:
        return {"ok": False, "changes": [],
                "message": f"REFUSED: a policy de {bucket} passaria do limite de 20 KB do S3; revise manualmente"}

    change = {"api": "s3:PutBucketPolicy", "Bucket": bucket, "Sid": policies.TLS_SID, "keptStatements": len(kept)}
    if dry_run:
        return {"ok": True, "changes": [change],
                "message": f"DRY-RUN: juntaria {policies.TLS_SID} à policy de {bucket} ({len(kept)} statement(s) existente(s) mantido(s))"}
    clients["s3"].put_bucket_policy(Bucket=bucket, Policy=body)
    return {"ok": True, "changes": [change],
            "message": f"OK: {policies.TLS_SID} adicionado à policy de {bucket} ({len(kept)} statement(s) existente(s) mantido(s))"}
