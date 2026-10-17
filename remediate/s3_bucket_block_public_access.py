"""DP.17: liga as quatro opções do S3 Block Public Access no bucket.

Atenção: bucket que serve site estático ou conteúdo público de propósito deixa de funcionar.
Esse caso é uma exceção documentada (tag dp-exception + dono), e o plan não o corrige.
"""

from typing import Any, Dict

from scanner.checks import PAB_FLAGS


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    bucket = res["locator"]
    change = {"api": "s3:PutPublicAccessBlock", "Bucket": bucket}
    if dry_run:
        return {"ok": True, "changes": [change], "message": f"DRY-RUN: ligaria o Block Public Access no bucket {bucket}"}
    clients["s3"].put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={f: True for f in PAB_FLAGS})
    return {"ok": True, "changes": [change], "message": f"OK: Block Public Access ligado no bucket {bucket}"}
