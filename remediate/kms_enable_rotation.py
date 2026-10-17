"""DP.3: liga a rotação automática de uma chave KMS gerenciada pelo cliente.

Chaves gerenciadas pela AWS nem chegam aqui (o inventário não as lista), e chaves
assimétricas, HMAC ou com material importado ficam NOT_APPLICABLE no verificador.
"""

from typing import Any, Dict


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    meta = res.get("meta") or {}
    if meta.get("KeyManager") != "CUSTOMER":
        return {"ok": False, "message": f"REFUSED: {res['locator']} não é uma chave gerenciada pelo cliente", "changes": []}
    change = {"api": "kms:EnableKeyRotation", "KeyId": res["locator"]}
    if dry_run:
        return {"ok": True, "message": f"DRY-RUN: ligaria a rotação automática da chave {res['locator']}", "changes": [change]}
    clients["kms"].enable_key_rotation(KeyId=res["locator"])
    return {"ok": True, "message": f"OK: rotação automática ligada na chave {res['locator']}", "changes": [change]}
