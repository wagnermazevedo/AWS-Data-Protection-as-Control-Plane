"""DP.7: liga a criptografia em repouso de uma fila SQS.

Sem parâmetro, usa SSE-SQS (SqsManagedSseEnabled), sem custo de KMS. Com
params.kms_key (por exemplo alias/dp-control-plane), usa SSE-KMS com essa chave;
nesse caso, quem envia e quem lê a fila precisa de kms:GenerateDataKey e kms:Decrypt.
"""

from typing import Any, Dict


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    kms_key = params.get("kms_key")
    attrs = {"KmsMasterKeyId": kms_key} if kms_key else {"SqsManagedSseEnabled": "true"}
    how = f"SSE-KMS com {kms_key}" if kms_key else "SSE-SQS"
    change = {"api": "sqs:SetQueueAttributes", "QueueName": res["name"], "Attributes": attrs}
    if dry_run:
        return {"ok": True, "message": f"DRY-RUN: ligaria {how} na fila {res['name']}", "changes": [change]}
    clients["sqs"].set_queue_attributes(QueueUrl=res["url"], Attributes=attrs)
    return {"ok": True, "message": f"OK: {how} ligado na fila {res['name']}", "changes": [change]}
