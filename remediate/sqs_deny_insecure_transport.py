"""DP.10: junta o statement DenyInsecureTransport à queue policy.

Igual ao DP.2, para filas: a policy existente é lida ao vivo, nada é perdido e rodar
duas vezes dá a mesma policy.
"""

from typing import Any, Dict

from lib import policies


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    attrs = clients["sqs"].get_queue_attributes(QueueUrl=res["url"], AttributeNames=["Policy", "QueueArn"]).get("Attributes", {})
    current = policies.parse(attrs.get("Policy"))
    kept = [s for s in policies.statements(current) if s.get("Sid") != policies.TLS_SID]
    body = policies.compact(policies.merge_statement(current, policies.queue_tls_statement(attrs["QueueArn"])))
    change = {"api": "sqs:SetQueueAttributes", "QueueName": res["name"], "Sid": policies.TLS_SID, "keptStatements": len(kept)}
    if dry_run:
        return {"ok": True, "changes": [change],
                "message": f"DRY-RUN: juntaria {policies.TLS_SID} à policy da fila {res['name']} ({len(kept)} statement(s) mantido(s))"}
    clients["sqs"].set_queue_attributes(QueueUrl=res["url"], Attributes={"Policy": body})
    return {"ok": True, "changes": [change],
            "message": f"OK: {policies.TLS_SID} adicionado à policy da fila {res['name']} ({len(kept)} statement(s) mantido(s))"}
