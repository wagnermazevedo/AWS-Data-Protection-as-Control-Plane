"""DP.9: cria (ou atualiza) a SCP de criptografia e anexa a UMA OU escolhida.

Só funciona na conta de gerenciamento da organização. A OU vem de params.target_name
(padrão do mapa: SCP-Lab, a OU do ep3). Anexar na raiz exige params.allow_root: true,
porque a SCP vale para todas as contas membro de uma vez.

A SCP leva a tag ManagedBy=aws-data-protection-control-plane: o 99 --destroy só apaga
a que tiver essa tag. Rodar duas vezes dá o mesmo resultado.
"""

import json
from typing import Any, Dict, Optional

from botocore.exceptions import ClientError

from lib import policies
from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, _paginate_all, find_scp

MAX_DEPTH = 4


def find_target(org, name: str, allow_root: bool) -> Optional[Dict[str, str]]:
    root = org.list_roots()["Roots"][0]
    if name.lower() in ("root", root["Id"].lower()):
        return {"Id": root["Id"], "Name": "Root"} if allow_root else None
    level = [root["Id"]]
    for _ in range(MAX_DEPTH):
        nxt = []
        for parent in level:
            for ou in _paginate_all(org, "list_organizational_units_for_parent", "OrganizationalUnits", ParentId=parent):
                if ou["Name"] == name or ou["Id"] == name:
                    return {"Id": ou["Id"], "Name": ou["Name"]}
                nxt.append(ou["Id"])
        level = nxt
    return None


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    org = clients["organizations"]
    target_name = params.get("target_name")
    if not target_name:
        return {"ok": False, "changes": [], "message": "REFUSED: defina params.target_name (a OU que recebe a SCP) em config/controls/DP.9.yaml"}
    try:
        target = find_target(org, target_name, bool(params.get("allow_root")))
    except ClientError as err:
        return {"ok": False, "changes": [], "message": f"REFUSED: não consegui ler a organização ({err.response['Error']['Code']}); rode na conta de gerenciamento"}
    if not target:
        return {"ok": False, "changes": [],
                "message": f"REFUSED: alvo {target_name!r} não encontrado (ou é a raiz sem allow_root: true)"}

    content = json.dumps(policies.scp_document(), separators=(",", ":"))
    existing = find_scp(org)
    changes = []
    if not existing:
        changes.append({"api": "organizations:CreatePolicy", "Name": policies.SCP_NAME, "Type": "SERVICE_CONTROL_POLICY"})
        policy_id = "<nova>"
    else:
        policy_id = existing["Id"]
        current = org.describe_policy(PolicyId=policy_id)["Policy"]["Content"]
        if policies.parse(current) != policies.scp_document():
            changes.append({"api": "organizations:UpdatePolicy", "PolicyId": policy_id})
    attached = {t["TargetId"] for t in _paginate_all(org, "list_targets_for_policy", "Targets", PolicyId=policy_id)} if existing else set()
    if target["Id"] not in attached:
        changes.append({"api": "organizations:AttachPolicy", "TargetId": target["Id"], "TargetName": target["Name"]})
    if not changes:
        return {"ok": True, "changes": [], "message": f"NOOP: {policies.SCP_NAME} já anexada a {target['Name']}"}
    if dry_run:
        return {"ok": True, "changes": changes,
                "message": f"DRY-RUN: {len(changes)} mudança(s): {', '.join(c['api'].split(':')[1] for c in changes)} ({policies.SCP_NAME} -> {target['Name']})"}

    for change in changes:
        api = change["api"].split(":")[1]
        if api == "CreatePolicy":
            policy_id = org.create_policy(
                Content=content, Name=policies.SCP_NAME, Type="SERVICE_CONTROL_POLICY",
                Description="Criptografia obrigatória: EBS, RDS e TLS (AWS Data Protection as Control Plane, DP.9)",
                Tags=[{"Key": MANAGED_TAG_KEY, "Value": MANAGED_TAG_VALUE}])["Policy"]["PolicySummary"]["Id"]
        elif api == "UpdatePolicy":
            org.update_policy(PolicyId=policy_id, Content=content)
        elif api == "AttachPolicy":
            org.attach_policy(PolicyId=policy_id, TargetId=target["Id"])
    return {"ok": True, "changes": changes,
            "message": f"OK: {policies.SCP_NAME} aplicada na OU {target['Name']} ({len(changes)} mudança(s))"}
