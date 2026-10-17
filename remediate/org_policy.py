"""DP.9 e DP.18: cria (ou atualiza) uma política da organização (SCP ou RCP) e anexa a UMA OU escolhida.

Só funciona na conta de gerenciamento. A OU vem de params.target_name (padrão do mapa: SCP-Lab, a OU do ep3).
Anexar na raiz exige params.allow_root: true, porque a política vale para todas as contas membro de uma vez.
Para a RCP, o remediate também habilita o tipo de política na raiz, se ainda não estiver habilitado.

A política leva a tag ManagedBy=aws-data-protection-control-plane: o 99 --destroy só apaga as que tiverem essa tag.
Rodar duas vezes dá o mesmo resultado.
"""

import json
from typing import Any, Dict, Optional

from botocore.exceptions import ClientError

from lib import policies
from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, _paginate_all, find_org_policy, org_id_of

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


def policy_type_enabled(root: Dict[str, Any], policy_type: str) -> bool:
    return any(t.get("Type") == policy_type and t.get("Status") == "ENABLED" for t in root.get("PolicyTypes", []) or [])


def run(spec: Dict[str, Any], clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    org = clients["organizations"]
    label, name = spec["label"], spec["name"]
    target_name = params.get("target_name")
    if not target_name:
        return {"ok": False, "changes": [], "message": "REFUSED: defina params.target_name (a OU que recebe a política) no arquivo do controle em config/controls/"}
    try:
        root = org.list_roots()["Roots"][0]
        target = find_target(org, target_name, bool(params.get("allow_root")))
        org_id = org_id_of(org) if spec["needs_org_id"] else ""
    except ClientError as err:
        return {"ok": False, "changes": [], "message": f"REFUSED: não consegui ler a organização ({err.response['Error']['Code']}); rode na conta de gerenciamento"}
    if not target:
        return {"ok": False, "changes": [],
                "message": f"REFUSED: alvo {target_name!r} não encontrado (ou é a raiz sem allow_root: true)"}

    document = spec["build"](org_id)
    content = json.dumps(document, separators=(",", ":"))
    changes = []
    if not policy_type_enabled(root, spec["type"]):
        changes.append({"api": "organizations:EnablePolicyType", "RootId": root["Id"], "PolicyType": spec["type"]})
    existing = find_org_policy(org, spec)
    if not existing:
        changes.append({"api": "organizations:CreatePolicy", "Name": name, "Type": spec["type"]})
        policy_id = "<nova>"
    else:
        policy_id = existing["Id"]
        if policies.parse(org.describe_policy(PolicyId=policy_id)["Policy"]["Content"]) != document:
            changes.append({"api": "organizations:UpdatePolicy", "PolicyId": policy_id})
    attached = {t["TargetId"] for t in _paginate_all(org, "list_targets_for_policy", "Targets", PolicyId=policy_id)} if existing else set()
    if target["Id"] not in attached:
        changes.append({"api": "organizations:AttachPolicy", "TargetId": target["Id"], "TargetName": target["Name"]})
    if not changes:
        return {"ok": True, "changes": [], "message": f"NOOP: {name} já anexada a {target['Name']}"}
    if dry_run:
        return {"ok": True, "changes": changes,
                "message": f"DRY-RUN: {len(changes)} mudança(s): {', '.join(c['api'].split(':')[1] for c in changes)} ({name} -> {target['Name']})"}

    for change in changes:
        api = change["api"].split(":")[1]
        if api == "EnablePolicyType":
            org.enable_policy_type(RootId=root["Id"], PolicyType=spec["type"])
        elif api == "CreatePolicy":
            policy_id = org.create_policy(
                Content=content, Name=name, Type=spec["type"], Description=spec["description"],
                Tags=[{"Key": MANAGED_TAG_KEY, "Value": MANAGED_TAG_VALUE}])["Policy"]["PolicySummary"]["Id"]
        elif api == "UpdatePolicy":
            org.update_policy(PolicyId=policy_id, Content=content)
        elif api == "AttachPolicy":
            org.attach_policy(PolicyId=policy_id, TargetId=target["Id"])
    return {"ok": True, "changes": changes, "message": f"OK: {label} {name} aplicada na OU {target['Name']} ({len(changes)} mudança(s))"}
