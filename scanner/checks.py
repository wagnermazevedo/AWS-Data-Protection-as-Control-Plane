"""Avaliação dos controles de proteção de dados (DP.1 a DP.18).

Cada verificador recebe (clients, resource, ctx) e devolve (status, verified_state).
Os mesmos verificadores são usados pelo scan e pelo remediate, que confere o
estado ao vivo antes e depois de cada mudança.

Controle novo? Escreva o verificador aqui e registre em CHECKS com o tipo de
recurso (bucket, key, secret, queue, volume, db, cert, iampolicy ou account).
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from botocore.exceptions import ClientError

from lib import policies
from lib.scope import exception_of, in_scope
from scanner.inventory import KINDS

PASS, FAIL, ERROR, NOT_APPLICABLE = "PASS", "FAIL", "ERROR", "NOT_APPLICABLE"

# Tudo que o próprio módulo cria (hoje, só a chave alias/dp-control-plane do DP.1) leva esta tag.
# O remediate só reaproveita, e o 99 --destroy só agenda a exclusão, do que tiver essa tag.
MANAGED_TAG_KEY = "ManagedBy"
MANAGED_TAG_VALUE = "aws-data-protection-control-plane"

Result = Tuple[str, Dict[str, Any]]


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _error_detail(err: Exception) -> str:
    if isinstance(err, ClientError):
        return f"{_code(err)}: {err.response['Error'].get('Message')}"
    return str(err)


# ---- S3 ---------------------------------------------------------------------

def bucket_encryption(s3, bucket: str) -> Dict[str, Any]:
    """Criptografia padrão do bucket: algoritmo, chave e Bucket Key."""
    try:
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    except ClientError as err:
        if _code(err) == "ServerSideEncryptionConfigurationNotFoundError":
            return {"sseAlgorithm": None, "kmsKeyId": None, "bucketKeyEnabled": False}
        raise
    rule = rules[0] if rules else {}
    default = rule.get("ApplyServerSideEncryptionByDefault") or {}
    return {
        "sseAlgorithm": default.get("SSEAlgorithm"),
        "kmsKeyId": default.get("KMSMasterKeyID"),
        "bucketKeyEnabled": bool(rule.get("BucketKeyEnabled")),
    }


def check_bucket_kms(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.1: SSE-KMS (ou DSSE-KMS) como padrão, com S3 Bucket Key ligado."""
    state = bucket_encryption(clients["s3"], res["locator"])
    alg = state["sseAlgorithm"]
    if alg == "aws:kms:dsse":
        state["reason"] = "OK"  # DSSE-KMS não usa Bucket Key
        return PASS, state
    if alg == "aws:kms":
        if not state["kmsKeyId"]:
            state["kmsKeyId"] = "aws/s3 (gerenciada pela AWS)"
        state["reason"] = "OK" if state["bucketKeyEnabled"] else "BUCKET_KEY_DISABLED"
        return (PASS if state["bucketKeyEnabled"] else FAIL), state
    state["reason"] = "SSE_S3_ONLY" if alg == "AES256" else "NO_DEFAULT_ENCRYPTION"
    return FAIL, state


def bucket_policy(s3, bucket: str) -> Dict[str, Any]:
    try:
        return policies.parse(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as err:
        if _code(err) == "NoSuchBucketPolicy":
            return {}
        raise


def check_bucket_tls(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.2: a bucket policy nega qualquer requisição sem TLS."""
    doc = bucket_policy(clients["s3"], res["locator"])
    stmts = policies.statements(doc)
    tls = [s.get("Sid") or "(sem Sid)" for s in stmts if policies.denies_insecure_transport(s)]
    state = {"hasPolicy": bool(doc), "statements": len(stmts), "tlsStatement": tls[0] if tls else None}
    if tls:
        state["reason"] = "OK"
        return PASS, state
    state["reason"] = "TLS_NOT_ENFORCED" if doc else "NO_BUCKET_POLICY"
    return FAIL, state


# ---- KMS --------------------------------------------------------------------

PENDING = ("PendingDeletion", "PendingReplicaDeletion")


def check_key_rotation(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.3: chave do cliente, simétrica e com material da AWS, com rotação automática."""
    meta = res["meta"]
    state: Dict[str, Any] = {"keyState": meta.get("KeyState"), "keySpec": meta.get("KeySpec"), "origin": meta.get("Origin")}
    if meta.get("KeyState") in PENDING:
        state["reason"] = "KEY_PENDING_DELETION"  # quem cuida é o DP.4
        return NOT_APPLICABLE, state
    if meta.get("KeyState") != "Enabled":
        state["reason"] = "KEY_NOT_ENABLED"
        return NOT_APPLICABLE, state
    replica = (meta.get("MultiRegionConfiguration") or {}).get("MultiRegionKeyType") == "REPLICA"
    if (meta.get("KeySpec") != "SYMMETRIC_DEFAULT" or meta.get("KeyUsage") != "ENCRYPT_DECRYPT"
            or meta.get("Origin") != "AWS_KMS" or replica):
        state["reason"] = "ROTATION_NOT_SUPPORTED"
        return NOT_APPLICABLE, state
    status = clients["kms"].get_key_rotation_status(KeyId=res["locator"])
    state["rotationEnabled"] = bool(status.get("KeyRotationEnabled"))
    state["reason"] = "OK" if state["rotationEnabled"] else "ROTATION_DISABLED"
    return (PASS if state["rotationEnabled"] else FAIL), state


def check_key_deletion(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.4: chave agendada para exclusão. Tudo que ela protege fica ilegível depois."""
    meta = res["meta"]
    state = {"keyState": meta.get("KeyState")}
    if meta.get("KeyState") in PENDING:
        state["deletionDate"] = str(meta.get("DeletionDate") or "")
        state["reason"] = "PENDING_DELETION"
        return FAIL, state
    state["reason"] = "OK"
    return PASS, state


def check_key_policy(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.5: key policy com Allow para Principal "*" sem nenhuma condição."""
    meta = res["meta"]
    if meta.get("KeyState") in PENDING:
        return NOT_APPLICABLE, {"keyState": meta.get("KeyState"), "reason": "KEY_PENDING_DELETION"}
    doc = policies.parse(clients["kms"].get_key_policy(KeyId=res["locator"], PolicyName="default")["Policy"])
    public = policies.public_allow_statements(doc)
    state = {"publicStatements": public, "reason": "PUBLIC_PRINCIPAL" if public else "OK"}
    return (FAIL if public else PASS), state


# ---- Secrets Manager --------------------------------------------------------

def check_secret_rotation(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.6: secret com rotação automática ligada."""
    meta = res["meta"]
    state = {"rotationEnabled": bool(meta.get("RotationEnabled"))}
    if meta.get("OwningService"):
        state["owningService"] = meta["OwningService"]  # ex.: secret gerenciado pelo RDS
    state["reason"] = "OK" if state["rotationEnabled"] else "ROTATION_DISABLED"
    return (PASS if state["rotationEnabled"] else FAIL), state


# ---- SQS --------------------------------------------------------------------

def check_queue_encryption(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.7: fila com SSE-SQS ou SSE-KMS."""
    attrs = clients["sqs"].get_queue_attributes(
        QueueUrl=res["url"], AttributeNames=["SqsManagedSseEnabled", "KmsMasterKeyId"]).get("Attributes", {})
    state = {"sqsManagedSse": attrs.get("SqsManagedSseEnabled") == "true", "kmsMasterKeyId": attrs.get("KmsMasterKeyId")}
    ok = state["sqsManagedSse"] or bool(state["kmsMasterKeyId"])
    state["reason"] = "OK" if ok else "NOT_ENCRYPTED"
    return (PASS if ok else FAIL), state


# ---- Macie ------------------------------------------------------------------

def macie_status(macie2) -> str:
    try:
        return macie2.get_macie_session().get("status", "DISABLED")
    except ClientError as err:
        # Sem Macie, a própria API responde AccessDenied com "Macie is not enabled".
        if _code(err) == "AccessDeniedException" and "not enabled" in str(err.response["Error"].get("Message", "")).lower():
            return "DISABLED"
        raise


def check_macie(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.8: Amazon Macie ligado na região."""
    status = macie_status(clients["macie2"])
    state = {"macieStatus": status, "reason": "OK" if status == "ENABLED" else f"MACIE_{status}"}
    return (PASS if status == "ENABLED" else FAIL), state


# ---- DP.9 e DP.18: SCP e RCP da organização -------------------------------------------

NO_ORG = ("AccessDeniedException", "AWSOrganizationsNotInUseException")


def _paginate_all(c, operation: str, key: str, **kwargs) -> List[Any]:
    items: List[Any] = []
    for page in c.get_paginator(operation).paginate(**kwargs):
        items.extend(page.get(key, []) or [])
    return items


def find_org_policy(org, spec: Dict[str, Any]):
    for p in _paginate_all(org, "list_policies", "Policies", Filter=spec["type"]):
        if p["Name"] == spec["name"]:
            return p
    return None


def org_id_of(org) -> str:
    return org.describe_organization()["Organization"]["Id"]


def check_org_policy(clients, spec: Dict[str, Any]) -> Result:
    """A política da organização existe, está completa e está anexada a pelo menos um alvo."""
    org = clients["organizations"]
    label = spec["label"]
    try:
        found = find_org_policy(org, spec)
        if not found:
            return FAIL, {"reason": f"{label}_MISSING", "policyName": spec["name"]}
        content = policies.parse(org.describe_policy(PolicyId=found["Id"])["Policy"]["Content"])
        sids = {s.get("Sid") for s in policies.statements(content)}
        targets = [t["Name"] for t in _paginate_all(org, "list_targets_for_policy", "Targets", PolicyId=found["Id"])]
    except ClientError as err:
        if _code(err) in NO_ORG:
            # Só a conta de gerenciamento enxerga estas políticas. Numa conta-membro isto não se aplica.
            return NOT_APPLICABLE, {"reason": "NOT_ORG_MANAGEMENT_ACCOUNT"}
        raise
    state: Dict[str, Any] = {"policyName": spec["name"], "attachedTo": targets}
    missing = [sid for sid in spec["sids"] if sid not in sids]
    if missing:
        state.update(reason=f"{label}_OUTDATED", missingStatements=missing)
        return FAIL, state
    if not targets:
        state["reason"] = f"{label}_NOT_ATTACHED"
        return FAIL, state
    state["reason"] = "OK"
    return PASS, state


def check_org_scp(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.9: SCP de criptografia (EBS e RDS) anexada."""
    return check_org_policy(clients, policies.ORG_POLICIES["scp"])


def check_org_rcp(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.18: RCP de perímetro de dados (TLS e só acesso de dentro da organização) anexada."""
    return check_org_policy(clients, policies.ORG_POLICIES["rcp"])


# ---- SQS: TLS (DP.10) ---------------------------------------------------------------

def check_queue_tls(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.10: a queue policy nega qualquer requisição sem TLS."""
    attrs = clients["sqs"].get_queue_attributes(QueueUrl=res["url"], AttributeNames=["Policy"]).get("Attributes", {})
    doc = policies.parse(attrs.get("Policy"))
    tls = [s.get("Sid") or "(sem Sid)" for s in policies.statements(doc) if policies.denies_insecure_transport(s, "sqs")]
    state = {"hasPolicy": bool(doc), "tlsStatement": tls[0] if tls else None}
    if tls:
        state["reason"] = "OK"
        return PASS, state
    state["reason"] = "TLS_NOT_ENFORCED" if doc else "NO_QUEUE_POLICY"
    return FAIL, state


# ---- ACM (DP.11) ----------------------------------------------------------------------

CERT_EXPIRY_DAYS = 30
WEAK_KEYS = ("RSA_1024",)


def check_cert_health(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.11: certificado emitido, com chave forte e longe do vencimento."""
    meta = res["meta"]
    state: Dict[str, Any] = {"status": meta.get("Status"), "type": meta.get("Type"), "keyAlgorithm": meta.get("KeyAlgorithm"),
                             "inUse": bool(meta.get("InUseBy"))}
    if meta.get("Status") != "ISSUED":
        state["reason"] = f"STATUS_{meta.get('Status')}"
        return FAIL, state
    if meta.get("KeyAlgorithm") in WEAK_KEYS:
        state["reason"] = "WEAK_KEY_ALGORITHM"
        return FAIL, state
    not_after = meta.get("NotAfter")
    if not_after:
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        state["daysLeft"] = days
        if days <= CERT_EXPIRY_DAYS:
            # Importado não renova sozinho; emitido pelo ACM renova se a validação DNS estiver de pé.
            state["reason"] = "EXPIRED" if days < 0 else ("IMPORTED_EXPIRING" if meta.get("Type") == "IMPORTED" else "EXPIRING_SOON")
            return FAIL, state
    state["reason"] = "OK"
    return PASS, state


# ---- EBS e RDS: dados em repouso (DP.12 a DP.14) -------------------------------------------

def check_volume_encrypted(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.12: disco EBS cifrado."""
    meta = res["meta"]
    state = {"encrypted": bool(meta.get("Encrypted")), "kmsKeyId": meta.get("KmsKeyId"),
             "attached": bool(meta.get("Attachments")), "sizeGiB": meta.get("Size")}
    state["reason"] = "OK" if state["encrypted"] else "VOLUME_NOT_ENCRYPTED"
    return (PASS if state["encrypted"] else FAIL), state


def check_ebs_default(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.13: criptografia padrão do EBS ligada na região (todo volume novo nasce cifrado)."""
    ec2 = clients["ec2"]
    on = bool(ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"))
    state = {"ebsEncryptionByDefault": on, "defaultKmsKey": ec2.get_ebs_default_kms_key_id().get("KmsKeyId"),
             "reason": "OK" if on else "EBS_DEFAULT_ENCRYPTION_OFF"}
    return (PASS if on else FAIL), state


def check_db_encrypted(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.14: disco do banco RDS cifrado."""
    meta = res["meta"]
    state = {"encrypted": bool(meta.get("StorageEncrypted")), "engine": meta.get("Engine"), "kmsKeyId": meta.get("KmsKeyId")}
    state["reason"] = "OK" if state["encrypted"] else "DB_NOT_ENCRYPTED"
    return (PASS if state["encrypted"] else FAIL), state


# ---- Macie: dado sensível encontrado (DP.15) ----------------------------------------------

def check_macie_findings(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.15: sem achados de dado sensível (PII) abertos. Lê só metadados dos achados, nunca os dados."""
    macie2 = clients["macie2"]
    status = macie_status(macie2)
    if status != "ENABLED":
        return NOT_APPLICABLE, {"macieStatus": status, "reason": f"MACIE_{status}"}
    stats = macie2.get_finding_statistics(
        groupBy="type", findingCriteria={"criterion": {"category": {"eq": ["CLASSIFICATION"]}, "archived": {"eq": ["false"]}}})
    by_type = {g["groupKey"]: g["count"] for g in stats.get("countsByGroup", []) or []}
    total = sum(by_type.values())
    state: Dict[str, Any] = {"openSensitiveFindings": total, "byType": by_type}
    state["reason"] = "SENSITIVE_DATA_FOUND" if total else "OK"
    return (FAIL if total else PASS), state


# ---- S3: acesso público (DP.17) ------------------------------------------------------------

PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def public_access_block(s3, bucket: str) -> Dict[str, bool]:
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if _code(err) == "NoSuchPublicAccessBlockConfiguration":
            return {f: False for f in PAB_FLAGS}
        raise
    return {f: bool(cfg.get(f)) for f in PAB_FLAGS}


def check_bucket_public_access(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.17: S3 Block Public Access com as quatro opções ligadas."""
    flags = public_access_block(clients["s3"], res["locator"])
    off = [f for f, v in flags.items() if not v]
    state: Dict[str, Any] = {"publicAccessBlock": flags}
    if off:
        state["reason"] = "NO_PUBLIC_ACCESS_BLOCK" if len(off) == len(PAB_FLAGS) else "PUBLIC_ACCESS_BLOCK_PARTIAL"
        state["off"] = off
        return FAIL, state
    state["reason"] = "OK"
    return PASS, state


# ---- IAM: least privilege (DP.16) ----------------------------------------------------------

def check_iam_broad_data(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.16: a policy não libera serviço de dados inteiro, nem leitura sensível, em Resource "*"."""
    broad = policies.broad_data_statements(res["document"])
    state: Dict[str, Any] = {"broadStatements": broad, "attachedTo": res["meta"].get("AttachmentCount", 0)}
    state["reason"] = "BROAD_DATA_ACCESS" if broad else "OK"
    return (FAIL if broad else PASS), state


# Controle -> (tipo de recurso, verificador). Controle novo entra aqui.
CHECKS = {
    "DP.1": ("bucket", check_bucket_kms),
    "DP.2": ("bucket", check_bucket_tls),
    "DP.3": ("key", check_key_rotation),
    "DP.4": ("key", check_key_deletion),
    "DP.5": ("key", check_key_policy),
    "DP.6": ("secret", check_secret_rotation),
    "DP.7": ("queue", check_queue_encryption),
    "DP.8": ("account", check_macie),
    "DP.9": ("account", check_org_scp),
    "DP.10": ("queue", check_queue_tls),
    "DP.11": ("cert", check_cert_health),
    "DP.12": ("volume", check_volume_encrypted),
    "DP.13": ("account", check_ebs_default),
    "DP.14": ("db", check_db_encrypted),
    "DP.15": ("account", check_macie_findings),
    "DP.16": ("iampolicy", check_iam_broad_data),
    "DP.17": ("bucket", check_bucket_public_access),
    "DP.18": ("account", check_org_rcp),
}


# Estado esperado depois do apply, mostrado no preview do plan. Controle novo? Descreva aqui também.
EXPECTED = {
    "DP.1": "SSE-KMS com S3 Bucket Key ligado",
    "DP.2": "statement DenyInsecureTransport na bucket policy",
    "DP.3": "rotação automática ligada",
    "DP.4": "chave fora de PendingDeletion",
    "DP.5": "key policy sem Principal \"*\" aberto",
    "DP.6": "rotação automática ligada",
    "DP.7": "fila com SSE-SQS ou SSE-KMS",
    "DP.8": "Macie ENABLED na região",
    "DP.9": "SCP scp-dp-encryption-guardrail (EBS e RDS) anexada à OU alvo",
    "DP.10": "statement DenyInsecureTransport na policy da fila",
    "DP.11": "certificado emitido, chave forte, mais de 30 dias para vencer",
    "DP.12": "volume EBS cifrado (exige recriar o volume)",
    "DP.13": "criptografia padrão do EBS ligada na região",
    "DP.14": "banco com storage cifrado (exige restaurar de snapshot cifrado)",
    "DP.15": "nenhum achado de dado sensível aberto",
    "DP.16": "policy sem serviço de dados inteiro nem leitura sensível em Resource \"*\"",
    "DP.17": "S3 Block Public Access com as quatro opções ligadas",
    "DP.18": "RCP rcp-dp-data-perimeter (TLS e só acesso de dentro da organização) anexada à OU alvo",
}


def expected_state(control: str, params: Dict[str, Any]) -> Dict[str, Any]:
    state: Dict[str, Any] = {"status": PASS, "description": EXPECTED.get(control, "conforme")}
    if control == "DP.1":
        state["kmsKey"] = "a chave que o dono já escolheu, ou " + (params.get("kms_alias") or "alias/dp-control-plane")
    if control == "DP.7":
        state["kmsKey"] = params.get("kms_key") or "SSE-SQS (gerenciada pelo SQS)"
    return state


def verify(control: str, clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    kind, fn = CHECKS[control]
    try:
        return fn(clients, res, ctx)
    except ClientError as err:
        return ERROR, {"reason": "ERROR", "error": _error_detail(err)}


def _resource(kind: str, res: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": KINDS[kind]["type"], "id": res.get("locator"), "name": res.get("name")}


def _item(control: str, rule: Dict[str, Any], status: str, resource: Dict[str, Any],
          state: Dict[str, Any], detail: str = "") -> Dict[str, Any]:
    item = {
        "control": control,
        "title": rule.get("title", control),
        "status": status,
        "resource": resource,
        "verified_state": state,
        "detail": detail,
        "severity": rule.get("severity"),
        "mitre": rule.get("mitre", []) or [],
    }
    if rule.get("securityhub_id"):
        item["securityhub_id"] = rule["securityhub_id"]
    return item


def evaluate(clients, rules_doc: Dict[str, Any], ctx: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Avalia todos os controles do mapa. Devolve (escopo, itens).

    Cada tipo de recurso é listado uma vez só. Recurso fora do escopo não vira
    item: só entra na contagem `outOfScope`, para você saber que ele existe."""
    controls = rules_doc.get("controls", {}) or {}
    targets = rules_doc.get("targets") or {"mode": "tagged", "tag": {}}
    exc_cfg = rules_doc.get("exception", {}) or {}
    scope: Dict[str, Any] = {"mode": targets.get("mode"), "tag": targets.get("tag"), "inScope": {}, "outOfScope": {}}
    inventory: Dict[str, Any] = {}
    items: List[Dict[str, Any]] = []

    for control in sorted(controls, key=lambda c: (len(c), c)):
        rule = controls[control] or {}
        if control not in CHECKS:
            items.append(_item(control, rule, ERROR, {"type": None, "id": None, "name": None}, {"reason": "NO_CHECK"},
                               f"Sem verificador para {control} em scanner/checks.py (CHECKS)"))
            continue
        kind, _ = CHECKS[control]
        if kind not in inventory:
            try:
                every = KINDS[kind]["list"](clients, ctx["region"])
            except ClientError as err:
                inventory[kind] = err
            else:
                # Controles de conta valem para a região inteira; o resto respeita o escopo.
                inventory[kind] = [r for r in every if kind == "account" or in_scope(r["tags"], targets)]
                scope["inScope"][kind] = len(inventory[kind])
                scope["outOfScope"][kind] = len(every) - len(inventory[kind])
        if isinstance(inventory[kind], ClientError):
            items.append(_item(control, rule, ERROR, {"type": KINDS[kind]["type"], "id": None, "name": None},
                               {"reason": "ERROR"}, _error_detail(inventory[kind])))
            continue
        for res in inventory[kind]:
            status, state = verify(control, clients, res, ctx)
            item = _item(control, rule, status, _resource(kind, res), state, state.pop("error", ""))
            exception = exception_of(res["tags"], exc_cfg)
            if exception:
                item["exception"] = exception
            items.append(item)
    return scope, items
