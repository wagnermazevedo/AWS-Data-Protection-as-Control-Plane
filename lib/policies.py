"""Leitura e montagem de políticas JSON (bucket policy e key policy).

Usado pelo DP.2 (statement que nega HTTP sem TLS) e pelo DP.5 (Principal "*"
sem condição na key policy). Nenhuma função aqui chama a AWS.
"""

import json
from typing import Any, Dict, List, Optional

TLS_SID = "DenyInsecureTransport"
BUCKET_POLICY_MAX = 20 * 1024  # limite de tamanho de bucket policy no S3


def parse(text: Optional[str]) -> Dict[str, Any]:
    return json.loads(text) if text else {}


def statements(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """O campo Statement pode ser um objeto só ou uma lista; aqui vira sempre lista."""
    stmts = doc.get("Statement", [])
    return [stmts] if isinstance(stmts, dict) else list(stmts or [])


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def principal_is_any(principal: Any) -> bool:
    """Principal "*" ou {"AWS": "*"} (inclusive dentro de lista)."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in _as_list(principal.get("AWS", []))
    return False


def denies_insecure_transport(stmt: Dict[str, Any], service: str = "s3") -> bool:
    """Deny para qualquer um, em todas as ações do serviço (s3 ou sqs), quando aws:SecureTransport é false."""
    if stmt.get("Effect") != "Deny" or not principal_is_any(stmt.get("Principal")):
        return False
    actions = {str(a).lower() for a in _as_list(stmt.get("Action", []))}
    if not actions & {f"{service}:*", "*"}:
        return False
    for operator, conditions in (stmt.get("Condition") or {}).items():
        if operator.lower() not in ("bool", "boolifexists"):
            continue
        for key, value in (conditions or {}).items():
            if key.lower() == "aws:securetransport" and [str(v).lower() for v in _as_list(value)] == ["false"]:
                return True
    return False


def tls_statement(bucket: str, partition: str = "aws") -> Dict[str, Any]:
    arn = f"arn:{partition}:s3:::{bucket}"
    return {
        "Sid": TLS_SID,
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [arn, f"{arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }


def merge_statement(doc: Dict[str, Any], stmt: Dict[str, Any]) -> Dict[str, Any]:
    """Junta (ou substitui pelo mesmo Sid) um statement, sem tocar nos outros.

    Idempotente: rodar duas vezes dá o mesmo documento."""
    merged = dict(doc) if doc else {}
    merged.setdefault("Version", "2012-10-17")
    others = [s for s in statements(merged) if s.get("Sid") != stmt.get("Sid")]
    merged["Statement"] = others + [stmt]
    return merged


def public_allow_statements(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Statements Allow com Principal "*" e sem nenhuma Condition (DP.5)."""
    found = []
    for idx, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") == "Allow" and principal_is_any(stmt.get("Principal")) and not stmt.get("Condition"):
            found.append({"sid": stmt.get("Sid") or f"#{idx}", "actions": _as_list(stmt.get("Action", []))})
    return found


def compact(doc: Dict[str, Any]) -> str:
    return json.dumps(doc, separators=(",", ":"))


def queue_tls_statement(queue_arn: str) -> Dict[str, Any]:
    """DP.10: o mesmo statement do DP.2, para a policy de uma fila SQS."""
    return {
        "Sid": TLS_SID,
        "Effect": "Deny",
        "Principal": "*",
        "Action": "sqs:*",
        "Resource": queue_arn,
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }


# ---- DP.9 e DP.18: políticas da organização (SCP e RCP) --------------------------

SCP_NAME = "scp-dp-encryption-guardrail"
SCP_SIDS = ("DenyUnencryptedEbsVolume", "DenyRunInstancesUnencryptedEbs", "DenyDisableEbsDefaultEncryption",
            "DenyUnencryptedRds")
RCP_NAME = "rcp-dp-data-perimeter"
RCP_SIDS = ("DenyInsecureTransport", "DenyOutsideOrgAccess")
RCP_SERVICES = ["s3:*", "sqs:*", "kms:*", "secretsmanager:*"]


def scp_document(org_id: str = "") -> Dict[str, Any]:
    """Teto de criptografia (DP.9): nenhum disco ou banco novo sem cifra. A SCP limita as NOSSAS identidades."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "DenyUnencryptedEbsVolume", "Effect": "Deny", "Action": "ec2:CreateVolume",
             "Resource": "arn:aws:ec2:*:*:volume/*", "Condition": {"Bool": {"ec2:Encrypted": "false"}}},
            {"Sid": "DenyRunInstancesUnencryptedEbs", "Effect": "Deny", "Action": "ec2:RunInstances",
             "Resource": "arn:aws:ec2:*:*:volume/*", "Condition": {"Bool": {"ec2:Encrypted": "false"}}},
            {"Sid": "DenyDisableEbsDefaultEncryption", "Effect": "Deny", "Action": "ec2:DisableEbsEncryptionByDefault",
             "Resource": "*"},
            {"Sid": "DenyUnencryptedRds", "Effect": "Deny", "Action": ["rds:CreateDBInstance", "rds:CreateDBCluster"],
             "Resource": "*", "Condition": {"Bool": {"rds:StorageEncrypted": "false"}}},
        ],
    }


def rcp_document(org_id: str) -> Dict[str, Any]:
    """Perímetro de dados (DP.18): a RCP limita quem acessa os NOSSOS recursos, inclusive quem é de fora da organização.
    Serviços da AWS (CloudTrail, Config, CloudFront...) ficam de fora da regra de organização."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": RCP_SERVICES, "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
            {"Sid": "DenyOutsideOrgAccess", "Effect": "Deny", "Principal": "*", "Action": RCP_SERVICES, "Resource": "*",
             "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": org_id},
                           "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}},
        ],
    }


ORG_POLICIES = {
    "scp": {"name": SCP_NAME, "type": "SERVICE_CONTROL_POLICY", "sids": SCP_SIDS, "label": "SCP",
            "build": scp_document, "needs_org_id": False,
            "description": "Criptografia obrigatória: EBS e RDS (AWS Data Protection as Control Plane, DP.9)"},
    "rcp": {"name": RCP_NAME, "type": "RESOURCE_CONTROL_POLICY", "sids": RCP_SIDS, "label": "RCP",
            "build": rcp_document, "needs_org_id": True,
            "description": "Perímetro de dados: TLS e só acesso de dentro da organização (AWS Data Protection as Control Plane, DP.18)"},
}


# ---- DP.16: política IAM larga demais para dados ---------------------------------

DATA_SERVICES = ("s3", "kms", "secretsmanager", "sqs", "sns", "dynamodb", "rds", "acm")
SENSITIVE_ACTIONS = {"kms:decrypt", "kms:generatedatakey", "s3:getobject", "secretsmanager:getsecretvalue",
                     "dynamodb:getitem", "dynamodb:scan", "dynamodb:query"}


def broad_data_statements(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Allow sem Condition e com Resource "*" que (a) libera todas as ações de um serviço de dados,
    ou (b) libera uma ação sensível de leitura. É o que o least privilege pede para apertar."""
    found = []
    for idx, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") != "Allow" or stmt.get("Condition"):
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action", []))]
        wide_resource = "*" in _as_list(stmt.get("Resource", []))
        hits = []
        for a in actions:
            low = a.lower()
            if low in ("*", "*:*") or (low.endswith(":*") and low.split(":")[0] in DATA_SERVICES):
                hits.append(a)
            elif wide_resource and low in SENSITIVE_ACTIONS:
                hits.append(a)
        if hits and wide_resource:
            found.append({"sid": stmt.get("Sid") or f"#{idx}", "actions": hits})
    return found
