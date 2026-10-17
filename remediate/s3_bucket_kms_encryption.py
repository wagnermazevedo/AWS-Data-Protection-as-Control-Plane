"""DP.1: criptografia padrão do bucket com SSE-KMS e S3 Bucket Key.

- Bucket que já usa SSE-KMS com uma chave escolhida pelo dono: a chave é mantida,
  o remediate só liga o Bucket Key.
- Bucket com SSE-S3 (ou sem padrão): passa a usar a chave do módulo, params.kms_alias
  (alias/dp-control-plane). Se ela não existir, é criada com a tag
  ManagedBy=aws-data-protection-control-plane e rotação automática ligada.
- Se o alias já existir apontando para uma chave sem essa tag, o remediate não usa
  a chave de outro dono: para e pede revisão.

Vale para objetos novos; os que já estão no bucket continuam como foram gravados.
"""

from typing import Any, Dict, List, Tuple

from botocore.exceptions import ClientError

from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, bucket_encryption
from scanner.inventory import key_tags

DEFAULT_ALIAS = "alias/dp-control-plane"


class Refused(Exception):
    pass


def ensure_module_key(kms, alias: str, sim: Dict[str, Any], dry_run: bool) -> Tuple[str, List[Dict[str, Any]], List[str]]:
    """Devolve (ARN da chave, mudanças, notas). Cria a chave do módulo só se ela não existir."""
    known = sim.setdefault("module_keys", {})
    if alias in known:
        return known[alias], [], []
    try:
        meta = kms.describe_key(KeyId=alias)["KeyMetadata"]
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") != "NotFoundException":
            raise
        meta = None

    if meta:
        if key_tags(kms, meta["KeyId"]).get(MANAGED_TAG_KEY) != MANAGED_TAG_VALUE:
            raise Refused(f"{alias} já existe e não tem a tag {MANAGED_TAG_KEY}={MANAGED_TAG_VALUE}; "
                          "use outro kms_alias no DP.1 ou revise a chave")
        if meta.get("KeyState") != "Enabled":
            raise Refused(f"{alias} está {meta.get('KeyState')}; nenhum bucket novo vai depender dela")
        known[alias] = meta["Arn"]
        return meta["Arn"], [], []

    changes = [{"api": "kms:CreateKey", "Tags": {MANAGED_TAG_KEY: MANAGED_TAG_VALUE}},
               {"api": "kms:EnableKeyRotation"},
               {"api": "kms:CreateAlias", "AliasName": alias}]
    if dry_run:
        known[alias] = f"<nova:{alias}>"
        return known[alias], changes, [f"DRY-RUN: criaria a chave {alias} ({MANAGED_TAG_KEY}={MANAGED_TAG_VALUE}, rotação ligada)"]

    created = kms.create_key(
        Description="Chave padrão do AWS Data Protection as Control Plane (DP.1)",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": MANAGED_TAG_KEY, "TagValue": MANAGED_TAG_VALUE}],
    )["KeyMetadata"]
    kms.enable_key_rotation(KeyId=created["KeyId"])
    kms.create_alias(AliasName=alias, TargetKeyId=created["KeyId"])
    changes[0]["KeyId"] = created["KeyId"]
    known[alias] = created["Arn"]
    return created["Arn"], changes, [f"OK: chave {alias} criada ({created['KeyId']}), com rotação ligada"]


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    bucket = res["locator"]
    current = bucket_encryption(clients["s3"], bucket)
    changes: List[Dict[str, Any]] = []
    notes: List[str] = []

    if current["sseAlgorithm"] == "aws:kms":
        # A chave que o dono escolheu (ou a aws/s3) fica; só falta o Bucket Key.
        key = current["kmsKeyId"]
        what = f"liga o Bucket Key mantendo a chave {key or 'aws/s3'}"
    else:
        alias = params.get("kms_alias") or DEFAULT_ALIAS
        try:
            key, changes, notes = ensure_module_key(clients["kms"], alias, ctx.setdefault("sim", {}), dry_run)
        except Refused as err:
            return {"ok": False, "message": f"REFUSED: {err}", "changes": []}
        what = f"troca {current['sseAlgorithm'] or 'nenhuma'} por SSE-KMS com {alias} e Bucket Key"

    default = {"SSEAlgorithm": "aws:kms"}
    if key:
        default["KMSMasterKeyID"] = key
    config = {"Rules": [{"ApplyServerSideEncryptionByDefault": default, "BucketKeyEnabled": True}]}
    changes.append({"api": "s3:PutBucketEncryption", "Bucket": bucket, "KMSMasterKeyID": key, "BucketKeyEnabled": True})
    if dry_run:
        return {"ok": True, "message": " | ".join(notes + [f"DRY-RUN: no bucket {bucket}, {what}"]), "changes": changes}
    clients["s3"].put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=config)
    return {"ok": True, "message": " | ".join(notes + [f"OK: no bucket {bucket}, {what} (vale para objetos novos)"]),
            "changes": changes}
