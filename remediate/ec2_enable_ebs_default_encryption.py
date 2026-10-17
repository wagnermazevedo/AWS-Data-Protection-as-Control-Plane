"""DP.13: liga a criptografia padrão do EBS na região.

Vale para volumes NOVOS (inclusive os criados por EC2, Auto Scaling e restore de snapshot).
Os volumes que já existem não são alterados: eles aparecem no DP.12.
Por padrão usa a chave aws/ebs. Com params.kms_alias (ex.: alias/dp-control-plane) passa a usar
a chave do módulo, criada com rotação ligada se ainda não existir.
"""

from typing import Any, Dict

from remediate.s3_bucket_kms_encryption import Refused, ensure_module_key


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    ec2 = clients["ec2"]
    changes = [{"api": "ec2:EnableEbsEncryptionByDefault"}]
    notes = []
    alias = params.get("kms_alias")
    if alias:
        try:
            _, key_changes, notes = ensure_module_key(clients["kms"], alias, ctx.setdefault("sim", {}), dry_run)
        except Refused as err:
            return {"ok": False, "message": f"REFUSED: {err}", "changes": []}
        changes = key_changes + changes + [{"api": "ec2:ModifyEbsDefaultKmsKeyId", "KmsKeyId": alias}]
    if dry_run:
        return {"ok": True, "changes": changes,
                "message": " | ".join(notes + [f"DRY-RUN: ligaria a criptografia padrão do EBS em {ctx['region']} (só volumes novos)"])}
    ec2.enable_ebs_encryption_by_default()
    if alias:
        ec2.modify_ebs_default_kms_key_id(KmsKeyId=alias)
    return {"ok": True, "changes": changes,
            "message": " | ".join(notes + [f"OK: criptografia padrão do EBS ligada em {ctx['region']} (só volumes novos)"])}
