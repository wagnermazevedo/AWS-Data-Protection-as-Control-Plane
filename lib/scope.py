"""Escopo e exceções: quem o módulo pode tocar.

Por padrão, só recursos com a tag do laboratório (targets.tag no mapa). A conta
pode ter buckets, chaves e filas de produção: esses nem entram no scan.
"""

from typing import Any, Dict, Iterable, Optional

# Modo gravação (lib/mask.py): nomes do laboratório que continuam legíveis na tela.
# Todo o resto (conta, ARNs, IDs de chave, nomes fora do lab) vira apelido.
LAB_PREFIXES = (
    "dp-lab-",                 # buckets dp-lab-insecure-*/dp-lab-exception-*, fila dp-lab-orders
    "dp-lab/",                 # secret dp-lab/demo-app/db-password
    "alias/dp-lab-",           # chave alias/dp-lab-no-rotation
    "alias/dp-control-plane",  # chave que o remediate cria
    "dp-lab.",                 # certificado dp-lab.example.com
    "dp-control-plane-lab",    # stack do laboratório (e a policy IAM, que leva o nome da stack)
    "scp-dp-encryption-guardrail",  # SCP que o remediate cria
)


def in_scope(tags: Dict[str, str], targets: Dict[str, Any]) -> bool:
    if targets.get("mode") == "all":
        return True
    wanted = targets.get("tag") or {}
    # Sem tag configurada não existe escopo seguro: nada entra.
    return bool(wanted) and all(tags.get(k) == v for k, v in wanted.items())


def exception_of(tags: Dict[str, str], exc_cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    key = exc_cfg.get("tag_key")
    if not key or key not in tags:
        return None
    return {"justification": tags.get(key), "owner": tags.get(exc_cfg.get("owner_tag_key", "exception-owner"))}


def partition(region: str) -> str:
    if (region or "").startswith("cn-"):
        return "aws-cn"
    if (region or "").startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def learn_resource_names(resources: Iterable[Dict[str, Any]]) -> None:
    """Modo gravação: nomes de fora do laboratório (ex.: targets.mode=all) também viram apelido.
    IDs de chave e ARNs o lib/mask.py já reconhece sozinho; os do laboratório ficam legíveis."""
    from lib import mask
    for res in resources:
        res = res or {}
        kind = res.get("type")
        if kind == "AWS::S3::Bucket":
            mask.learn([res.get("name"), res.get("id")], "bucket")
        elif kind in ("AWS::SecretsManager::Secret", "AWS::SQS::Queue", "AWS::RDS::DBInstance",
                      "AWS::IAM::ManagedPolicy", "AWS::CertificateManager::Certificate"):
            mask.learn([res.get("name"), res.get("id")], "name")
        elif kind == "AWS::KMS::Key" and (res.get("name") or "").startswith("alias/") \
                and not res["name"].startswith("alias/aws/"):
            mask.learn([res["name"]], "name")
