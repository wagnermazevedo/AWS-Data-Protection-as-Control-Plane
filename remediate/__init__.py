"""Ações de remediação: uma função pequena por tipo de correção.

Toda ação recebe (clients, res, params, ctx, dry_run) e devolve um dict com
ok, message e changes. `res` é o recurso lido AO VIVO pelo remediate/engine.py,
que também confere escopo, exceção e estado antes de chamar a ação e confere de
novo depois (VERIFIED). Em dry-run nenhuma API de escrita é chamada; o dict
ctx["sim"] guarda o que "teria sido feito" para as ações seguintes da mesma execução.

Ação nova? Crie o arquivo aqui e registre o nome usado no `action:` do controle.
"""

from remediate.ec2_enable_ebs_default_encryption import run as ec2_enable_ebs_default_encryption
from remediate.kms_enable_rotation import run as kms_enable_rotation
from remediate.macie_enable import run as macie_enable
from remediate.org_rcp_data_perimeter import run as org_rcp_data_perimeter
from remediate.org_scp_encryption_guardrail import run as org_scp_encryption_guardrail
from remediate.s3_bucket_block_public_access import run as s3_bucket_block_public_access
from remediate.s3_bucket_deny_insecure_transport import run as s3_bucket_deny_insecure_transport
from remediate.s3_bucket_kms_encryption import run as s3_bucket_kms_encryption
from remediate.sqs_deny_insecure_transport import run as sqs_deny_insecure_transport
from remediate.sqs_enable_sse import run as sqs_enable_sse

REGISTRY = {
    "s3_bucket_kms_encryption": s3_bucket_kms_encryption,                    # DP.1
    "s3_bucket_deny_insecure_transport": s3_bucket_deny_insecure_transport,  # DP.2
    "kms_enable_rotation": kms_enable_rotation,                              # DP.3
    "sqs_enable_sse": sqs_enable_sse,                                        # DP.7
    "macie_enable": macie_enable,                                            # DP.8 (quando virar AUTO)
    "org_scp_encryption_guardrail": org_scp_encryption_guardrail,            # DP.9
    "sqs_deny_insecure_transport": sqs_deny_insecure_transport,              # DP.10
    "ec2_enable_ebs_default_encryption": ec2_enable_ebs_default_encryption,  # DP.13
    "s3_bucket_block_public_access": s3_bucket_block_public_access,          # DP.17
    "org_rcp_data_perimeter": org_rcp_data_perimeter,                        # DP.18
}
