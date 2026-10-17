#!/usr/bin/env python3
"""[99] LAB SETUP: cria o ambiente que os scripts 00, 01 e 02 vão testar. Use SOMENTE numa conta de testes.

Sobe o lab_insecure/dataprotection-lab.yaml, com tudo marcado com a tag dp-lab=true:
  - bucket dp-lab-insecure-*: SSE-S3, sem regra de TLS e sem Block Public Access (DP.1, DP.2, DP.17), com um hello.txt para a demo do curl;
  - bucket dp-lab-exception-*: o mesmo problema, com dp-exception e exception-owner (vira EXCEPTION);
  - bucket dp-lab-pii-*: em conformidade, com arquivos FICTÍCIOS que parecem dado pessoal, para o Macie achar (DP.8 e DP.15);
  - chave KMS alias/dp-lab-no-rotation sem rotação (DP.3);
  - secret dp-lab/demo-app/db-password com valor de mentira e sem rotação (DP.6);
  - fila dp-lab-orders sem criptografia e sem TLS obrigatório (DP.7, DP.10);
  - disco EBS de 1 GB sem cifra, dp-lab-data-disk (DP.12);
  - policy IAM de acesso amplo a dados (DP.16);
  - certificado dp-lab.example.com autoassinado, importado no ACM com 10 dias de validade (DP.11), gerado com o openssl;
  - com --with-rds: banco RDS dp-lab-db sem criptografia de storage (DP.14). Custa ~US$ 0,02/hora e leva ~10 min.
O DP.9 (SCP), o DP.18 (RCP) e o DP.13 (EBS padrão) não precisam de recurso do lab: são da organização e da região.

  python3 scripts/99_dataprotection_lab_setup.py --region us-east-1                     # cria
  python3 scripts/99_dataprotection_lab_setup.py --region us-east-1 --with-rds          # cria, com o banco
  python3 scripts/99_dataprotection_lab_setup.py --region us-east-1 --list              # só mostra, não altera nada
  python3 scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy           # desfaz tudo

O --destroy esvazia e apaga os buckets, apaga as stacks (a chave do lab fica 7 dias em PendingDeletion),
apaga os certificados dp-lab, remove a SCP scp-dp-encryption-guardrail e a RCP rcp-dp-data-perimeter (só se tiverem a tag
ManagedBy=aws-data-protection-control-plane) e agenda a exclusão (7 dias) da chave alias/dp-control-plane (só se tiver a tag e
nada fora do laboratório depender dela). O Macie e a criptografia padrão do EBS nunca são tocados.
"""

import argparse
import os
import subprocess
import tempfile

import _bootstrap  # noqa: F401
from botocore.exceptions import ClientError

from lib import mask
from lib.aws import client, session
from lib.io import repo_path
from lib.policies import ORG_POLICIES
from lib.scope import LAB_PREFIXES
from scanner.checks import MANAGED_TAG_KEY, MANAGED_TAG_VALUE, macie_status
from scanner.inventory import CERT_FILTERS, key_tags

TEMPLATE = repo_path("lab_insecure", "dataprotection-lab.yaml")
RDS_TEMPLATE = repo_path("lab_insecure", "dataprotection-lab-rds.yaml")
LAB_CERT_DOMAIN = "dp-lab.example.com"
LAB_TAGS = [{"Key": "dp-lab", "Value": "true"}, {"Key": "Environment", "Value": "lab"}]
MODULE_ALIAS = "alias/dp-control-plane"
PENDING_DAYS = 7


def _code(err):
    return err.response.get("Error", {}).get("Code", "")


def describe_stack(cfn, stack):
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError as err:
        if "does not exist" in str(err):
            return None
        raise


def stack_outputs(cfn, stack):
    found = describe_stack(cfn, stack) or {}
    return {o["OutputKey"]: o["OutputValue"] for o in found.get("Outputs", []) or []}


def cpf(base: str) -> str:
    """CPF de 11 dígitos com dígitos verificadores válidos, a partir de 9 dígitos inventados."""
    digits = [int(c) for c in base]
    for _ in range(2):
        total = sum(d * w for d, w in zip(digits, range(len(digits) + 1, 1, -1)))
        digits.append((total * 10 % 11) % 10)
    n = "".join(map(str, digits))
    return f"{n[:3]}.{n[3:6]}.{n[6:9]}-{n[9:]}"


def mock_pii_files():
    """Arquivos 100% FICTÍCIOS que PARECEM dado pessoal (nomes inventados, e-mails example.com, CPFs gerados
    pelo algoritmo e números de cartão públicos de teste). Servem só para o Macie ter o que achar."""
    people = [("Maria Souza Teste", "111444777", "4111 1111 1111 1111", "maria.teste@example.com", "(11) 91234-5678"),
              ("Joao Lima Teste", "222333444", "5555 5555 5555 4444", "joao.teste@example.com", "(21) 98765-4321"),
              ("Ana Prado Teste", "333222111", "3782 822463 10005", "ana.teste@example.com", "(31) 99876-1234")]
    csv = "nome,cpf,cartao,email,telefone\n" + "".join(
        f"{n},{cpf(c)},{card},{mail},{tel}\n" for n, c, card, mail, tel in people)
    notes = "".join(f"Ticket {i}: cliente {n} (CPF {cpf(c)}) pediu 2a via. Contato: {mail}\n"
                    for i, (n, c, _, mail, _) in enumerate(people, start=1))
    return {
        "clientes-teste.csv": csv.encode("utf-8"),
        "notas-suporte.txt": notes.encode("utf-8"),
        "LEIA-ME.txt": b"Todos os dados deste bucket sao FICTICIOS, gerados pelo laboratorio dp-lab para testar o Amazon Macie.\n",
    }


def create_stack(c, stack, template, label):
    with open(template, "r", encoding="utf-8") as f:
        body = f.read()
    try:
        c["cloudformation"].create_stack(StackName=stack, TemplateBody=body, Tags=[{"Key": "Environment", "Value": "lab"}],
                                         Capabilities=["CAPABILITY_IAM"])
        c["cloudformation"].get_waiter("stack_create_complete").wait(StackName=stack)
        print(f"[OK] Stack {stack} criada ({label})")
    except ClientError as err:
        if _code(err) != "AlreadyExistsException":
            raise
        print(f"[OK] Stack {stack} já existia ({label})")
    return stack_outputs(c["cloudformation"], stack)


def lab_certs(acm):
    """Certificados do laboratório: domínio dp-lab.example.com E tag dp-lab=true."""
    found = []
    for page in acm.get_paginator("list_certificates").paginate(**CERT_FILTERS):
        for summary in page.get("CertificateSummaryList", []):
            if summary.get("DomainName") != LAB_CERT_DOMAIN:
                continue
            tags = {t["Key"]: t.get("Value") for t in acm.list_tags_for_certificate(CertificateArn=summary["CertificateArn"]).get("Tags", [])}
            if tags.get("dp-lab") == "true":
                found.append(summary["CertificateArn"])
    return found


def import_lab_cert(c):
    """DP.11: certificado autoassinado de 10 dias. Importar no ACM é grátis."""
    if lab_certs(c["acm"]):
        print(f"[OK] Certificado {LAB_CERT_DOMAIN} já existia")
        return
    with tempfile.TemporaryDirectory() as tmp:
        key, crt = os.path.join(tmp, "key.pem"), os.path.join(tmp, "cert.pem")
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "10", "-subj", f"/CN={LAB_CERT_DOMAIN}",
                            "-keyout", key, "-out", crt], check=True, capture_output=True)
            with open(crt, "rb") as f_crt, open(key, "rb") as f_key:
                certificate, private_key = f_crt.read(), f_key.read()
        except (OSError, subprocess.CalledProcessError) as err:
            print(f"[WARN] Sem o openssl não deu para gerar o certificado do DP.11 ({err}); o resto do laboratório segue")
            return
    c["acm"].import_certificate(Certificate=certificate, PrivateKey=private_key, Tags=LAB_TAGS)
    print(f"[OK] Certificado {LAB_CERT_DOMAIN} importado no ACM (vence em 10 dias)")


def setup(c, stack, with_rds=False):
    outputs = create_stack(c, stack, TEMPLATE, "laboratório")
    for key, value in outputs.items():
        print(f"   {key:<22} {value}")

    # O CloudFormation não etiqueta policy IAM gerenciada: a tag de escopo entra aqui (DP.16).
    if outputs.get("LabPolicyArn"):
        c["iam"].tag_policy(PolicyArn=outputs["LabPolicyArn"], Tags=LAB_TAGS)
        print("[OK] Policy IAM do lab etiquetada com dp-lab=true")

    # Um objeto pequeno para a demo do DP.2 (curl com http e com https numa URL pré-assinada).
    if outputs.get("InsecureBucketName"):
        c["s3"].put_object(Bucket=outputs["InsecureBucketName"], Key="hello.txt",
                           Body=b"Este objeto viajou com TLS.\n", ContentType="text/plain")
        print(f"[OK] hello.txt gravado em {outputs['InsecureBucketName']}")

    if outputs.get("PiiBucketName"):
        for name, body in mock_pii_files().items():
            c["s3"].put_object(Bucket=outputs["PiiBucketName"], Key=name, Body=body, ContentType="text/plain")
        print(f"[OK] Dados fictícios de PII gravados em {outputs['PiiBucketName']} (para o Macie achar)")

    import_lab_cert(c)
    cost = "~US$ 1/mês pela chave KMS, ~US$ 0,40/mês pelo secret e ~US$ 0,08/mês pelo disco, proporcionais ao uso"
    if with_rds:
        print("[INFO] Criando o banco RDS (leva ~10 min; ~US$ 0,02/hora). Apague no mesmo dia com --destroy.")
        for key, value in create_stack(c, f"{stack}-rds", RDS_TEMPLATE, "banco RDS").items():
            print(f"   {key:<22} {value}")
        cost += "; banco RDS ~US$ 0,02/hora"
    print(f"[OK] Laboratório pronto. Custo: {cost}.")


def stack_buckets(cfn, stack):
    try:
        pages = cfn.get_paginator("list_stack_resources").paginate(StackName=stack)
        return [r["PhysicalResourceId"] for page in pages for r in page.get("StackResourceSummaries", [])
                if r["ResourceType"] == "AWS::S3::Bucket" and r.get("PhysicalResourceId")]
    except ClientError as err:
        if "does not exist" in str(err):
            return []
        raise


def empty_bucket(s3, bucket):
    """Apaga todos os objetos e versões; sem isso o CloudFormation não consegue apagar o bucket."""
    removed = 0
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            for start in range(0, len(batch), 1000):
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch[start:start + 1000], "Quiet": True})
                removed += len(batch[start:start + 1000])
    except ClientError as err:
        if _code(err) != "NoSuchBucket":
            raise
    print(f"[OK] Bucket {bucket} esvaziado ({removed} objeto(s))")


def _refers_to(value, meta):
    """KMSMasterKeyID/KmsMasterKeyId podem trazer o ID, o ARN ou o alias da chave."""
    if not value:
        return False
    return value in (meta["KeyId"], meta["Arn"], MODULE_ALIAS) or value.endswith(":" + MODULE_ALIAS) or value.endswith("/" + meta["KeyId"])


def module_key_users(c, meta, region):
    """Quem, fora do laboratório (que já foi apagado), ainda usa a chave do módulo.
    Na dúvida (sem permissão para ler algo), conta como em uso: a chave fica."""
    users = []
    if c["kms"].list_grants(KeyId=meta["KeyId"]).get("Grants"):
        users.append("grants na chave")
    for page in c["s3"].get_paginator("list_buckets").paginate(BucketRegion=region):
        for bucket in page.get("Buckets", []):
            mask.learn([bucket["Name"]], "bucket")  # modo gravação: bucket fora do lab vira apelido na tela
            try:
                rules = c["s3"].get_bucket_encryption(Bucket=bucket["Name"])["ServerSideEncryptionConfiguration"]["Rules"]
            except ClientError as err:
                if _code(err) in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucket"):
                    continue
                users.append(f"bucket {bucket['Name']} (não consegui ler: {_code(err)})")
                continue
            if any(_refers_to((r.get("ApplyServerSideEncryptionByDefault") or {}).get("KMSMasterKeyID"), meta) for r in rules):
                users.append(f"bucket {bucket['Name']}")
    for page in c["sqs"].get_paginator("list_queues").paginate():
        for url in page.get("QueueUrls", []) or []:
            mask.learn([url.rsplit("/", 1)[-1]], "name")  # idem para filas fora do lab
            attrs = c["sqs"].get_queue_attributes(QueueUrl=url, AttributeNames=["KmsMasterKeyId"]).get("Attributes", {})
            if _refers_to(attrs.get("KmsMasterKeyId"), meta):
                users.append(f"fila {url.rsplit('/', 1)[-1]}")
    return users


def retire_module_key(c, region):
    try:
        meta = c["kms"].describe_key(KeyId=MODULE_ALIAS)["KeyMetadata"]
    except ClientError as err:
        if _code(err) != "NotFoundException":
            raise
        print(f"[OK] {MODULE_ALIAS} não existe: nada a fazer")
        return
    if key_tags(c["kms"], meta["KeyId"]).get(MANAGED_TAG_KEY) != MANAGED_TAG_VALUE:
        print(f"[WARN] {MODULE_ALIAS} mantida: não tem a tag {MANAGED_TAG_KEY}={MANAGED_TAG_VALUE}, não foi este módulo que criou")
        return
    if meta.get("KeyState") in ("PendingDeletion", "PendingReplicaDeletion"):
        print(f"[OK] {MODULE_ALIAS} já estava agendada para exclusão")
        return
    users = module_key_users(c, meta, region)
    if users:
        print(f"[WARN] {MODULE_ALIAS} mantida: ainda em uso fora do laboratório ({', '.join(users)})")
        return
    c["kms"].delete_alias(AliasName=MODULE_ALIAS)
    c["kms"].schedule_key_deletion(KeyId=meta["KeyId"], PendingWindowInDays=PENDING_DAYS)
    print(f"[OK] {MODULE_ALIAS} ({meta['KeyId']}): exclusão agendada para daqui a {PENDING_DAYS} dias "
          "(dá para cancelar com aws kms cancel-key-deletion)")


def retire_lab_certs(c):
    found = lab_certs(c["acm"])
    for arn in found:
        try:
            c["acm"].delete_certificate(CertificateArn=arn)
            print(f"[OK] Certificado {LAB_CERT_DOMAIN} apagado")
        except ClientError as err:
            print(f"[WARN] Certificado {LAB_CERT_DOMAIN} mantido ({_code(err)})")
    if not found:
        print(f"[OK] Certificado {LAB_CERT_DOMAIN} não existe: nada a fazer")


def retire_org_policy(c, spec):
    """Remove a SCP/RCP do módulo, só se foi este módulo que criou (tag ManagedBy). Só a conta de gerenciamento enxerga."""
    org, label, name = c["organizations"], spec["label"], spec["name"]
    try:
        found = next((p for page in org.get_paginator("list_policies").paginate(Filter=spec["type"])
                      for p in page.get("Policies", []) if p["Name"] == name), None)
        if not found:
            print(f"[OK] {label} {name} não existe: nada a fazer")
            return
        tags = {t["Key"]: t["Value"] for t in org.list_tags_for_resource(ResourceId=found["Id"]).get("Tags", [])}
        if tags.get(MANAGED_TAG_KEY) != MANAGED_TAG_VALUE:
            print(f"[WARN] {label} {name} mantida: não tem a tag {MANAGED_TAG_KEY}={MANAGED_TAG_VALUE}")
            return
        for page in org.get_paginator("list_targets_for_policy").paginate(PolicyId=found["Id"]):
            for target in page.get("Targets", []):
                org.detach_policy(PolicyId=found["Id"], TargetId=target["TargetId"])
                print(f"[OK] {label} {name} desanexada de {target['Name']}")
        org.delete_policy(PolicyId=found["Id"])
        print(f"[OK] {label} {name} apagada")
    except ClientError as err:
        print(f"[INFO] {label} {name}: sem acesso à organização ({_code(err)}); se foi criada, apague na conta de gerenciamento")


def destroy(c, stack, region):
    for name in (f"{stack}-rds", stack):
        for bucket in stack_buckets(c["cloudformation"], name):
            empty_bucket(c["s3"], bucket)
        if describe_stack(c["cloudformation"], name):
            c["cloudformation"].delete_stack(StackName=name)
            c["cloudformation"].get_waiter("stack_delete_complete").wait(StackName=name)
            print(f"[OK] Stack {name} removida")
        else:
            print(f"[OK] Stack {name} não existe")
    print(f"     (a chave do lab fica {PENDING_DAYS} dias em PendingDeletion)")
    retire_lab_certs(c)
    retire_module_key(c, region)
    for spec in ORG_POLICIES.values():
        retire_org_policy(c, spec)
    print("O Macie e a criptografia padrão do EBS não foram tocados. Se você os ligou, desligue quando quiser "
          "(o EBS padrão ligado é seguro e pode ficar).")


# ---- --list: só leitura ----------------------------------------------------------

WHAT = (
    ("DP.1 / DP.2 / DP.17", "bucket dp-lab-insecure-*", "SSE-S3, sem regra de TLS e sem Block Public Access", "AUTO"),
    ("DP.1 / DP.2", "bucket dp-lab-exception-*", "mesmos problemas, mas com dp-exception e dono", "EXCEPTION"),
    ("DP.8 / DP.15", "bucket dp-lab-pii-*", "dados fictícios que parecem PII (em conformidade; o Macie é quem acha)", "MANUAL"),
    ("DP.3", "chave alias/dp-lab-no-rotation", "chave do cliente sem rotação", "AUTO"),
    ("DP.6", "secret dp-lab/demo-app/db-password", "valor de mentira, sem rotação", "MANUAL"),
    ("DP.7 / DP.10", "fila dp-lab-orders", "sem criptografia e sem TLS obrigatório", "AUTO"),
    ("DP.11", f"certificado {LAB_CERT_DOMAIN}", "autoassinado, vence em 10 dias", "MANUAL"),
    ("DP.12", "disco EBS dp-lab-data-disk", "1 GB sem cifra", "MANUAL"),
    ("DP.14", "banco RDS dp-lab-db (--with-rds)", "storage sem cifra", "MANUAL"),
    ("DP.16", "policy IAM LabDataAdmin", "s3:*, kms:* e secretsmanager:* em Resource \"*\"", "MANUAL"),
    ("DP.9", f"SCP {ORG_POLICIES['scp']['name']}", "EBS e RDS sem cifra; criada pelo remediate e anexada à OU do mapa (conta de gerenciamento)", "AUTO"),
    ("DP.18", f"RCP {ORG_POLICIES['rcp']['name']}", "TLS e só acesso de dentro da organização; criada pelo remediate (conta de gerenciamento)", "AUTO"),
    ("DP.13", "EBS cifrado por padrão", "ligado pelo remediate na região", "AUTO"),
    ("DP.8 / DP.15", "Amazon Macie", "nunca é ligado pelo lab: decisão de custo", "MANUAL"),
)


def _safe(label, fn):
    try:
        return fn()
    except ClientError as err:
        return f"(sem acesso: {_code(err)})"


def lab_list(c, stack, region, account_id):
    """Mostra na tela o que o laboratório criou e o estado atual. Não altera nada."""
    print(f"Conta {account_id} · região {region}\n")
    print("O que o laboratório cria (e o que o remediate faz com cada item):")
    for control, resource, problem, decision in WHAT:
        print(f"  {control:<20} {decision:<10} {resource:<38} {problem}")

    print("\nO que existe agora:")
    for name in (stack, f"{stack}-rds"):
        found = describe_stack(c["cloudformation"], name)
        if not found:
            print(f"  stack {name}: não existe")
            continue
        print(f"  stack {name}: {found['StackStatus']}")
        pages = c["cloudformation"].get_paginator("list_stack_resources").paginate(StackName=name)
        for page in pages:
            for r in page.get("StackResourceSummaries", []):
                print(f"     {r['ResourceType']:<32} {r.get('PhysicalResourceId', '')}")
    print(f"  certificado {LAB_CERT_DOMAIN}: " + str(_safe("acm", lambda: "existe" if lab_certs(c["acm"]) else "não existe")))
    print("  chave alias/dp-control-plane: " + str(_safe("kms", lambda: _module_key_state(c))))
    print("  EBS cifrado por padrão: " + str(_safe("ec2", lambda: "ligado" if c["ec2"].get_ebs_encryption_by_default()["EbsEncryptionByDefault"] else "desligado")))
    for spec in ORG_POLICIES.values():
        print(f"  {spec['label']} {spec['name']}: " + str(_safe("organizations", lambda spec=spec: _org_policy_state(c, spec))))
    print("  Macie: " + str(_safe("macie2", lambda: macie_status(c["macie2"]))))
    print("\nPróximo passo: 00 (scan) -> 01 (plan) -> 02 (remediate). Para desfazer: --destroy.")


def _module_key_state(c):
    try:
        meta = c["kms"].describe_key(KeyId=MODULE_ALIAS)["KeyMetadata"]
    except ClientError as err:
        if _code(err) == "NotFoundException":
            return "não existe"
        raise
    return meta["KeyState"]


def _org_policy_state(c, spec):
    org = c["organizations"]
    for page in org.get_paginator("list_policies").paginate(Filter=spec["type"]):
        for p in page.get("Policies", []):
            if p["Name"] == spec["name"]:
                names = [t["Name"] for pg in org.get_paginator("list_targets_for_policy").paginate(PolicyId=p["Id"])
                         for t in pg.get("Targets", [])]
                return "anexada a " + ", ".join(names) if names else "existe, sem anexo"
    return "não existe"


def main():
    mask.setup(keep_prefixes=LAB_PREFIXES)  # modo gravação: antes do argparse, que não conhece --no-mask
    parser = argparse.ArgumentParser(description="Data Protection Lab Setup (conta de testes)")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--profile", default=None)
    parser.add_argument("--stack-name", default="dp-control-plane-lab")
    parser.add_argument("--list", "--lists", dest="list", action="store_true",
                        help="Só mostra o que o laboratório cria e o que existe agora. Não altera nada")
    parser.add_argument("--with-rds", action="store_true", help="Cria também o banco RDS do DP.14 (~US$ 0,02/hora, ~10 min)")
    parser.add_argument("--destroy", action="store_true", help="Remove o laboratório, a SCP e a chave do módulo (se for seguro)")
    parser.add_argument("--yes", action="store_true", help="Não pede confirmação")
    args = parser.parse_args()

    sess = session(args.profile, args.region)
    c = {svc: client(sess, svc) for svc in ("sts", "s3", "kms", "sqs", "cloudformation", "iam", "ec2", "acm", "organizations", "macie2")}
    account_id = c["sts"].get_caller_identity()["Account"]

    if args.list:
        lab_list(c, args.stack_name, args.region, account_id)
        return

    if args.destroy:
        destroy(c, args.stack_name, args.region)
        return

    print(f"Conta {account_id} · região {args.region}")
    print("Este setup cria recursos sem proteção de dados de propósito, todos com a tag dp-lab=true.")
    if not args.yes and input("Digite LAB para confirmar que esta é uma conta de testes: ").strip() != "LAB":
        raise SystemExit("Cancelado.")
    setup(c, args.stack_name, args.with_rds)


if __name__ == "__main__":
    main()
