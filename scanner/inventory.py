"""Inventário dos recursos (somente APIs de leitura).

Cada tipo de recurso tem duas funções:
  list_<tipo>(clients, region)       -> todos os recursos da região, com as tags
  load_<tipo>(clients, locator, ...) -> um recurso pelo locator, ao vivo (usado pelo remediate)

O locator nunca leva o número da conta (nome do bucket, KeyId, nome do secret,
nome da fila): o test-control-plane.sh anonimiza números de conta no YAML.
"""

from typing import Any, Dict, List, Optional

from botocore.exceptions import ClientError


class NotFound(Exception):
    pass


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _paginate(c, operation: str, key: str, **kwargs) -> List[Any]:
    items: List[Any] = []
    for page in c.get_paginator(operation).paginate(**kwargs):
        items.extend(page.get(key, []) or [])
    return items


# ---- S3 ---------------------------------------------------------------------

def bucket_tags(s3, name: str) -> Dict[str, str]:
    try:
        tagset = s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
    except ClientError as err:
        if _code(err) == "NoSuchTagSet":
            return {}
        if _code(err) in ("NoSuchBucket", "404"):
            raise NotFound(name)
        raise
    return {t["Key"]: t["Value"] for t in tagset}


def list_buckets(clients, region: str) -> List[Dict[str, Any]]:
    # Só os buckets da região do scan: a chave KMS do DP.1 precisa estar na mesma região do bucket.
    buckets = _paginate(clients["s3"], "list_buckets", "Buckets", BucketRegion=region)
    result = []
    for b in buckets:
        try:
            tags = bucket_tags(clients["s3"], b["Name"])
        except (ClientError, NotFound):
            tags = {}  # sem conseguir ler as tags, o bucket fica fora do escopo (o lado seguro)
        result.append({"locator": b["Name"], "name": b["Name"], "tags": tags})
    return result


def load_bucket(clients, locator: str, region: str) -> Dict[str, Any]:
    return {"locator": locator, "name": locator, "tags": bucket_tags(clients["s3"], locator)}


# ---- KMS --------------------------------------------------------------------

def key_tags(kms, key_id: str) -> Dict[str, str]:
    tags = _paginate(kms, "list_resource_tags", "Tags", KeyId=key_id)
    return {t["TagKey"]: t["TagValue"] for t in tags}


def _key(kms, key_id: str) -> Optional[Dict[str, Any]]:
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    if meta.get("KeyManager") != "CUSTOMER":
        return None  # chaves gerenciadas pela AWS (aws/s3, aws/sqs...) não são nossas
    # O nome mostrado é o alias (mais fácil de ler na tela); o locator continua sendo o KeyId.
    aliases = [a["AliasName"] for a in _paginate(kms, "list_aliases", "Aliases", KeyId=meta["KeyId"])]
    return {"locator": meta["KeyId"], "name": aliases[0] if aliases else meta["KeyId"], "meta": meta,
            "tags": key_tags(kms, meta["KeyId"])}


def list_keys(clients, region: str) -> List[Dict[str, Any]]:
    keys = []
    for entry in _paginate(clients["kms"], "list_keys", "Keys"):
        try:
            key = _key(clients["kms"], entry["KeyId"])
        except ClientError:
            continue  # key policy que não confia na conta: não dá para ler, fica fora do escopo
        if key:
            keys.append(key)
    return keys


def load_key(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        key = _key(clients["kms"], locator)
    except ClientError as err:
        if _code(err) == "NotFoundException":
            raise NotFound(locator)
        raise
    if not key:
        raise NotFound(locator)
    return key


# ---- Secrets Manager --------------------------------------------------------

def _secret(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {"locator": meta["Name"], "name": meta["Name"], "meta": meta,
            "tags": {t["Key"]: t["Value"] for t in meta.get("Tags", []) or []}}


def list_secrets(clients, region: str) -> List[Dict[str, Any]]:
    return [_secret(s) for s in _paginate(clients["secretsmanager"], "list_secrets", "SecretList")]


def load_secret(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        meta = clients["secretsmanager"].describe_secret(SecretId=locator)
    except ClientError as err:
        if _code(err) == "ResourceNotFoundException":
            raise NotFound(locator)
        raise
    return _secret(meta)


# ---- SQS --------------------------------------------------------------------

def _queue(sqs, url: str) -> Dict[str, Any]:
    tags = sqs.list_queue_tags(QueueUrl=url).get("Tags", {}) or {}
    name = url.rstrip("/").rsplit("/", 1)[-1]
    return {"locator": name, "name": name, "url": url, "tags": tags}


def list_queues(clients, region: str) -> List[Dict[str, Any]]:
    return [_queue(clients["sqs"], url) for url in _paginate(clients["sqs"], "list_queues", "QueueUrls")]


def load_queue(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        url = clients["sqs"].get_queue_url(QueueName=locator)["QueueUrl"]
    except ClientError as err:
        if _code(err) in ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"):
            raise NotFound(locator)
        raise
    return _queue(clients["sqs"], url)


# ---- EBS ----------------------------------------------------------------------

def _volume(v: Dict[str, Any]) -> Dict[str, Any]:
    tags = {t["Key"]: t["Value"] for t in v.get("Tags", []) or []}
    return {"locator": v["VolumeId"], "name": tags.get("Name") or v["VolumeId"], "meta": v, "tags": tags}


def list_volumes(clients, region: str) -> List[Dict[str, Any]]:
    return [_volume(v) for v in _paginate(clients["ec2"], "describe_volumes", "Volumes")]


def load_volume(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        found = clients["ec2"].describe_volumes(VolumeIds=[locator]).get("Volumes", [])
    except ClientError as err:
        if _code(err) == "InvalidVolume.NotFound":
            raise NotFound(locator)
        raise
    if not found:
        raise NotFound(locator)
    return _volume(found[0])


# ---- RDS ----------------------------------------------------------------------

def _db(d: Dict[str, Any]) -> Dict[str, Any]:
    return {"locator": d["DBInstanceIdentifier"], "name": d["DBInstanceIdentifier"], "meta": d,
            "tags": {t["Key"]: t["Value"] for t in d.get("TagList", []) or []}}


def list_dbs(clients, region: str) -> List[Dict[str, Any]]:
    return [_db(d) for d in _paginate(clients["rds"], "describe_db_instances", "DBInstances")]


def load_db(clients, locator: str, region: str) -> Dict[str, Any]:
    try:
        found = clients["rds"].describe_db_instances(DBInstanceIdentifier=locator).get("DBInstances", [])
    except ClientError as err:
        if _code(err) == "DBInstanceNotFound":
            raise NotFound(locator)
        raise
    if not found:
        raise NotFound(locator)
    return _db(found[0])


# ---- ACM ----------------------------------------------------------------------
# O locator é só o UUID do certificado (o ARN leva o número da conta).

# Sem estes filtros o ACM só lista certificados RSA_2048 (e alguns status). Aqui entra tudo.
CERT_FILTERS = {
    "CertificateStatuses": ["PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT", "REVOKED", "FAILED"],
    "Includes": {"keyTypes": ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]},
}


def _cert(acm, arn: str) -> Dict[str, Any]:
    meta = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    tags = {t["Key"]: t.get("Value", "") for t in acm.list_tags_for_certificate(CertificateArn=arn).get("Tags", []) or []}
    uuid = arn.rsplit("/", 1)[-1]
    return {"locator": uuid, "name": meta.get("DomainName") or uuid, "meta": meta, "tags": tags}


def list_certs(clients, region: str) -> List[Dict[str, Any]]:
    summaries = _paginate(clients["acm"], "list_certificates", "CertificateSummaryList", **CERT_FILTERS)
    return [_cert(clients["acm"], s["CertificateArn"]) for s in summaries]


def load_cert(clients, locator: str, region: str) -> Dict[str, Any]:
    for s in _paginate(clients["acm"], "list_certificates", "CertificateSummaryList", **CERT_FILTERS):
        if s["CertificateArn"].endswith("/" + locator):
            return _cert(clients["acm"], s["CertificateArn"])
    raise NotFound(locator)


# ---- IAM (policies gerenciadas pelo cliente) ----------------------------------

def _policy(iam, meta: Dict[str, Any]) -> Dict[str, Any]:
    tags = {t["Key"]: t["Value"] for t in iam.list_policy_tags(PolicyArn=meta["Arn"]).get("Tags", []) or []}
    version = iam.get_policy_version(PolicyArn=meta["Arn"], VersionId=meta["DefaultVersionId"])["PolicyVersion"]
    return {"locator": meta["PolicyName"], "name": meta["PolicyName"], "meta": meta,
            "document": version.get("Document") or {}, "tags": tags}


def list_iam_policies(clients, region: str) -> List[Dict[str, Any]]:
    return [_policy(clients["iam"], p) for p in _paginate(clients["iam"], "list_policies", "Policies", Scope="Local")]


def load_iam_policy(clients, locator: str, region: str) -> Dict[str, Any]:
    for p in _paginate(clients["iam"], "list_policies", "Policies", Scope="Local"):
        if p["PolicyName"] == locator:
            return _policy(clients["iam"], p)
    raise NotFound(locator)


# ---- Conta (controles regionais, sem recurso nem tags) ------------------------

def list_account(clients, region: str) -> List[Dict[str, Any]]:
    return [{"locator": None, "name": f"conta · {region}", "tags": {}}]


def load_account(clients, locator, region: str) -> Dict[str, Any]:
    return list_account(clients, region)[0]


KINDS = {
    "bucket": {"type": "AWS::S3::Bucket", "list": list_buckets, "load": load_bucket},
    "key": {"type": "AWS::KMS::Key", "list": list_keys, "load": load_key},
    "secret": {"type": "AWS::SecretsManager::Secret", "list": list_secrets, "load": load_secret},
    "queue": {"type": "AWS::SQS::Queue", "list": list_queues, "load": load_queue},
    "volume": {"type": "AWS::EC2::Volume", "list": list_volumes, "load": load_volume},
    "db": {"type": "AWS::RDS::DBInstance", "list": list_dbs, "load": load_db},
    "cert": {"type": "AWS::CertificateManager::Certificate", "list": list_certs, "load": load_cert},
    "iampolicy": {"type": "AWS::IAM::ManagedPolicy", "list": list_iam_policies, "load": load_iam_policy},
    "account": {"type": "AWS::::Account", "list": list_account, "load": load_account},
}
