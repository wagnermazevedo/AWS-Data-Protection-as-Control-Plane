"""Conta AWS em memória para testes offline: S3, KMS, Secrets Manager, SQS, Macie, STS,
Organizations, EC2 (EBS), RDS, ACM e IAM.

Cada chamada é validada contra o modelo oficial do botocore (nome da operação,
parâmetros obrigatórios e tipos), então um parâmetro errado no código quebra
o teste do mesmo jeito que quebraria na AWS.

World() monta o mesmo cenário do lab_insecure/dataprotection-lab.yaml, mais
recursos "de produção" sem a tag dp-lab, que o módulo nunca pode tocar.
"""

import copy
import itertools
import json
from datetime import datetime, timedelta, timezone

import botocore.session
from botocore.exceptions import ClientError
from botocore.validate import validate_parameters

ACCOUNT = "210987654321"
REGION = "us-east-1"
_BOTO = botocore.session.get_session()
_REAL = {}
_ids = itertools.count(1)

LAB = {"dp-lab": "true", "Environment": "lab"}
INSECURE, EXCEPTION, PROD_BUCKET = "dp-lab-insecure-1a2b3c4d", "dp-lab-exception-1a2b3c4d", "prod-invoices"
PII_BUCKET = "dp-lab-pii-1a2b3c4d"
LAB_KEY, PROD_KEY, AWS_KEY = "1111aaaa-0000-4000-8000-00000000000a", "2222bbbb-0000-4000-8000-00000000000b", "3333cccc-0000-4000-8000-00000000000c"
SECRET, PROD_SECRET = "dp-lab/demo-app/db-password", "prod/payments/api-key"
QUEUE, PROD_QUEUE = "dp-lab-orders", "prod-orders"
LAB_VOLUME, PROD_VOLUME = "vol-0a1b2c3d4e5f60001", "vol-0a1b2c3d4e5f60002"
LAB_DB, PROD_DB = "dp-lab-db", "prod-db"
LAB_CERT, PROD_CERT = "aaaaaaaa-1111-4222-8333-444444444441", "bbbbbbbb-1111-4222-8333-444444444442"
LAB_POLICY, PROD_POLICY = "dp-control-plane-lab-LabDataAdmin-1A2B3C", "prod-app-policy"
OU_ID, OU_NAME = "ou-ab12-cdef3456", "SCP-Lab"
ROOT_ID = "r-ab12"
ORG_ID = "o-abcd123456"


def _err(code, msg="fake"):
    return ClientError({"Error": {"Code": code, "Message": msg}}, "op")


def root_policy():
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "EnableIAMPolicies", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
        "Action": "kms:*", "Resource": "*"}]})


class _Paginator:
    def __init__(self, fn):
        self.fn = fn

    def paginate(self, PaginationConfig=None, **kwargs):  # noqa: N803
        yield self.fn(**kwargs)


class FakeService:
    service = ""

    def __init__(self, world):
        self.world = world
        if self.service not in _REAL:
            _REAL[self.service] = _BOTO.create_client(self.service, region_name=REGION,
                                                      aws_access_key_id="x", aws_secret_access_key="x")
        self._real = _REAL[self.service]
        self._model = _BOTO.get_service_model(self.service)

    def _check(self, name, params):
        op = self._model.operation_model(self._real.meta.method_to_api_mapping[name])
        if op.input_shape is not None:
            validate_parameters(params, op.input_shape)
        elif params:
            raise AssertionError(f"{name} não aceita parâmetros")
        self.world.calls.append((self.service, name, params))

    def get_paginator(self, name):
        assert self._real.can_paginate(name), f"{name} não é paginável"
        return _Paginator(getattr(self, name))


class FakeS3(FakeService):
    service = "s3"

    def _bucket(self, name):
        if name not in self.world.buckets:
            raise _err("NoSuchBucket")
        return self.world.buckets[name]

    def list_buckets(self, **kw):
        self._check("list_buckets", kw)
        return {"Buckets": [{"Name": n, "BucketRegion": REGION} for n in self.world.buckets]}

    def get_bucket_tagging(self, **kw):
        self._check("get_bucket_tagging", kw)
        tags = self._bucket(kw["Bucket"])["tags"]
        if not tags:
            raise _err("NoSuchTagSet")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]}

    def get_bucket_encryption(self, **kw):
        self._check("get_bucket_encryption", kw)
        enc = self._bucket(kw["Bucket"])["encryption"]
        if not enc:
            raise _err("ServerSideEncryptionConfigurationNotFoundError")
        return {"ServerSideEncryptionConfiguration": copy.deepcopy(enc)}

    def put_bucket_encryption(self, **kw):
        self._check("put_bucket_encryption", kw)
        self._bucket(kw["Bucket"])["encryption"] = copy.deepcopy(kw["ServerSideEncryptionConfiguration"])
        return {}

    def get_public_access_block(self, **kw):
        self._check("get_public_access_block", kw)
        pab = self._bucket(kw["Bucket"])["pab"]
        if pab is None:
            raise _err("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": dict(pab)}

    def put_public_access_block(self, **kw):
        self._check("put_public_access_block", kw)
        self._bucket(kw["Bucket"])["pab"] = dict(kw["PublicAccessBlockConfiguration"])
        return {}

    def get_bucket_policy(self, **kw):
        self._check("get_bucket_policy", kw)
        policy = self._bucket(kw["Bucket"])["policy"]
        if not policy:
            raise _err("NoSuchBucketPolicy")
        return {"Policy": policy}

    def put_bucket_policy(self, **kw):
        self._check("put_bucket_policy", kw)
        json.loads(kw["Policy"])  # a AWS recusa JSON inválido
        self._bucket(kw["Bucket"])["policy"] = kw["Policy"]
        return {}


class FakeKMS(FakeService):
    service = "kms"

    def _key(self, key_id):
        if key_id.startswith("alias/"):
            key_id = self.world.aliases.get(key_id)
        if key_id and key_id.startswith("arn:"):
            key_id = key_id.rsplit("/", 1)[-1]
        if key_id not in self.world.keys:
            raise _err("NotFoundException")
        return self.world.keys[key_id]

    def list_keys(self, **kw):
        self._check("list_keys", kw)
        return {"Keys": [{"KeyId": k} for k in self.world.keys]}

    def describe_key(self, **kw):
        self._check("describe_key", kw)
        return {"KeyMetadata": copy.deepcopy(self._key(kw["KeyId"])["meta"])}

    def list_resource_tags(self, **kw):
        self._check("list_resource_tags", kw)
        return {"Tags": [{"TagKey": k, "TagValue": v} for k, v in self._key(kw["KeyId"])["tags"].items()]}

    def get_key_rotation_status(self, **kw):
        self._check("get_key_rotation_status", kw)
        return {"KeyRotationEnabled": self._key(kw["KeyId"])["rotation"]}

    def enable_key_rotation(self, **kw):
        self._check("enable_key_rotation", kw)
        key = self._key(kw["KeyId"])
        if key["meta"]["KeyManager"] != "CUSTOMER":
            raise _err("AccessDeniedException")
        key["rotation"] = True
        return {}

    def get_key_policy(self, **kw):
        self._check("get_key_policy", kw)
        return {"Policy": self._key(kw["KeyId"])["policy"], "PolicyName": "default"}

    def create_key(self, **kw):
        self._check("create_key", kw)
        key_id = f"9999{next(_ids):04d}-0000-4000-8000-00000000099f"
        self.world.add_key(key_id, {t["TagKey"]: t["TagValue"] for t in kw.get("Tags", [])})
        return {"KeyMetadata": copy.deepcopy(self.world.keys[key_id]["meta"])}

    def list_aliases(self, **kw):
        self._check("list_aliases", kw)
        key_id = self._key(kw["KeyId"])["meta"]["KeyId"]
        return {"Aliases": [{"AliasName": a, "TargetKeyId": k} for a, k in self.world.aliases.items() if k == key_id]}

    def create_alias(self, **kw):
        self._check("create_alias", kw)
        if kw["AliasName"] in self.world.aliases:
            raise _err("AlreadyExistsException")
        self.world.aliases[kw["AliasName"]] = kw["TargetKeyId"]
        return {}


class FakeSecrets(FakeService):
    service = "secretsmanager"

    def _meta(self, name):
        s = self.world.secrets[name]
        return {"ARN": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{name}-AbCdEf", "Name": name,
                "RotationEnabled": s["rotation"], "Tags": [{"Key": k, "Value": v} for k, v in s["tags"].items()]}

    def list_secrets(self, **kw):
        self._check("list_secrets", kw)
        return {"SecretList": [self._meta(n) for n in self.world.secrets]}

    def describe_secret(self, **kw):
        self._check("describe_secret", kw)
        if kw["SecretId"] not in self.world.secrets:
            raise _err("ResourceNotFoundException")
        return self._meta(kw["SecretId"])

    def get_secret_value(self, **kw):  # o scan nunca pode chamar isto
        self._check("get_secret_value", kw)
        raise AssertionError("o módulo nunca lê o valor de um secret")


class FakeSQS(FakeService):
    service = "sqs"

    @staticmethod
    def url(name):
        return f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{name}"

    def _queue(self, url):
        name = url.rsplit("/", 1)[-1]
        if name not in self.world.queues:
            raise _err("AWS.SimpleQueueService.NonExistentQueue")
        return self.world.queues[name]

    def list_queues(self, **kw):
        self._check("list_queues", kw)
        return {"QueueUrls": [self.url(n) for n in self.world.queues]}

    def get_queue_url(self, **kw):
        self._check("get_queue_url", kw)
        if kw["QueueName"] not in self.world.queues:
            raise _err("AWS.SimpleQueueService.NonExistentQueue")
        return {"QueueUrl": self.url(kw["QueueName"])}

    def list_queue_tags(self, **kw):
        self._check("list_queue_tags", kw)
        return {"Tags": dict(self._queue(kw["QueueUrl"])["tags"])}

    def get_queue_attributes(self, **kw):
        self._check("get_queue_attributes", kw)
        name = kw["QueueUrl"].rsplit("/", 1)[-1]
        attrs = dict(self._queue(kw["QueueUrl"])["attrs"], QueueArn=f"arn:aws:sqs:{REGION}:{ACCOUNT}:{name}")
        return {"Attributes": {k: v for k, v in attrs.items() if k in kw.get("AttributeNames", [])}}

    def set_queue_attributes(self, **kw):
        self._check("set_queue_attributes", kw)
        attrs = self._queue(kw["QueueUrl"])["attrs"]
        attrs.update(kw["Attributes"])
        if "KmsMasterKeyId" in kw["Attributes"]:
            attrs["SqsManagedSseEnabled"] = "false"
        return {}


class FakeMacie(FakeService):
    service = "macie2"

    def get_macie_session(self, **kw):
        self._check("get_macie_session", kw)
        if self.world.macie == "DISABLED":
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "Macie is not enabled"}}, "GetMacieSession")
        return {"status": self.world.macie}

    def get_finding_statistics(self, **kw):
        self._check("get_finding_statistics", kw)
        return {"countsByGroup": [{"groupKey": k, "count": v} for k, v in self.world.macie_findings.items()]}

    def enable_macie(self, **kw):
        self._check("enable_macie", kw)
        self.world.macie = "ENABLED"
        return {}

    def update_macie_session(self, **kw):
        self._check("update_macie_session", kw)
        self.world.macie = kw["status"]
        return {}


class FakeOrg(FakeService):
    service = "organizations"

    def _management(self):
        if not self.world.org_management:
            raise _err("AccessDeniedException", "You don't have permissions to access this resource")

    def list_roots(self, **kw):
        self._check("list_roots", kw)
        self._management()
        types = [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}]
        if self.world.rcp_enabled:
            types.append({"Type": "RESOURCE_CONTROL_POLICY", "Status": "ENABLED"})
        return {"Roots": [{"Id": ROOT_ID, "Name": "Root", "PolicyTypes": types}]}

    def describe_organization(self, **kw):
        self._check("describe_organization", kw)
        self._management()
        return {"Organization": {"Id": ORG_ID}}

    def enable_policy_type(self, **kw):
        self._check("enable_policy_type", kw)
        self._management()
        if kw["PolicyType"] == "RESOURCE_CONTROL_POLICY":
            self.world.rcp_enabled = True
        return {}

    def list_organizational_units_for_parent(self, **kw):
        self._check("list_organizational_units_for_parent", kw)
        self._management()
        ous = [{"Id": OU_ID, "Name": OU_NAME}] if kw["ParentId"] == ROOT_ID else []
        return {"OrganizationalUnits": ous}

    def list_policies(self, **kw):
        self._check("list_policies", kw)
        self._management()
        return {"Policies": [{"Id": i, "Name": p["name"]} for i, p in self.world.scps.items() if p["type"] == kw["Filter"]]}

    def describe_policy(self, **kw):
        self._check("describe_policy", kw)
        p = self.world.scps[kw["PolicyId"]]
        return {"Policy": {"PolicySummary": {"Id": kw["PolicyId"], "Name": p["name"]}, "Content": p["content"]}}

    def list_targets_for_policy(self, **kw):
        self._check("list_targets_for_policy", kw)
        return {"Targets": [{"TargetId": t, "Name": OU_NAME if t == OU_ID else "Root"} for t in self.world.scps[kw["PolicyId"]]["targets"]]}

    def create_policy(self, **kw):
        self._check("create_policy", kw)
        self._management()
        json.loads(kw["Content"])
        pid = f"p-{next(_ids):08d}"
        if kw["Type"] == "RESOURCE_CONTROL_POLICY" and not self.world.rcp_enabled:
            raise _err("PolicyTypeNotEnabledException")
        self.world.scps[pid] = {"name": kw["Name"], "type": kw["Type"], "content": kw["Content"], "targets": [],
                                "tags": {t["Key"]: t["Value"] for t in kw.get("Tags", [])}}
        return {"Policy": {"PolicySummary": {"Id": pid, "Name": kw["Name"]}, "Content": kw["Content"]}}

    def update_policy(self, **kw):
        self._check("update_policy", kw)
        self.world.scps[kw["PolicyId"]]["content"] = kw["Content"]
        return {}

    def attach_policy(self, **kw):
        self._check("attach_policy", kw)
        self.world.scps[kw["PolicyId"]]["targets"].append(kw["TargetId"])
        return {}


class FakeEC2(FakeService):
    service = "ec2"

    def describe_volumes(self, **kw):
        self._check("describe_volumes", kw)
        ids = kw.get("VolumeIds")
        if ids and any(i not in self.world.volumes for i in ids):
            raise _err("InvalidVolume.NotFound")
        return {"Volumes": [copy.deepcopy(v) for i, v in self.world.volumes.items() if not ids or i in ids]}

    def get_ebs_encryption_by_default(self, **kw):
        self._check("get_ebs_encryption_by_default", kw)
        return {"EbsEncryptionByDefault": self.world.ebs_default}

    def get_ebs_default_kms_key_id(self, **kw):
        self._check("get_ebs_default_kms_key_id", kw)
        return {"KmsKeyId": self.world.ebs_default_key}

    def enable_ebs_encryption_by_default(self, **kw):
        self._check("enable_ebs_encryption_by_default", kw)
        self.world.ebs_default = True
        return {"EbsEncryptionByDefault": True}

    def modify_ebs_default_kms_key_id(self, **kw):
        self._check("modify_ebs_default_kms_key_id", kw)
        self.world.ebs_default_key = kw["KmsKeyId"]
        return {"KmsKeyId": kw["KmsKeyId"]}


class FakeRDS(FakeService):
    service = "rds"

    def describe_db_instances(self, **kw):
        self._check("describe_db_instances", kw)
        want = kw.get("DBInstanceIdentifier")
        if want and want not in self.world.dbs:
            raise _err("DBInstanceNotFound")
        return {"DBInstances": [copy.deepcopy(d) for i, d in self.world.dbs.items() if not want or i == want]}


class FakeACM(FakeService):
    service = "acm"

    def _arn(self, uuid):
        return f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{uuid}"

    def _cert(self, arn):
        uuid = arn.rsplit("/", 1)[-1]
        if uuid not in self.world.certs:
            raise _err("ResourceNotFoundException")
        return self.world.certs[uuid]

    def list_certificates(self, **kw):
        self._check("list_certificates", kw)
        return {"CertificateSummaryList": [{"CertificateArn": self._arn(u), "DomainName": c["meta"]["DomainName"]}
                                           for u, c in self.world.certs.items()]}

    def describe_certificate(self, **kw):
        self._check("describe_certificate", kw)
        return {"Certificate": copy.deepcopy(self._cert(kw["CertificateArn"])["meta"])}

    def list_tags_for_certificate(self, **kw):
        self._check("list_tags_for_certificate", kw)
        return {"Tags": [{"Key": k, "Value": v} for k, v in self._cert(kw["CertificateArn"])["tags"].items()]}


class FakeIAM(FakeService):
    service = "iam"

    def _policy(self, arn):
        name = arn.rsplit("/", 1)[-1]
        return self.world.iam_policies[name]

    def list_policies(self, **kw):
        self._check("list_policies", kw)
        return {"Policies": [{"PolicyName": n, "Arn": f"arn:aws:iam::{ACCOUNT}:policy/{n}", "DefaultVersionId": "v1",
                              "AttachmentCount": 0} for n in self.world.iam_policies]}

    def list_policy_tags(self, **kw):
        self._check("list_policy_tags", kw)
        return {"Tags": [{"Key": k, "Value": v} for k, v in self._policy(kw["PolicyArn"])["tags"].items()]}

    def get_policy_version(self, **kw):
        self._check("get_policy_version", kw)
        return {"PolicyVersion": {"Document": copy.deepcopy(self._policy(kw["PolicyArn"])["document"]), "VersionId": kw["VersionId"]}}


class FakeCloudWatch(FakeService):
    service = "cloudwatch"

    def get_metric_statistics(self, **kw):
        self._check("get_metric_statistics", kw)
        dims = {d["Name"]: d["Value"] for d in kw["Dimensions"]}
        value = self.world.bucket_metrics.get((dims["BucketName"], kw["MetricName"], dims["StorageType"]))
        points = [] if value is None else [{"Timestamp": kw["EndTime"], "Average": value, "Unit": "Bytes"}]
        return {"Datapoints": points}


class FakeSts(FakeService):
    service = "sts"

    def get_caller_identity(self, **kw):
        self._check("get_caller_identity", kw)
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/Admin", "UserId": "AIDAFAKE"}


class World:
    """Laboratório + produção. Produção não tem a tag dp-lab: o módulo não pode nem ler a configuração."""

    def __init__(self):
        self.calls = []
        self.buckets = {}
        self.keys = {}
        self.aliases = {}
        self.secrets = {}
        self.queues = {}
        self.macie = "DISABLED"
        self.macie_findings = {}
        self.bucket_metrics = {}  # (bucket, métrica, StorageType) -> valor
        self.org_management = True
        self.scps = {}
        self.rcp_enabled = False
        self.ebs_default, self.ebs_default_key = False, "alias/aws/ebs"
        self.volumes, self.dbs, self.certs, self.iam_policies = {}, {}, {}, {}

        sse_s3 = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": False}]}
        account_read = json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "AllowAccountRead", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{INSECURE}/*"}]})
        self.add_bucket(INSECURE, LAB, sse_s3, account_read, pab=None)  # DP.17: sem Block Public Access
        self.add_bucket(EXCEPTION, {**LAB, "dp-exception": "Integracao legada sem suporte a SSE-KMS ate 2026-12-31",
                                    "exception-owner": "data-platform-team"}, sse_s3)
        kms_enc = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]}
        tls = json.dumps({"Version": "2012-10-17", "Statement": [{
            "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{PII_BUCKET}", f"arn:aws:s3:::{PII_BUCKET}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})
        self.add_bucket(PII_BUCKET, {**LAB, "data-class": "mock-pii"}, kms_enc, tls)  # conforme: só serve para o Macie
        self.add_bucket(PROD_BUCKET, {}, sse_s3)

        self.add_key(LAB_KEY, LAB, rotation=False)
        self.aliases["alias/dp-lab-no-rotation"] = LAB_KEY
        self.add_key(PROD_KEY, {"Environment": "prod"}, rotation=False)
        self.add_key(AWS_KEY, {}, rotation=True, manager="AWS")
        self.aliases["alias/aws/s3"] = AWS_KEY

        self.secrets[SECRET] = {"tags": dict(LAB), "rotation": False}
        self.secrets[PROD_SECRET] = {"tags": {}, "rotation": False}
        self.queues[QUEUE] = {"tags": dict(LAB), "attrs": {"SqsManagedSseEnabled": "false"}}
        self.queues[PROD_QUEUE] = {"tags": {}, "attrs": {"SqsManagedSseEnabled": "false"}}

        self.volumes[LAB_VOLUME] = self._volume(LAB_VOLUME, {**LAB, "Name": "dp-lab-data-disk"}, encrypted=False)
        self.volumes[PROD_VOLUME] = self._volume(PROD_VOLUME, {}, encrypted=False)
        self.dbs[LAB_DB] = self._db(LAB_DB, LAB, encrypted=False)
        self.dbs[PROD_DB] = self._db(PROD_DB, {}, encrypted=False)
        now = datetime.now(timezone.utc)
        self.certs[LAB_CERT] = self._cert(LAB_CERT, "dp-lab.example.com", LAB, now + timedelta(days=10), "IMPORTED")
        self.certs[PROD_CERT] = self._cert(PROD_CERT, "prod.example.com", {}, now + timedelta(days=5), "IMPORTED")
        wide = {"Version": "2012-10-17", "Statement": [{"Sid": "Everything", "Effect": "Allow", "Action": ["s3:*", "kms:*", "secretsmanager:*"], "Resource": "*"}]}
        self.iam_policies[LAB_POLICY] = {"tags": dict(LAB), "document": wide}
        self.iam_policies[PROD_POLICY] = {"tags": {}, "document": wide}

    @staticmethod
    def _volume(vol_id, tags, encrypted):
        return {"VolumeId": vol_id, "Size": 1, "Encrypted": encrypted, "State": "available", "Attachments": [],
                "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}

    @staticmethod
    def _db(name, tags, encrypted):
        return {"DBInstanceIdentifier": name, "Engine": "mysql", "StorageEncrypted": encrypted,
                "TagList": [{"Key": k, "Value": v} for k, v in tags.items()]}

    @staticmethod
    def _cert(uuid, domain, tags, not_after, kind, algorithm="RSA_2048"):
        return {"meta": {"CertificateArn": f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{uuid}", "DomainName": domain,
                         "Status": "ISSUED", "Type": kind, "KeyAlgorithm": algorithm, "NotAfter": not_after, "InUseBy": []},
                "tags": dict(tags)}

    def add_bucket(self, name, tags, encryption=None, policy=None, pab="all"):
        full = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        self.buckets[name] = {"tags": dict(tags), "encryption": copy.deepcopy(encryption), "policy": policy,
                              "pab": dict(full) if pab == "all" else pab}

    def add_key(self, key_id, tags, rotation=False, manager="CUSTOMER", state="Enabled", policy=None):
        self.keys[key_id] = {
            "meta": {"KeyId": key_id, "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}", "KeyState": state,
                     "KeyManager": manager, "KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT",
                     "Origin": "AWS_KMS", "Enabled": state == "Enabled"},
            "tags": dict(tags), "rotation": rotation, "policy": policy or root_policy(),
        }

    def client(self, sess, service):
        cls = {"s3": FakeS3, "kms": FakeKMS, "secretsmanager": FakeSecrets, "sqs": FakeSQS,
               "macie2": FakeMacie, "sts": FakeSts, "organizations": FakeOrg, "ec2": FakeEC2,
               "rds": FakeRDS, "acm": FakeACM, "iam": FakeIAM, "cloudwatch": FakeCloudWatch}[service]
        return cls(self)

    @property
    def write_calls(self):
        reads = ("get_", "list_", "describe_")
        return [c for c in self.calls if not c[1].startswith(reads)]

    def statements(self, bucket):
        return json.loads(self.buckets[bucket]["policy"])["Statement"]
