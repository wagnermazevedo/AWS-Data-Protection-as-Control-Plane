"""Testes offline do setup do laboratório (scripts/99_dataprotection_lab_setup.py)."""

import io
import os
import runpy
import sys
import unittest
from unittest import mock

import yaml
from botocore.exceptions import ClientError

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import maskstate  # noqa: E402
from recorder import Recorder  # noqa: E402

SCRIPT = os.path.join(REPO, "scripts", "99_dataprotection_lab_setup.py")
TEMPLATE = os.path.join(REPO, "lab_insecure", "dataprotection-lab.yaml")
STACK = "dp-control-plane-lab"
INSECURE, EXCEPTION = "dp-lab-insecure-1a2b3c4d", "dp-lab-exception-1a2b3c4d"
PII = "dp-lab-pii-1a2b3c4d"
MODULE_KEY = "9999aaaa-0000-4000-8000-00000000099f"
MODULE_ARN = f"arn:aws:kms:us-east-1:210987654321:key/{MODULE_KEY}"


class CfnRecorder(Recorder):
    """A stack do RDS (<stack>-rds) só existe quando o teste pede; as respostas fixas valem para a stack principal."""

    with_rds = False

    def _gone(self, name, kw):
        self.calls.append(("cloudformation", name, kw))
        raise ClientError({"Error": {"Code": "ValidationError", "Message": f"Stack with id {kw['StackName']} does not exist"}}, name)

    def describe_stacks(self, **kw):
        if kw["StackName"].endswith("-rds") and not self.with_rds:
            self._gone("describe_stacks", kw)
        return Recorder.__getattr__(self, "describe_stacks")(**kw)

    def list_stack_resources(self, **kw):
        if kw["StackName"].endswith("-rds") and not self.with_rds:
            self._gone("list_stack_resources", kw)
        return Recorder.__getattr__(self, "list_stack_resources")(**kw)


CERT_ARN = "arn:aws:acm:us-east-1:210987654321:certificate/aaaaaaaa-1111-4222-8333-444444444441"
SCP_ID = "p-12345678"
RCP_ID = "p-87654321"
POLICY_ARN = "arn:aws:iam::210987654321:policy/dp-control-plane-lab-LabDataAdmin-1A2B3C"


def make_clients():
    cfn = CfnRecorder("cloudformation", {
        "describe_stacks": {"Stacks": [{
            "StackName": STACK, "CreationTime": "2026-10-15", "StackStatus": "CREATE_COMPLETE",
            "Outputs": [{"OutputKey": "LabPolicyArn", "OutputValue": POLICY_ARN},
                        {"OutputKey": "InsecureBucketName", "OutputValue": INSECURE},
                        {"OutputKey": "ExceptionBucketName", "OutputValue": EXCEPTION},
                        {"OutputKey": "PiiBucketName", "OutputValue": PII}]}]},
        "list_stack_resources": {"StackResourceSummaries": [
            {"LogicalResourceId": "InsecureBucket", "PhysicalResourceId": INSECURE, "ResourceType": "AWS::S3::Bucket",
             "LastUpdatedTimestamp": "2026-10-15", "ResourceStatus": "CREATE_COMPLETE"},
            {"LogicalResourceId": "ExceptionBucket", "PhysicalResourceId": EXCEPTION, "ResourceType": "AWS::S3::Bucket",
             "LastUpdatedTimestamp": "2026-10-15", "ResourceStatus": "CREATE_COMPLETE"},
            {"LogicalResourceId": "PiiBucket", "PhysicalResourceId": PII, "ResourceType": "AWS::S3::Bucket",
             "LastUpdatedTimestamp": "2026-10-15", "ResourceStatus": "CREATE_COMPLETE"},
            {"LogicalResourceId": "LabQueue", "PhysicalResourceId": "https://sqs/dp-lab-orders", "ResourceType": "AWS::SQS::Queue",
             "LastUpdatedTimestamp": "2026-10-15", "ResourceStatus": "CREATE_COMPLETE"}]},
    })
    s3 = Recorder("s3", {
        "list_object_versions": {"Versions": [{"Key": "hello.txt", "VersionId": "null"}]},
        "list_buckets": {"Buckets": [{"Name": "prod-invoices"}]},
        "get_bucket_encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}},
    })
    kms = Recorder("kms", {
        "describe_key": {"KeyMetadata": {"KeyId": MODULE_KEY, "Arn": MODULE_ARN, "KeyState": "Enabled"}},
        "list_resource_tags": {"Tags": [{"TagKey": "ManagedBy", "TagValue": "aws-data-protection-control-plane"}]},
        "list_grants": {"Grants": []},
    })
    sqs = Recorder("sqs", {
        "list_queues": {"QueueUrls": ["https://sqs.us-east-1.amazonaws.com/210987654321/prod-orders"]},
        "get_queue_attributes": {"Attributes": {"SqsManagedSseEnabled": "true"}},
    })
    sts = Recorder("sts", {"get_caller_identity": {"Account": "210987654321"}})
    acm = Recorder("acm", {
        "list_certificates": {"CertificateSummaryList": [{"CertificateArn": CERT_ARN, "DomainName": "dp-lab.example.com"}]},
        "list_tags_for_certificate": {"Tags": [{"Key": "dp-lab", "Value": "true"}]},
    })
    org = Recorder("organizations", {
        "list_policies": {"Policies": [{"Id": SCP_ID, "Name": "scp-dp-encryption-guardrail"},
                                       {"Id": RCP_ID, "Name": "rcp-dp-data-perimeter"}]},
        "list_tags_for_resource": {"Tags": [{"Key": "ManagedBy", "Value": "aws-data-protection-control-plane"}]},
        "list_targets_for_policy": {"Targets": [{"TargetId": "ou-ab12-cdef3456", "Name": "SCP-Lab"}]},
    })
    iam = Recorder("iam")
    ec2 = Recorder("ec2", {"get_ebs_encryption_by_default": {"EbsEncryptionByDefault": True}})
    macie2 = Recorder("macie2", {"get_macie_session": {"status": "ENABLED"}})
    clients = {"cloudformation": cfn, "s3": s3, "kms": kms, "sqs": sqs, "sts": sts, "acm": acm, "organizations": org,
               "iam": iam, "ec2": ec2, "macie2": macie2}
    log = []  # um registro só, na ordem em que as chamadas aconteceram
    for c in clients.values():
        c.calls = log
    return clients


class LabSetup(unittest.TestCase):
    def run_all(self, clients, *runs):
        def fake_client(sess, svc):
            if svc not in clients:
                raise AssertionError(f"o 99 não deveria nem abrir um cliente de {svc}")
            return clients[svc]
        screen = io.StringIO()
        for args in runs:
            with maskstate.isolated(), \
                 mock.patch.object(sys, "stdout", screen), mock.patch.object(sys, "stderr", screen), \
                 mock.patch("lib.aws.client", side_effect=fake_client), \
                 mock.patch("lib.aws.session", return_value=None), \
                 mock.patch.object(sys, "argv", ["99", "--region", "us-east-1", *args]):
                runpy.run_path(SCRIPT, run_name="__main__")
        return screen.getvalue()

    def calls(self, clients):
        return list(clients["sts"].calls)

    def names(self, clients):
        return [(s, n) for s, n, _ in self.calls(clients)]

    def test_template_tags_every_resource_with_dp_lab(self):
        class Loader(yaml.SafeLoader):
            pass
        Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
        with open(TEMPLATE, encoding="utf-8") as f:
            doc = yaml.load(f, Loader=Loader)  # noqa: S506 (SafeLoader com as tags do CloudFormation ignoradas)
        # A ManagedPolicy não aceita Tags no CloudFormation: o 99 etiqueta depois (testado abaixo).
        taggable = {n: r for n, r in doc["Resources"].items()
                    if r["Type"] not in ("AWS::S3::BucketPolicy", "AWS::KMS::Alias", "AWS::IAM::ManagedPolicy")}
        self.assertEqual(sorted(r["Type"] for r in taggable.values()), sorted([
            "AWS::S3::Bucket", "AWS::S3::Bucket", "AWS::S3::Bucket", "AWS::KMS::Key", "AWS::SecretsManager::Secret", "AWS::SQS::Queue",
            "AWS::EC2::Volume"]))
        self.assertFalse(doc["Resources"]["LabVolume"]["Properties"]["Encrypted"])
        self.assertEqual(doc["Resources"]["LabVolume"]["DeletionPolicy"], "Delete")
        pab = doc["Resources"]["InsecureBucket"]["Properties"]["PublicAccessBlockConfiguration"]
        self.assertFalse(any(pab.values()), "DP.17: o bucket inseguro começa sem Block Public Access")
        for name, res in taggable.items():
            tags = {t["Key"]: t["Value"] for t in res["Properties"]["Tags"]}
            self.assertEqual(tags.get("dp-lab"), "true", name)
        exc = {t["Key"]: t["Value"] for t in doc["Resources"]["ExceptionBucket"]["Properties"]["Tags"]}
        self.assertEqual(exc["exception-owner"], "data-platform-team")
        self.assertIn("dp-exception", exc)
        self.assertFalse(doc["Resources"]["LabKey"]["Properties"]["EnableKeyRotation"])
        self.assertEqual(doc["Resources"]["LabKey"]["Properties"]["PendingWindowInDays"], 7)
        self.assertFalse(doc["Resources"]["LabQueue"]["Properties"]["SqsManagedSseEnabled"])

    def test_setup_and_destroy(self):
        clients = make_clients()
        self.run_all(clients, ["--yes"], ["--destroy"])
        names = self.names(clients)
        self.assertIn(("cloudformation", "create_stack"), names)
        puts = [kw for s, n, kw in self.calls(clients) if n == "put_object"]
        self.assertEqual((puts[0]["Bucket"], puts[0]["Key"]), (INSECURE, "hello.txt"))

        emptied = [kw["Bucket"] for s, n, kw in self.calls(clients) if n == "delete_objects"]
        self.assertEqual(emptied, [INSECURE, EXCEPTION, PII])
        self.assertLess(names.index(("s3", "delete_objects")), names.index(("cloudformation", "delete_stack")),
                        "os buckets são esvaziados antes do delete da stack")
        scheduled = [kw for s, n, kw in self.calls(clients) if n == "schedule_key_deletion"]
        self.assertEqual(scheduled, [{"KeyId": MODULE_KEY, "PendingWindowInDays": 7}])
        self.assertIn(("kms", "delete_alias"), names)

    def test_setup_tags_policy_and_imports_cert(self):
        clients = make_clients()
        clients["acm"].responses["list_certificates"] = {}
        written = []

        def fake_openssl(args, **kw):
            for flag in ("-keyout", "-out"):
                path = args[args.index(flag) + 1]
                with open(path, "w", encoding="utf-8") as f:
                    f.write("PEM")
                written.append(path)
        with mock.patch("subprocess.run", side_effect=fake_openssl):
            self.run_all(clients, ["--yes"])
        calls = self.calls(clients)
        tagged = [kw for s, n, kw in calls if n == "tag_policy"]
        self.assertEqual(tagged[0]["PolicyArn"], POLICY_ARN)
        self.assertIn({"Key": "dp-lab", "Value": "true"}, tagged[0]["Tags"])
        imported = [kw for s, n, kw in calls if n == "import_certificate"]
        self.assertEqual(len(imported), 1)
        self.assertIn({"Key": "dp-lab", "Value": "true"}, imported[0]["Tags"])
        creates = [kw for s, n, kw in calls if n == "create_stack"]
        self.assertEqual([c["StackName"] for c in creates], [STACK])
        self.assertEqual(creates[0]["Capabilities"], ["CAPABILITY_IAM"])

    def test_setup_writes_mock_pii_only_to_the_pii_bucket(self):
        clients = make_clients()
        self.run_all(clients, ["--yes"])
        puts = {kw["Key"]: kw for s, n, kw in self.calls(clients) if n == "put_object" and kw["Bucket"] == PII}
        self.assertEqual(sorted(puts), ["LEIA-ME.txt", "clientes-teste.csv", "notas-suporte.txt"])
        body = puts["clientes-teste.csv"]["Body"].decode()
        self.assertIn("111.444.777-35", body)           # CPF de teste com dígitos verificadores válidos
        self.assertIn("4111 1111 1111 1111", body)      # cartão público de teste
        self.assertNotIn("@gmail", body + puts["notas-suporte.txt"]["Body"].decode())
        self.assertTrue(all("example.com" in line for line in body.splitlines()[1:] if "@" in line))
        self.assertIn(b"FICTICIOS", puts["LEIA-ME.txt"]["Body"])
        self.assertEqual([kw["Key"] for s, n, kw in self.calls(clients) if n == "put_object" and kw["Bucket"] == INSECURE], ["hello.txt"])

    def test_cpf_generator_is_valid(self):
        mod = runpy.run_path(SCRIPT)
        for base in ("111444777", "222333444", "333222111"):
            n = mod["cpf"](base).replace(".", "").replace("-", "")
            for size in (9, 10):
                total = sum(int(d) * w for d, w in zip(n[:size], range(size + 1, 1, -1)))
                self.assertEqual(int(n[size]), (total * 10 % 11) % 10)

    def test_setup_without_openssl_still_finishes(self):
        clients = make_clients()
        clients["acm"].responses["list_certificates"] = {}
        with mock.patch("subprocess.run", side_effect=FileNotFoundError("openssl")):
            out = self.run_all(clients, ["--yes"])
        self.assertNotIn("import_certificate", [n for _, n in self.names(clients)])
        self.assertIn("Sem o openssl", out)
        self.assertIn("Laboratório pronto", out)

    def test_with_rds_creates_second_stack_and_destroy_removes_it(self):
        clients = make_clients()
        clients["cloudformation"].with_rds = True
        self.run_all(clients, ["--yes", "--with-rds"], ["--destroy"])
        calls = self.calls(clients)
        self.assertEqual([kw["StackName"] for s, n, kw in calls if n == "create_stack"], [STACK, f"{STACK}-rds"])
        self.assertEqual([kw["StackName"] for s, n, kw in calls if n == "delete_stack"], [f"{STACK}-rds", STACK])

    def test_destroy_removes_managed_scp_and_lab_cert(self):
        clients = make_clients()
        self.run_all(clients, ["--destroy"])
        calls = self.calls(clients)
        self.assertEqual([kw["CertificateArn"] for s, n, kw in calls if n == "delete_certificate"], [CERT_ARN])
        self.assertEqual([kw for s, n, kw in calls if n == "detach_policy"],
                         [{"PolicyId": SCP_ID, "TargetId": "ou-ab12-cdef3456"}, {"PolicyId": RCP_ID, "TargetId": "ou-ab12-cdef3456"}])
        self.assertEqual([kw for s, n, kw in calls if n == "delete_policy"], [{"PolicyId": SCP_ID}, {"PolicyId": RCP_ID}])
        names = [n for _, n in self.names(clients)]
        self.assertNotIn("disable_ebs_encryption_by_default", names)
        self.assertNotIn("disable_macie", names)

    def test_destroy_keeps_scp_without_managed_tag_and_cert_without_lab_tag(self):
        clients = make_clients()
        clients["organizations"].responses["list_tags_for_resource"] = {"Tags": []}
        clients["acm"].responses["list_tags_for_certificate"] = {"Tags": []}
        self.run_all(clients, ["--destroy"])
        names = [n for _, n in self.names(clients)]
        for write in ("detach_policy", "delete_policy", "delete_certificate"):
            self.assertNotIn(write, names)

    def test_destroy_survives_member_account_without_organizations_access(self):
        clients = make_clients()
        clients["organizations"].errors["list_policies"] = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "ListPolicies")
        out = self.run_all(clients, ["--destroy"])
        self.assertIn("sem acesso à organização", out)

    def test_list_is_read_only(self):
        clients = make_clients()
        out = self.run_all(clients, ["--list"])
        self.assertIn("DP.12", out)
        self.assertIn("EBS cifrado por padrão: ligado", out)
        self.assertIn("SCP scp-dp-encryption-guardrail: anexada a SCP-Lab", out)
        self.assertIn("RCP rcp-dp-data-perimeter: anexada a SCP-Lab", out)
        self.assertIn("Macie: ENABLED", out)
        reads = ("get_", "list_", "describe_")
        writes = [n for _, n in self.names(clients) if not n.startswith(reads)]
        self.assertEqual(writes, [])

    def test_lists_alias_does_the_same(self):
        clients = make_clients()
        self.assertIn("O que o laboratório cria", self.run_all(clients, ["--lists"]))

    def test_destroy_keeps_key_without_managed_tag(self):
        clients = make_clients()
        clients["kms"].responses["list_resource_tags"] = {"Tags": []}
        self.run_all(clients, ["--destroy"])
        names = [n for _, n in self.names(clients)]
        self.assertNotIn("schedule_key_deletion", names)
        self.assertNotIn("delete_alias", names)

    def test_destroy_keeps_key_used_outside_the_lab(self):
        for service, response in (
            ("s3", {"get_bucket_encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": MODULE_ARN}}]}}}),
            ("sqs", {"get_queue_attributes": {"Attributes": {"KmsMasterKeyId": "alias/dp-control-plane"}}}),
            ("kms", {"list_grants": {"Grants": [{"GrantId": "g-1"}]}}),
        ):
            clients = make_clients()
            clients[service].responses.update(response)
            self.run_all(clients, ["--destroy"])
            self.assertNotIn("schedule_key_deletion", [n for _, n in self.names(clients)], service)

    def test_destroy_without_module_key_or_stack(self):
        clients = make_clients()
        clients["kms"].errors["describe_key"] = ClientError({"Error": {"Code": "NotFoundException", "Message": "x"}}, "DescribeKey")
        clients["cloudformation"].errors["describe_stacks"] = ClientError(
            {"Error": {"Code": "ValidationError", "Message": f"Stack with id {STACK} does not exist"}}, "DescribeStacks")
        clients["cloudformation"].errors["list_stack_resources"] = clients["cloudformation"].errors["describe_stacks"]
        self.run_all(clients, ["--destroy"])
        names = [n for _, n in self.names(clients)]
        for write in ("delete_stack", "schedule_key_deletion", "delete_objects"):
            self.assertNotIn(write, names)

    def test_setup_requires_confirmation(self):
        clients = make_clients()
        with mock.patch("builtins.input", return_value="nao"), self.assertRaises(SystemExit):
            self.run_all(clients, [])
        self.assertNotIn("create_stack", [n for _, n in self.names(clients)])


if __name__ == "__main__":
    unittest.main()
