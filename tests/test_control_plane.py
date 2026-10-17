"""Testes offline do ciclo scan -> plan -> remediate.

Rodar: python3 -m unittest discover -s tests -v
"""

import glob
import io
import json
import os
import runpy
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes import (ACCOUNT, EXCEPTION, INSECURE, LAB, LAB_CERT, LAB_DB, LAB_KEY, LAB_POLICY, LAB_VOLUME,  # noqa: E402
                   OU_ID, PII_BUCKET, PROD_BUCKET, PROD_KEY, PROD_QUEUE, PROD_SECRET, QUEUE, SECRET, World)
from lib.io import load_yaml  # noqa: E402
import maskstate  # noqa: E402

RULES = os.path.join(REPO, "config", "protection_map.yaml")
MANAGED = {"ManagedBy": "aws-data-protection-control-plane"}


class Runner:
    def __init__(self, world, rules=RULES, env=None):
        self.world = world
        self.rules = rules
        self.env = env or {}  # ex.: {"SCP_MASK": "0"}
        self.extra = []       # ex.: ["--no-mask"], vai para todos os scripts
        self.tmp = tempfile.mkdtemp()
        self.console = ""     # o que o último script mostrou na tela (stdout + stderr)

    def _run(self, script, *args):
        screen = io.StringIO()
        # maskstate.isolated: o modo gravação liga a cada script e é desfeito aqui, sys.stdout inclusive.
        with maskstate.isolated(self.env), \
             mock.patch.object(sys, "stdout", screen), mock.patch.object(sys, "stderr", screen), \
             mock.patch("lib.aws.client", side_effect=self.world.client), \
             mock.patch("lib.aws.session", return_value=None), \
             mock.patch.object(sys, "argv", [script, *args, *self.extra]):
            try:
                runpy.run_path(os.path.join(REPO, "scripts", script), run_name="__main__")
            except SystemExit as exc:
                return exc.code
            finally:
                self.console = screen.getvalue()
        return 0

    def _latest(self, pattern):
        return max(glob.glob(pattern), key=os.path.getmtime)

    def scan(self):
        out = os.path.join(self.tmp, "outputs")
        code = self._run("00_dataprotection_scan.py", "--region", "us-east-1", "--output-dir", out, "--rules", self.rules)
        assert code == 0, code
        path = self._latest(os.path.join(out, "*", "dataprotection_scan_export.yaml"))
        return path, load_yaml(path)

    def plan(self, scan_yaml):
        path = os.path.join(self.tmp, "remediation_plan.yaml")
        code = self._run("01_dataprotection_plan.py", "--input-yaml", scan_yaml, "--rules", self.rules, "--output-yaml", path)
        assert code == 0, code
        return path, load_yaml(path)

    def remediate(self, plan_path, mode):
        out = os.path.join(self.tmp, "rem")
        code = self._run("02_dataprotection_remediate.py", "--region", "us-east-1", "--yaml", plan_path,
                         "--mode", mode, "--output-dir", out)
        with open(self._latest(os.path.join(out, "*", "dataprotection_remediation_results.json")), encoding="utf-8") as f:
            return code, json.load(f)


def find(items, control, name=None):
    return [i for i in items if i["control"] == control
            and (name is None or name in ((i["resource"] or {}).get("name"), (i["resource"] or {}).get("id")))]


def one(items, control, name=None):
    found = find(items, control, name)
    assert len(found) == 1, (control, name, found)
    return found[0]


def results_for(results, control, resource=None):
    return [r for r in results["spec"]["results"] if r["control"] == control and (resource is None or r["resource"] == resource)]


class FullCycle(unittest.TestCase):
    def test_scan_flags_the_lab_and_is_read_only(self):
        world = World()
        _, export = Runner(world).scan()
        self.assertEqual(world.write_calls, [])
        items = export["spec"]["items"]
        self.assertEqual(one(items, "DP.1", INSECURE)["verified_state"]["reason"], "SSE_S3_ONLY")
        self.assertEqual(one(items, "DP.2", INSECURE)["verified_state"]["reason"], "TLS_NOT_ENFORCED")
        self.assertEqual(one(items, "DP.2", EXCEPTION)["verified_state"]["reason"], "NO_BUCKET_POLICY")
        self.assertEqual(one(items, "DP.3", LAB_KEY)["status"], "FAIL")
        self.assertEqual(one(items, "DP.4", LAB_KEY)["status"], "PASS")
        self.assertEqual(one(items, "DP.5", LAB_KEY)["status"], "PASS")
        self.assertEqual(one(items, "DP.6", SECRET)["verified_state"]["reason"], "ROTATION_DISABLED")
        self.assertEqual(one(items, "DP.7", QUEUE)["verified_state"]["reason"], "NOT_ENCRYPTED")
        self.assertEqual(one(items, "DP.8")["verified_state"]["reason"], "MACIE_DISABLED")
        self.assertEqual(one(items, "DP.1", EXCEPTION)["exception"]["owner"], "data-platform-team")

    def test_untagged_resources_are_out_of_scope(self):
        world = World()
        _, export = Runner(world).scan()
        names = {(i["resource"] or {}).get("name") for i in export["spec"]["items"]}
        for prod in (PROD_BUCKET, PROD_KEY, PROD_SECRET, PROD_QUEUE):
            self.assertNotIn(prod, names)
        self.assertEqual(export["metadata"]["scope"]["outOfScope"], {"bucket": 1, "key": 1, "secret": 1, "queue": 1, "account": 0,
                                                                     "volume": 1, "db": 1, "cert": 1, "iampolicy": 1})
        # Fora do escopo, o scan nem lê a configuração: só as tags.
        touched = {kw.get("Bucket") for svc, name, kw in world.calls if name == "get_bucket_encryption"}
        self.assertNotIn(PROD_BUCKET, touched)
        self.assertNotIn("get_secret_value", [n for _, n, _ in world.calls])

    def test_plan_decisions(self):
        runner = Runner(World())
        _, plan = runner.plan(runner.scan()[0])
        items = plan["spec"]["items"]
        for control, name in (("DP.1", INSECURE), ("DP.2", INSECURE), ("DP.3", LAB_KEY), ("DP.7", QUEUE)):
            item = one(items, control, name)
            self.assertEqual(item["decision"]["type"], "AUTO", control)
            self.assertEqual(item["expected_state"]["status"], "PASS")
        self.assertEqual(one(items, "DP.1", INSECURE)["action"]["params"]["kms_alias"], "alias/dp-control-plane")
        for control in ("DP.1", "DP.2"):
            self.assertEqual(one(items, control, EXCEPTION)["decision"]["type"], "EXCEPTION")
        for control in ("DP.6", "DP.8"):
            self.assertEqual(find(items, control)[0]["decision"]["type"], "MANUAL")
            self.assertIn("runbook", find(items, control)[0]["decision"]["reason"])
        self.assertEqual(plan["metadata"]["planSummary"]["auto"], 9)
        self.assertEqual(plan["metadata"]["guardrails"]["targets"], {"mode": "tagged", "tag": {"dp-lab": "true"}})

    def test_exception_without_owner_goes_manual(self):
        world = World()
        del world.buckets[EXCEPTION]["tags"]["exception-owner"]
        runner = Runner(world)
        _, plan = runner.plan(runner.scan()[0])
        item = one(plan["spec"]["items"], "DP.1", EXCEPTION)
        self.assertEqual(item["decision"]["type"], "MANUAL")
        self.assertIn("sem dono", item["decision"]["reason"])

    def test_dry_run_changes_nothing(self):
        world = World()
        runner = Runner(world)
        plan_path, _ = runner.plan(runner.scan()[0])
        code, results = runner.remediate(plan_path, "dry-run")
        self.assertEqual(code, 0, results)
        self.assertEqual(world.write_calls, [])
        summary = results["spec"]["summary"]
        self.assertEqual((summary["executed"], summary["failed"]), (9, 0))
        self.assertTrue(all(r["message"].startswith("DRY-RUN") for r in results["spec"]["results"] if r["decision"] == "AUTO"))
        self.assertIn("criaria a chave alias/dp-control-plane", results_for(results, "DP.1")[0]["message"])

    def test_apply_then_rescan_passes(self):
        world = World()
        runner = Runner(world)
        plan_path, _ = runner.plan(runner.scan()[0])
        code, results = runner.remediate(plan_path, "apply")
        self.assertEqual(code, 0, results)
        for r in results["spec"]["results"]:
            if r["decision"] == "AUTO":
                self.assertIn("VERIFIED", r["message"], r)

        # A chave do módulo nasceu com a tag ManagedBy e com rotação.
        module_key = world.aliases["alias/dp-control-plane"]
        self.assertEqual(world.keys[module_key]["tags"], MANAGED)
        self.assertTrue(world.keys[module_key]["rotation"])
        enc = world.buckets[INSECURE]["encryption"]["Rules"][0]
        self.assertEqual(enc["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"], "aws:kms")
        self.assertTrue(enc["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"].endswith(module_key))
        self.assertTrue(enc["BucketKeyEnabled"])

        # Exceção e produção intactas.
        self.assertIsNone(world.buckets[EXCEPTION]["policy"])
        self.assertEqual(world.buckets[EXCEPTION]["encryption"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"], "AES256")
        self.assertFalse(world.keys[PROD_KEY]["rotation"])
        self.assertEqual(world.queues[PROD_QUEUE]["attrs"]["SqsManagedSseEnabled"], "false")
        self.assertEqual(world.macie, "DISABLED", "DP.8 é MANUAL: o Macie não pode ser ligado sozinho")
        self.assertFalse(world.secrets[SECRET]["rotation"])

        _, export = runner.scan()
        items = export["spec"]["items"]
        for control, name in (("DP.1", INSECURE), ("DP.2", INSECURE), ("DP.3", LAB_KEY), ("DP.7", QUEUE)):
            self.assertEqual(one(items, control, name)["status"], "PASS", control)

    def test_dp2_merge_keeps_existing_statements_and_is_idempotent(self):
        world = World()
        runner = Runner(world)
        plan_path, _ = runner.plan(runner.scan()[0])
        runner.remediate(plan_path, "apply")
        sids = [s["Sid"] for s in world.statements(INSECURE)]
        self.assertEqual(sids, ["AllowAccountRead", "DenyInsecureTransport"])

        from remediate import REGISTRY
        res = {"locator": INSECURE, "name": INSECURE, "tags": dict(LAB)}
        for _ in range(2):
            outcome = REGISTRY["s3_bucket_deny_insecure_transport"]({"s3": world.client(None, "s3")}, res, {}, {"partition": "aws"}, False)
            self.assertTrue(outcome["ok"])
        self.assertEqual([s["Sid"] for s in world.statements(INSECURE)], ["AllowAccountRead", "DenyInsecureTransport"])
        tls = world.statements(INSECURE)[1]
        self.assertEqual(tls["Condition"], {"Bool": {"aws:SecureTransport": "false"}})
        self.assertEqual(tls["Resource"], [f"arn:aws:s3:::{INSECURE}", f"arn:aws:s3:::{INSECURE}/*"])

    def test_owner_chosen_kms_key_is_kept(self):
        world = World()
        owner_key = world.keys[LAB_KEY]["meta"]["Arn"]
        world.buckets[INSECURE]["encryption"] = {"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": owner_key},
            "BucketKeyEnabled": False}]}
        runner = Runner(world)
        _, plan = runner.plan(runner.scan()[0])
        self.assertEqual(one(plan["spec"]["items"], "DP.1", INSECURE)["verified_state"]["reason"], "BUCKET_KEY_DISABLED")
        code, results = runner.remediate(runner.plan(runner.scan()[0])[0], "apply")
        self.assertEqual(code, 0, results)
        rule = world.buckets[INSECURE]["encryption"]["Rules"][0]
        self.assertEqual(rule["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"], owner_key)
        self.assertTrue(rule["BucketKeyEnabled"])
        self.assertNotIn("create_key", [n for _, n, _ in world.calls])
        self.assertNotIn("alias/dp-control-plane", world.aliases)

    def test_refuses_alias_owned_by_someone_else(self):
        world = World()
        world.aliases["alias/dp-control-plane"] = PROD_KEY  # mesmo alias, chave sem ManagedBy
        runner = Runner(world)
        code, results = runner.remediate(runner.plan(runner.scan()[0])[0], "apply")
        self.assertEqual(code, 2)
        self.assertIn("REFUSED", results_for(results, "DP.1", INSECURE)[0]["message"])
        self.assertEqual(world.buckets[INSECURE]["encryption"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"], "AES256")

    def test_resource_that_left_the_scope_is_not_touched(self):
        world = World()
        runner = Runner(world)
        plan_path, _ = runner.plan(runner.scan()[0])
        del world.queues[QUEUE]["tags"]["dp-lab"]  # alguém tirou a tag depois do plano
        code, results = runner.remediate(plan_path, "apply")
        self.assertEqual(code, 2)
        self.assertIn("REFUSED", results_for(results, "DP.7")[0]["message"])
        self.assertEqual(world.queues[QUEUE]["attrs"]["SqsManagedSseEnabled"], "false")

    def test_key_pending_deletion_and_public_key_policy_are_manual(self):
        world = World()
        world.add_key("4444dddd-0000-4000-8000-00000000000d", LAB, state="PendingDeletion")
        world.keys["4444dddd-0000-4000-8000-00000000000d"]["meta"]["DeletionDate"] = "2026-10-22T00:00:00Z"
        public = json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "Root", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "ConheçoUmCara", "Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"}]})
        world.add_key("5555eeee-0000-4000-8000-00000000000e", LAB, rotation=True, policy=public)
        runner = Runner(world)
        _, plan = runner.plan(runner.scan()[0])
        items = plan["spec"]["items"]
        dp4 = one(items, "DP.4", "4444dddd-0000-4000-8000-00000000000d")
        self.assertEqual((dp4["status"], dp4["decision"]["type"]), ("FAIL", "MANUAL"))
        self.assertEqual(one(items, "DP.3", "4444dddd-0000-4000-8000-00000000000d")["status"], "NOT_APPLICABLE")
        dp5 = one(items, "DP.5", "5555eeee-0000-4000-8000-00000000000e")
        self.assertEqual((dp5["status"], dp5["decision"]["type"]), ("FAIL", "MANUAL"))
        self.assertEqual(dp5["verified_state"]["publicStatements"][0]["sid"], "ConheçoUmCara")

    def test_macie_auto_when_flipped(self):
        from lib.rules import load_rules
        world = World()
        runner = Runner(world)
        scan_yaml, _ = runner.scan()
        rules = load_rules(RULES)["controls"]
        rules["DP.8"].update(decision="AUTO", action="macie_enable")
        decide = runpy.run_path(os.path.join(REPO, "scripts", "01_dataprotection_plan.py"))["decide"]
        item = one(load_yaml(scan_yaml)["spec"]["items"], "DP.8")
        self.assertEqual(decide(item, rules, {})[:3], ("AUTO", "Controle DP.8: Amazon Macie habilitado na região", "macie_enable"))

        from remediate import REGISTRY
        from remediate.engine import execute
        clients = {s: world.client(None, s) for s in ("s3", "kms", "secretsmanager", "sqs", "macie2")}
        ctx = {"region": "us-east-1", "guardrails": {"targets": {"mode": "tagged", "tag": {"dp-lab": "true"}}}}
        outcome = execute(clients, item, REGISTRY["macie_enable"], {}, ctx, True)
        self.assertEqual(world.macie, "DISABLED")
        self.assertIn("DRY-RUN", outcome["message"])
        outcome = execute(clients, item, REGISTRY["macie_enable"], {}, ctx, False)
        self.assertEqual(world.macie, "ENABLED")
        self.assertIn("VERIFIED", outcome["message"])

    def test_sqs_with_custom_kms_key(self):
        from remediate import REGISTRY
        world = World()
        res = {"locator": QUEUE, "name": QUEUE, "url": f"https://sqs.us-east-1.amazonaws.com/{ACCOUNT}/{QUEUE}", "tags": dict(LAB)}
        outcome = REGISTRY["sqs_enable_sse"]({"sqs": world.client(None, "sqs")}, res, {"kms_key": "alias/dp-control-plane"}, {}, False)
        self.assertTrue(outcome["ok"])
        self.assertEqual(world.queues[QUEUE]["attrs"]["KmsMasterKeyId"], "alias/dp-control-plane")

    def test_anonymized_plan_still_works(self):
        """O test-control-plane.sh troca números de conta por 123456789012 no YAML."""
        world = World()
        runner = Runner(world)
        scan_yaml, _ = runner.scan()
        with open(scan_yaml, encoding="utf-8") as f:
            masked = f.read().replace(ACCOUNT, "123456789012")
        with open(scan_yaml, "w", encoding="utf-8") as f:
            f.write(masked)
        code, results = runner.remediate(runner.plan(scan_yaml)[0], "apply")
        self.assertEqual(code, 0, results)
        self.assertTrue(world.keys[LAB_KEY]["rotation"])


class SixPractices(unittest.TestCase):
    """DP.9 a DP.17: SCP, TLS, ACM, EBS, RDS, Macie, IAM e Block Public Access."""

    def scan_items(self, world=None):
        world = world or World()
        runner = Runner(world)
        return world, runner, runner.scan()[1]["spec"]["items"]

    def test_scan_flags_the_new_controls_and_is_read_only(self):
        world, _, items = self.scan_items()
        self.assertEqual(world.write_calls, [])
        self.assertEqual(one(items, "DP.9")["verified_state"]["reason"], "SCP_MISSING")
        self.assertEqual(one(items, "DP.18")["verified_state"]["reason"], "RCP_MISSING")
        self.assertEqual(one(items, "DP.10", QUEUE)["verified_state"]["reason"], "NO_QUEUE_POLICY")
        cert = one(items, "DP.11", "dp-lab.example.com")
        self.assertEqual((cert["status"], cert["verified_state"]["reason"]), ("FAIL", "IMPORTED_EXPIRING"))
        self.assertEqual(one(items, "DP.12", "dp-lab-data-disk")["verified_state"]["reason"], "VOLUME_NOT_ENCRYPTED")
        self.assertEqual(one(items, "DP.13")["verified_state"]["reason"], "EBS_DEFAULT_ENCRYPTION_OFF")
        self.assertEqual(one(items, "DP.14", LAB_DB)["verified_state"]["reason"], "DB_NOT_ENCRYPTED")
        self.assertEqual(one(items, "DP.15")["status"], "NOT_APPLICABLE")  # Macie desligado
        self.assertEqual(one(items, "DP.16", LAB_POLICY)["verified_state"]["reason"], "BROAD_DATA_ACCESS")
        self.assertEqual(one(items, "DP.17", INSECURE)["verified_state"]["reason"], "NO_PUBLIC_ACCESS_BLOCK")
        self.assertEqual(one(items, "DP.17", EXCEPTION)["status"], "PASS")
        # Produção (sem a tag) nem aparece.
        for control, name in (("DP.12", "prod"), ("DP.14", "prod-db"), ("DP.11", "prod.example.com"), ("DP.16", "prod-app-policy")):
            self.assertEqual([i for i in find(items, control) if name in str(i["resource"])], [], control)

    def test_mock_pii_bucket_is_compliant_so_only_macie_matters(self):
        items = self.scan_items()[2]
        for control in ("DP.1", "DP.2", "DP.17"):
            self.assertEqual(one(items, control, PII_BUCKET)["status"], "PASS", control)

    def test_member_account_gets_not_applicable_for_the_scp(self):
        world = World()
        world.org_management = False
        item = one(self.scan_items(world)[2], "DP.9")
        self.assertEqual((item["status"], item["verified_state"]["reason"]), ("NOT_APPLICABLE", "NOT_ORG_MANAGEMENT_ACCOUNT"))

    def test_plan_decisions_for_new_controls(self):
        world = World()
        runner = Runner(world)
        _, plan = runner.plan(runner.scan()[0])
        items = plan["spec"]["items"]
        for control in ("DP.9", "DP.10", "DP.13", "DP.18"):
            self.assertEqual(find(items, control)[0]["decision"]["type"], "AUTO", control)
        self.assertEqual(one(items, "DP.9")["action"]["params"], {"target_name": "SCP-Lab"})
        for control in ("DP.11", "DP.12", "DP.14", "DP.16"):
            item = find(items, control)[0]
            self.assertEqual(item["decision"]["type"], "MANUAL", control)
            self.assertIn("runbook", item["decision"]["reason"])

    def test_apply_fixes_auto_controls_and_rescan_passes(self):
        world = World()
        runner = Runner(world)
        code, results = runner.remediate(runner.plan(runner.scan()[0])[0], "apply")
        self.assertEqual(code, 0, results)
        for control in ("DP.9", "DP.10", "DP.13", "DP.17", "DP.18"):
            self.assertIn("VERIFIED", results_for(results, control)[0]["message"], control)

        by_name = {p["name"]: p for p in world.scps.values()}
        scp, rcp = by_name["scp-dp-encryption-guardrail"], by_name["rcp-dp-data-perimeter"]
        self.assertEqual((scp["type"], scp["targets"], scp["tags"]), ("SERVICE_CONTROL_POLICY", [OU_ID], MANAGED))
        self.assertEqual((rcp["type"], rcp["targets"], rcp["tags"]), ("RESOURCE_CONTROL_POLICY", [OU_ID], MANAGED))
        self.assertTrue(world.rcp_enabled, "o remediate habilita o tipo RCP na raiz quando falta")
        # A divisão: a SCP cuida de disco e banco; o TLS e o perímetro estão na RCP.
        scp_sids = {st["Sid"] for st in json.loads(scp["content"])["Statement"]}
        rcp_doc = json.loads(rcp["content"])["Statement"]
        self.assertNotIn("DenyInsecureTransport", scp_sids)
        self.assertEqual({st["Sid"] for st in rcp_doc}, {"DenyInsecureTransport", "DenyOutsideOrgAccess"})
        perimeter = next(st for st in rcp_doc if st["Sid"] == "DenyOutsideOrgAccess")
        self.assertEqual(perimeter["Condition"]["StringNotEqualsIfExists"]["aws:PrincipalOrgID"], "o-abcd123456")
        self.assertEqual(perimeter["Condition"]["BoolIfExists"]["aws:PrincipalIsAWSService"], "false")
        self.assertTrue(world.ebs_default)
        self.assertEqual(world.ebs_default_key, "alias/aws/ebs", "sem kms_alias no mapa, a chave padrão continua a aws/ebs")
        queue_policy = json.loads(world.queues[QUEUE]["attrs"]["Policy"])["Statement"]
        self.assertEqual([st["Sid"] for st in queue_policy], ["DenyInsecureTransport"])
        self.assertEqual(queue_policy[0]["Resource"], f"arn:aws:sqs:us-east-1:{ACCOUNT}:{QUEUE}")
        self.assertTrue(all(world.buckets[INSECURE]["pab"].values()))

        # Os MANUAL e a produção ficam como estavam.
        self.assertFalse(world.volumes[LAB_VOLUME]["Encrypted"])
        self.assertFalse(world.dbs[LAB_DB]["StorageEncrypted"])
        self.assertIn(LAB_CERT, world.certs)

        items = runner.scan()[1]["spec"]["items"]
        for control in ("DP.9", "DP.10", "DP.13", "DP.18"):
            self.assertEqual(find(items, control)[0]["status"], "PASS", control)
        self.assertEqual(one(items, "DP.17", INSECURE)["status"], "PASS")

    def test_scp_apply_twice_and_update_when_outdated(self):
        from remediate import REGISTRY
        world = World()
        clients = {"organizations": world.client(None, "organizations")}
        run = lambda: REGISTRY["org_scp_encryption_guardrail"](clients, {}, {"target_name": "SCP-Lab"}, {}, False)  # noqa: E731
        self.assertTrue(run()["ok"])
        self.assertIn("NOOP", run()["message"])
        self.assertEqual(len(world.scps), 1)
        scp = next(iter(world.scps.values()))
        scp["content"] = json.dumps({"Version": "2012-10-17", "Statement": []})
        outcome = run()
        self.assertEqual([c["api"] for c in outcome["changes"]], ["organizations:UpdatePolicy"])

    def test_rcp_enables_policy_type_and_is_idempotent(self):
        from remediate import REGISTRY
        world = World()
        clients = {"organizations": world.client(None, "organizations")}
        fn = REGISTRY["org_rcp_data_perimeter"]
        outcome = fn(clients, {}, {"target_name": "SCP-Lab"}, {}, True)
        self.assertEqual([c["api"] for c in outcome["changes"]],
                         ["organizations:EnablePolicyType", "organizations:CreatePolicy", "organizations:AttachPolicy"])
        self.assertFalse(world.rcp_enabled)
        self.assertTrue(fn(clients, {}, {"target_name": "SCP-Lab"}, {}, False)["ok"])
        self.assertIn("NOOP", fn(clients, {}, {"target_name": "SCP-Lab"}, {}, False)["message"])
        self.assertEqual(len(world.scps), 1)

    def test_scp_refuses_unknown_target_and_root_without_flag(self):
        from remediate import REGISTRY
        world = World()
        clients = {"organizations": world.client(None, "organizations")}
        fn = REGISTRY["org_scp_encryption_guardrail"]
        for params in ({}, {"target_name": "Nao-Existe"}, {"target_name": "Root"}):
            outcome = fn(clients, {}, params, {}, False)
            self.assertFalse(outcome["ok"], params)
            self.assertIn("REFUSED", outcome["message"])
        self.assertEqual(world.scps, {})
        self.assertTrue(fn(clients, {}, {"target_name": "Root", "allow_root": True}, {}, True)["ok"])

    def test_ebs_default_with_module_key(self):
        from remediate import REGISTRY
        world = World()
        clients = {"ec2": world.client(None, "ec2"), "kms": world.client(None, "kms")}
        outcome = REGISTRY["ec2_enable_ebs_default_encryption"](clients, {}, {"kms_alias": "alias/dp-control-plane"},
                                                                 {"region": "us-east-1"}, False)
        self.assertTrue(outcome["ok"], outcome)
        self.assertTrue(world.ebs_default)
        self.assertEqual(world.ebs_default_key, "alias/dp-control-plane")
        key = world.aliases["alias/dp-control-plane"]
        self.assertEqual(world.keys[key]["tags"], MANAGED)

    def test_cert_checks(self):
        from datetime import datetime, timedelta, timezone
        from scanner.checks import check_cert_health
        now = datetime.now(timezone.utc)

        def check(**meta):
            base = {"Status": "ISSUED", "Type": "AMAZON_ISSUED", "KeyAlgorithm": "RSA_2048", "NotAfter": now + timedelta(days=200)}
            return check_cert_health(None, {"meta": {**base, **meta}}, {})
        self.assertEqual(check()[0], "PASS")
        self.assertEqual(check(KeyAlgorithm="RSA_1024")[1]["reason"], "WEAK_KEY_ALGORITHM")
        self.assertEqual(check(NotAfter=now + timedelta(days=5))[1]["reason"], "EXPIRING_SOON")
        self.assertEqual(check(NotAfter=now - timedelta(days=1))[1]["reason"], "EXPIRED")
        self.assertEqual(check(Status="PENDING_VALIDATION")[1]["reason"], "STATUS_PENDING_VALIDATION")

    def test_macie_findings(self):
        world = World()
        world.macie = "ENABLED"
        world.macie_findings = {"SensitiveData:S3Object/Personal": 3, "SensitiveData:S3Object/Financial": 1}
        item = one(self.scan_items(world)[2], "DP.15")
        self.assertEqual((item["status"], item["verified_state"]["openSensitiveFindings"]), ("FAIL", 4))
        world.macie_findings = {}
        self.assertEqual(one(self.scan_items(world)[2], "DP.15")["status"], "PASS")

    def test_iam_least_privilege_rules(self):
        from lib.policies import broad_data_statements as broad

        def doc(action, resource="*", effect="Allow", **extra):
            return {"Statement": [{"Sid": "S", "Effect": effect, "Action": action, "Resource": resource, **extra}]}
        self.assertTrue(broad(doc("s3:*")))
        self.assertTrue(broad(doc(["kms:Decrypt"])))
        self.assertTrue(broad(doc("*")))
        self.assertFalse(broad(doc("s3:*", resource="arn:aws:s3:::meu-bucket/*")))
        self.assertFalse(broad(doc("s3:GetObject", resource="arn:aws:s3:::meu-bucket/*")))
        self.assertFalse(broad(doc("s3:*", effect="Deny")))
        self.assertFalse(broad(doc("s3:*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-x"}})))
        self.assertFalse(broad(doc("ec2:DescribeInstances")))


class MacieCost(unittest.TestCase):
    def run_estimate(self, world, *extra):
        runner = Runner(world)
        out = os.path.join(runner.tmp, "outputs")
        code = runner._run("03_macie_cost_estimate.py", "--region", "us-east-1", "--output-dir", out, *extra)
        return code, runner, out

    def test_estimate_uses_cloudwatch_and_does_not_read_objects_or_enable_macie(self):
        world = World()
        gb = 1024 ** 3
        world.bucket_metrics[(INSECURE, "BucketSizeBytes", "StandardStorage")] = 50 * gb
        world.bucket_metrics[(INSECURE, "NumberOfObjects", "AllStorageTypes")] = 200_000
        world.bucket_metrics[(PROD_BUCKET, "BucketSizeBytes", "StandardStorage")] = 1000 * gb
        code, runner, out = self.run_estimate(world)
        self.assertEqual(code, 0, runner.console)
        self.assertEqual(world.write_calls, [])
        self.assertEqual(world.macie, "DISABLED")
        with open(glob.glob(os.path.join(out, "*", "macie_cost_estimate.json"))[0], encoding="utf-8") as f:
            spec = json.load(f)["spec"]
        # Escopo do mapa: o bucket de produção (sem tag) não entra, o do lab e o de exceção sim.
        self.assertEqual(spec["buckets"], 3)
        self.assertEqual(spec["totalGB"], 50.0)
        self.assertEqual(spec["scenarios"]["monitoring_only"]["perMonth"], 0.32)       # 3 buckets x 0,10 + 200k objetos x 0,01/100k
        self.assertEqual(spec["scenarios"]["one_targeted_job"]["once"], 50.0)          # 50 GB x US$ 1
        self.assertEqual(spec["scenarios"]["automated_discovery"]["perMonth"], 4.32)   # 0,32 + (5 GB - 1 GB grátis) x 1
        self.assertTrue(spec["trial"]["coversOneJob"])

    def test_all_flag_includes_production_buckets(self):
        world = World()
        world.bucket_metrics[(PROD_BUCKET, "BucketSizeBytes", "StandardStorage")] = 1000 * 1024 ** 3
        code, runner, out = self.run_estimate(world, "--all")
        with open(glob.glob(os.path.join(out, "*", "macie_cost_estimate.json"))[0], encoding="utf-8") as f:
            spec = json.load(f)["spec"]
        self.assertEqual((spec["buckets"], spec["totalGB"]), (4, 1000.0))
        self.assertFalse(spec["trial"]["coversOneJob"])

    def test_pure_estimate_function(self):
        from lib.macie_cost import estimate
        pricing = {"bucket_per_month": 0.10, "objects_per_100k_per_month": 0.01, "gb_inspected": 1.0, "automated_free_gb": 1}
        zero = estimate([], pricing)
        self.assertEqual(zero["scenarios"]["monitoring_only"]["perMonth"], 0)


class ControlFiles(unittest.TestCase):
    """Um arquivo por controle em config/controls/, lidos pelo include do protection_map.yaml."""

    def _map(self, files, extra="", targets='targets:\n  mode: tagged\n  tag:\n    dp-lab: "true"\n'):
        from lib.rules import load_rules
        tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(tmp, "controls"))
        for name, body in files.items():
            with open(os.path.join(tmp, "controls", name), "w", encoding="utf-8") as f:
                f.write(body)
        path = os.path.join(tmp, "protection_map.yaml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("apiVersion: dataprotection.shcp/v1\nkind: ProtectionMap\n" + targets
                    + "include:\n  - controls/*.yaml\n" + extra)
        return load_rules, path

    def test_repo_map_loads_every_control_file(self):
        from lib.rules import load_rules
        doc = load_rules(RULES)
        self.assertEqual(sorted(doc["controls"]), sorted(f"DP.{n}" for n in range(1, 19)))
        self.assertEqual(doc["sources"]["DP.2"], os.path.join("controls", "DP.2.yaml"))
        self.assertEqual(doc["exception"], {"tag_key": "dp-exception", "owner_tag_key": "exception-owner"})
        from remediate import REGISTRY
        for control, rule in doc["controls"].items():
            if rule["decision"] == "AUTO":
                self.assertIn(rule["action"], REGISTRY, control)

    def test_new_file_is_picked_up_and_disabled_file_is_skipped(self):
        load_rules, path = self._map({
            "DP.9.yaml": 'id: DP.9\ntitle: "Tópico SNS criptografado"\ndecision: MANUAL\nreason: "teste"\n',
            "DP.7.yaml": "id: DP.7\ndecision: AUTO\naction: sqs_enable_sse\nenabled: false\n",
        })
        self.assertEqual(list(load_rules(path)["controls"]), ["DP.9"])

    def test_duplicate_and_invalid_controls_are_rejected(self):
        from lib.rules import RulesError
        load_rules, path = self._map({"a.yaml": "id: DP.1\ndecision: MANUAL\n"},
                                     extra="controls:\n  DP.1:\n    decision: MANUAL\n")
        with self.assertRaisesRegex(RulesError, "duas vezes"):
            load_rules(path)
        load_rules, path = self._map({"a.yaml": "id: DP.1\ndecision: AUTO\n"})
        with self.assertRaisesRegex(RulesError, "não tem action"):
            load_rules(path)
        load_rules, path = self._map({"a.yaml": "id: DP.1\ndecision: TALVEZ\n"})
        with self.assertRaisesRegex(RulesError, "decision="):
            load_rules(path)
        load_rules, path = self._map({"a.yaml": "decision: MANUAL\n"})
        with self.assertRaisesRegex(RulesError, "sem id"):
            load_rules(path)

    def test_scope_without_tag_is_rejected(self):
        from lib.rules import RulesError
        load_rules, path = self._map({"a.yaml": "id: DP.1\ndecision: MANUAL\n"}, targets="targets:\n  mode: tagged\n")
        with self.assertRaisesRegex(RulesError, "pelo menos uma tag"):
            load_rules(path)
        load_rules, path = self._map({"a.yaml": "id: DP.1\ndecision: MANUAL\n"}, targets="targets:\n  mode: tudo\n")
        with self.assertRaisesRegex(RulesError, "targets.mode"):
            load_rules(path)

    def test_bad_map_gives_friendly_error(self):
        _, path = self._map({"a.yaml": "id: DP.1\ndecision: AUTO\n"})
        runner = Runner(World(), rules=path)
        code = runner._run("00_dataprotection_scan.py", "--region", "us-east-1", "--rules", path,
                           "--output-dir", os.path.join(runner.tmp, "outputs"))
        self.assertIn("Mapa de proteção inválido", str(code))

    def test_new_control_without_check_is_reported(self):
        """Controle novo só com o YAML (o passo 1 do docs/novo-controle-dp9.md): o scan avisa que falta
        o verificador, e o plan manda para MANUAL. DP.99 aqui, para o teste continuar valendo depois do seu DP.9."""
        _, path = self._map({
            "DP.1.yaml": "id: DP.1\ndecision: AUTO\naction: s3_bucket_kms_encryption\n",
            "DP.99.yaml": 'id: DP.99\ntitle: "Controle de exemplo, ainda sem verificador"\ndecision: AUTO\naction: exemplo\n',
        })
        runner = Runner(World(), rules=path)
        scan_yaml, export = runner.scan()
        new = one(export["spec"]["items"], "DP.99")
        self.assertEqual((new["status"], new["verified_state"]["reason"]), ("ERROR", "NO_CHECK"))
        _, plan = runner.plan(scan_yaml)
        self.assertEqual(one(plan["spec"]["items"], "DP.99")["decision"]["type"], "MANUAL")


class SimpleCommands(unittest.TestCase):
    """Os comandos do README rodam sem caminho nenhum: o plan acha o scan mais recente sozinho."""

    def test_plan_without_input_uses_latest_scan(self):
        runner = Runner(World())
        runner.scan()
        time.sleep(0.01)
        newest, _ = runner.scan()
        out = os.path.join(runner.tmp, "outputs")
        plan_path = os.path.join(runner.tmp, "plano.yaml")
        runner._run("01_dataprotection_plan.py", "--output-dir", out, "--output-yaml", plan_path)
        self.assertEqual(load_yaml(plan_path)["metadata"]["sourceScan"], os.path.abspath(newest))

    def test_each_scan_gets_its_own_folder(self):
        runner = Runner(World())
        runner.scan()
        runner.scan()
        folders = glob.glob(os.path.join(runner.tmp, "outputs", "*"))
        self.assertEqual(len(folders), 2)
        for folder in folders:
            self.assertEqual(sorted(os.listdir(folder)), ["dataprotection_scan_export.csv", "dataprotection_scan_export.json",
                                                          "dataprotection_scan_export.yaml", "summary.md"])

    def test_plan_without_any_scan_explains(self):
        runner = Runner(World())
        code = runner._run("01_dataprotection_plan.py", "--output-dir", os.path.join(runner.tmp, "vazio"))
        self.assertIn("Rode o scan primeiro", str(code))

    def test_remediate_without_plan_explains(self):
        runner = Runner(World())
        code = runner._run("02_dataprotection_remediate.py", "--region", "us-east-1",
                           "--yaml", os.path.join(runner.tmp, "nao-existe.yaml"))
        self.assertIn("Rode o 00 (scan) e o 01 (plan)", str(code))


if __name__ == "__main__":
    unittest.main()
