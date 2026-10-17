"""Modo gravação (lib/mask.py): o que vai para a tela sai mascarado; YAML e JSON ficam reais."""

import glob
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import maskstate  # noqa: E402
from fakes import ACCOUNT, INSECURE, LAB_KEY, PROD_BUCKET, QUEUE, SECRET, World  # noqa: E402
from lib import mask  # noqa: E402
from lib.scope import LAB_PREFIXES  # noqa: E402
from test_control_plane import Runner  # noqa: E402
import test_lab_setup as lab  # noqa: E402  (módulo, não a classe: o discover não roda os testes dele duas vezes)

LAB_NAMES = (INSECURE, QUEUE, SECRET, "alias/dp-lab-no-rotation")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def scan_files(runner):
    path, _ = runner.scan()
    folder = os.path.dirname(path)
    return {name: read(os.path.join(folder, name)) for name in os.listdir(folder)}


class Masking(unittest.TestCase):
    def test_on_by_default_for_console_summary_and_csv(self):
        runner = Runner(World())
        files = scan_files(runner)
        for human in ("summary.md", "dataprotection_scan_export.csv"):
            self.assertNotIn(ACCOUNT, files[human], human)
            self.assertNotIn(LAB_KEY, files[human], human)
        with maskstate.isolated():
            self.assertIn(f"Conta: `{mask.alias('account', ACCOUNT)}`", files["summary.md"])
        self.assertIn("DP.1  FAIL", runner.console)
        self.assertNotIn(ACCOUNT, runner.console)

    def test_yaml_and_json_keep_real_values_and_the_cycle_still_works(self):
        world = World()
        runner = Runner(world)
        files = scan_files(runner)
        for real in ("dataprotection_scan_export.yaml", "dataprotection_scan_export.json"):
            self.assertIn(ACCOUNT, files[real], real)
            self.assertIn(LAB_KEY, files[real], real)
        plan_path, plan = runner.plan(runner.scan()[0])
        self.assertIn(LAB_KEY, read(plan_path))
        code, results = runner.remediate(plan_path, "apply")
        self.assertEqual(code, 0, results)
        self.assertTrue(world.keys[LAB_KEY]["rotation"])
        self.assertIn(LAB_KEY, str(results))  # JSON de resultado: real
        self.assertNotIn(LAB_KEY, runner.console)  # tela: apelido
        csv = glob.glob(os.path.join(runner.tmp, "rem", "*", "dataprotection_remediation_results.csv"))[0]
        self.assertNotIn(LAB_KEY, read(csv))

    def test_no_mask_flag_and_env_turn_it_off(self):
        flag = Runner(World())
        flag.extra = ["--no-mask"]  # o argparse nunca vê o --no-mask
        env = Runner(World(), env={"SCP_MASK": "0"})
        for runner in (flag, env):
            files = scan_files(runner)
            self.assertIn(f"Conta: `{ACCOUNT}`", files["summary.md"])
            self.assertIn(LAB_KEY, files["dataprotection_scan_export.csv"])
            plan_path, _ = runner.plan(runner.scan()[0])
            runner.remediate(plan_path, "dry-run")
            self.assertIn(LAB_KEY, runner.console)

    def test_lab_names_stay_readable(self):
        runner = Runner(World())
        files = scan_files(runner)
        for name in LAB_NAMES:
            self.assertIn(name, files["summary.md"], name)
            self.assertIn(name, runner.console, name)
        with maskstate.isolated():
            mask.setup(argv=[], keep_prefixes=LAB_PREFIXES)
            for text in (f"arn:aws:s3:::{INSECURE}/*", "alias/dp-control-plane", "stack dp-control-plane-lab"):
                self.assertEqual(mask.mask_text(text), text)
            self.assertNotIn(PROD_BUCKET, mask.mask_text(f"arn:aws:s3:::{PROD_BUCKET}"))

    def test_out_of_scope_names_are_masked_when_targets_mode_is_all(self):
        rules_dir = os.path.join(Runner(World()).tmp, "cfg")
        os.makedirs(rules_dir)
        with open(os.path.join(REPO, "config", "protection_map.yaml"), encoding="utf-8") as f:
            body = f.read().replace("mode: tagged", "mode: all")
        os.symlink(os.path.join(REPO, "config", "controls"), os.path.join(rules_dir, "controls"))
        rules = os.path.join(rules_dir, "protection_map.yaml")
        with open(rules, "w", encoding="utf-8") as f:
            f.write(body)
        runner = Runner(World(), rules=rules)
        files = scan_files(runner)
        for prod in (PROD_BUCKET, "prod-orders", "prod/payments/api-key"):
            self.assertIn(prod, files["dataprotection_scan_export.yaml"], prod)
            self.assertNotIn(prod, files["summary.md"], prod)
            self.assertNotIn(prod, runner.console, prod)
        self.assertIn(INSECURE, runner.console)

    def test_aliases_are_stable_and_masking_is_idempotent(self):
        line = (f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{LAB_KEY} s3://{PROD_BUCKET}/x wagner@empresa.com.br "
                f"54.239.28.85 AKIAIOSFODNN7ABCDEFG sg-0123456789abcdef0 arn:aws:s3:::{INSECURE}")
        outputs = []
        for _ in range(2):
            with maskstate.isolated():
                mask.setup(argv=[], keep_prefixes=LAB_PREFIXES)
                once = mask.mask_text(line)
                self.assertEqual(mask.mask_text(once), once)
                outputs.append(once)
        self.assertEqual(outputs[0], outputs[1])
        for real in (ACCOUNT, LAB_KEY, PROD_BUCKET, "wagner@empresa.com.br", "54.239.28.85", "AKIAIOSFODNN7ABCDEFG",
                     "sg-0123456789abcdef0"):
            self.assertNotIn(real, outputs[0], real)
        self.assertIn(INSECURE, outputs[0])

    def test_stdout_is_restored_after_each_script(self):
        before = sys.stdout
        Runner(World()).scan()
        self.assertIs(sys.stdout, before)
        self.assertNotIsInstance(sys.stdout, mask._MaskedStream)
        self.assertEqual(mask._LEARNED, {})


class LabSetupMasking(lab.LabSetup):
    """O 99 mostra a conta e, no --destroy, buckets e filas FORA do laboratório."""

    def test_account_and_outside_names_are_masked(self):
        clients = lab.make_clients()
        clients["s3"].responses["get_bucket_encryption"] = {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": lab.MODULE_ARN}}]}}
        clients["sqs"].responses["get_queue_attributes"] = {"Attributes": {"KmsMasterKeyId": "alias/dp-control-plane"}}
        screen = self.run_all(clients, ["--yes"], ["--destroy"])
        self.assertIn("mantida: ainda em uso fora do laboratório", screen)
        for real in ("210987654321", "prod-invoices", "prod-orders"):
            self.assertNotIn(real, screen, real)
        for kept in ("dp-control-plane-lab", "alias/dp-control-plane", "dp-lab-insecure-1a2b3c4d"):
            self.assertIn(kept, screen, kept)
        self.assertIn("bucket bucket-", screen)

    # Os testes herdados de LabSetup já rodam em test_lab_setup.py.
    test_template_tags_every_resource_with_dp_lab = None
    test_setup_and_destroy = None
    test_destroy_keeps_key_without_managed_tag = None
    test_destroy_keeps_key_used_outside_the_lab = None
    test_destroy_without_module_key_or_stack = None
    test_setup_requires_confirmation = None


if __name__ == "__main__":
    unittest.main()
