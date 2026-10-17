"""DP.9: SCP de criptografia (EBS e RDS) numa OU. O trabalho está em remediate/org_policy.py."""

from typing import Any, Dict

from lib.policies import ORG_POLICIES
from remediate import org_policy


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    return org_policy.run(ORG_POLICIES["scp"], clients, res, params, ctx, dry_run)
