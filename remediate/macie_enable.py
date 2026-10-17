"""DP.8: liga o Amazon Macie na região (só quando o DP.8 for trocado para AUTO).

Atenção ao custo: o Macie cobra por bucket monitorado e por GB analisado, com 30
dias de teste grátis. Por isso o mapa vem com o DP.8 em MANUAL. Ligar o Macie não
cria nenhum job de descoberta: isso continua sendo decisão sua, no console.
"""

from typing import Any, Dict

from scanner.checks import macie_status


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    status = macie_status(clients["macie2"])
    if status == "PAUSED":
        change = {"api": "macie2:UpdateMacieSession", "status": "ENABLED"}
        if dry_run:
            return {"ok": True, "message": "DRY-RUN: retomaria o Macie, que está PAUSED (atenção ao custo)", "changes": [change]}
        clients["macie2"].update_macie_session(status="ENABLED")
        return {"ok": True, "message": f"OK: Macie retomado em {ctx['region']}", "changes": [change]}
    change = {"api": "macie2:EnableMacie", "status": "ENABLED"}
    if dry_run:
        return {"ok": True, "message": f"DRY-RUN: ligaria o Macie em {ctx['region']} (atenção ao custo)", "changes": [change]}
    clients["macie2"].enable_macie(status="ENABLED", findingPublishingFrequency="SIX_HOURS")
    return {"ok": True, "message": f"OK: Macie ligado em {ctx['region']}", "changes": [change]}
