# Como adicionar um controle novo: DP.19 (tópico SNS criptografado)

O DP.19 pede que todo tópico SNS do escopo esteja criptografado em repouso com o KMS. É o equivalente ao **SNS.1** do Security Hub e segue o mesmo caminho do DP.7, da fila SQS. Como o SNS ainda não existe no módulo, este exemplo passa por todas as peças: arquivo do controle, inventário, verificador, correção, serviço, laboratório e testes.

Todos os caminhos abaixo são relativos a `~/AWS-Data-Protection-as-Control-Plane`.

---

## Passo 1: declare o controle

Crie `config/controls/DP.19.yaml`:

```yaml
id: DP.19
title: "Tópico SNS criptografado em repouso"
decision: AUTO
action: sns_enable_sse
securityhub_id: SNS.1
severity: MEDIUM
params:
  # alias/aws/sns é a chave gerenciada pela AWS, sem custo extra de chave.
  # Se algum serviço da AWS publica no tópico (CloudWatch, EventBridge, S3), use uma chave sua,
  # como a alias/dp-control-plane, e libere esse serviço na key policy: a aws/sns não aceita isso.
  kms_key: alias/aws/sns
mitre:
  - T1530      # Data from Cloud Storage
```

O `include: - controls/*.yaml` do `config/protection_map.yaml` já lê o arquivo novo. Rode o scan agora e você vai ver o DP.19 como `ERROR` com motivo `NO_CHECK`: o mapa conhece o controle, mas o scanner ainda não sabe verificar. Esse é o próximo passo. (Prefere começar só observando? Use `decision: MANUAL` com um `reason`.)

## Passo 2: ensine o inventário a achar os tópicos

Em `scanner/inventory.py`, junto com o SQS:

```python
# ---- SNS --------------------------------------------------------------------

def _topic(sns, arn: str) -> Dict[str, Any]:
    tags = sns.list_tags_for_resource(ResourceArn=arn).get("Tags", []) or []
    name = arn.rsplit(":", 1)[-1]
    return {"locator": name, "name": name, "arn": arn, "tags": {t["Key"]: t["Value"] for t in tags}}


def list_topics(clients, region: str) -> List[Dict[str, Any]]:
    return [_topic(clients["sns"], t["TopicArn"]) for t in _paginate(clients["sns"], "list_topics", "Topics")]


def load_topic(clients, locator: str, region: str) -> Dict[str, Any]:
    for t in _paginate(clients["sns"], "list_topics", "Topics"):
        if t["TopicArn"].rsplit(":", 1)[-1] == locator:
            return _topic(clients["sns"], t["TopicArn"])
    raise NotFound(locator)
```

E registre o tipo novo em `KINDS`:

```python
    "topic": {"type": "AWS::SNS::Topic", "list": list_topics, "load": load_topic},
```

Repare que o locator é o **nome** do tópico, não o ARN: o ARN tem o número da conta, e o `test-control-plane.sh` mascara números de conta no YAML.

## Passo 3: escreva o verificador

Em `scanner/checks.py`:

```python
# ---- SNS --------------------------------------------------------------------

def check_topic_encryption(clients, res: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    """DP.19: tópico SNS com SSE-KMS."""
    attrs = clients["sns"].get_topic_attributes(TopicArn=res["arn"]).get("Attributes", {})
    state = {"kmsMasterKeyId": attrs.get("KmsMasterKeyId")}
    ok = bool(state["kmsMasterKeyId"])
    state["reason"] = "OK" if ok else "NOT_ENCRYPTED"
    return (PASS if ok else FAIL), state
```

E registre nos dois dicionários do mesmo arquivo:

```python
CHECKS = {
    ...
    "DP.19": ("topic", check_topic_encryption),
}

EXPECTED = {
    ...
    "DP.19": "tópico com SSE-KMS",
}
```

## Passo 4: escreva a correção

Crie `remediate/sns_enable_sse.py`. Em dry-run, nenhuma API de escrita é chamada:

```python
"""DP.19: liga a criptografia em repouso (SSE-KMS) de um tópico SNS."""

from typing import Any, Dict


def run(clients, res: Dict[str, Any], params: Dict[str, Any], ctx: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    key = params.get("kms_key") or "alias/aws/sns"
    change = {"api": "sns:SetTopicAttributes", "Topic": res["name"], "KmsMasterKeyId": key}
    if dry_run:
        return {"ok": True, "message": f"DRY-RUN: ligaria SSE-KMS com {key} no tópico {res['name']}", "changes": [change]}
    clients["sns"].set_topic_attributes(TopicArn=res["arn"], AttributeName="KmsMasterKeyId", AttributeValue=key)
    return {"ok": True, "message": f"OK: SSE-KMS com {key} ligado no tópico {res['name']}", "changes": [change]}
```

E registre a ação em `remediate/__init__.py`, com o mesmo nome do `action:` do passo 1:

```python
from remediate.sns_enable_sse import run as sns_enable_sse

REGISTRY = {
    ...
    "sns_enable_sse": sns_enable_sse,                                        # DP.19
}
```

Você não precisa conferir escopo, exceção nem o estado depois da mudança: o `remediate/engine.py` faz isso para toda ação. Ele lê o tópico ao vivo, recusa se a tag `dp-lab` sumiu ou se apareceu a `dp-exception`, pula se já estiver PASS e só marca `VERIFIED` depois de verificar de novo.

## Passo 5: libere o serviço

Em `lib/aws.py`, adicione `"sns"` ao `SERVICES`:

```python
SERVICES = ("s3", "kms", "secretsmanager", "sqs", "macie2", "sts", "sns")
```

Permissões: `sns:ListTopics`, `sns:ListTagsForResource` e `sns:GetTopicAttributes` para o scan, e `sns:SetTopicAttributes` para o apply. Com uma chave sua, quem publica no tópico também precisa de `kms:GenerateDataKey` e `kms:Decrypt` nela.

## Passo 6: laboratório e testes

1. No `lab_insecure/dataprotection-lab.yaml`, adicione um tópico sem criptografia, com a tag do escopo:
   ```yaml
     # DP.19: tópico sem criptografia em repouso.
     LabTopic:
       Type: AWS::SNS::Topic
       Properties:
         TopicName: dp-lab-alerts
         Tags:
           - Key: dp-lab
             Value: "true"
           - Key: Environment
             Value: lab
   ```
   O `--destroy` já cuida dele: o tópico vai junto com a stack.
2. Em `tests/fakes.py`, crie um `FakeSNS` com `list_topics`, `list_tags_for_resource`, `get_topic_attributes` e `set_topic_attributes` (no mesmo molde do `FakeSQS`), coloque `"sns": FakeSNS` no `World.client` e um tópico `dp-lab-alerts` com a tag `dp-lab` no `World.__init__`, mais um tópico sem tag, que nunca pode ser tocado.
3. Em `tests/test_control_plane.py`, inclua `("DP.19", "dp-lab-alerts")` nas listas do `test_plan_decisions` e do `test_apply_then_rescan_passes` (e ajuste as contagens: 10 AUTO em vez de 9, e `"topic": 1` em `outOfScope`), e troque `range(1, 19)` por `range(1, 20)` no `test_repo_map_loads_every_control_file`. Em `tests/test_lab_setup.py`, inclua `"AWS::SNS::Topic"` na lista do `test_template_tags_every_resource_with_dp_lab`.
4. Rode os testes:
   ```bash
   cd ~
   python3 -m unittest discover -s ~/AWS-Data-Protection-as-Control-Plane/tests -v
   ```

## Passo 7: rode o ciclo

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
```

No scan, o DP.19 aparece como FAIL (`NOT_ENCRYPTED`) no `dp-lab-alerts`. O dry-run mostra que ligaria o SSE-KMS. O apply liga e termina com `VERIFIED`. Para conferir:

```bash
cd ~
aws sns list-topics --query "Topics[?ends_with(TopicArn, ':dp-lab-alerts')].TopicArn" --output text | xargs -I{} aws sns get-topic-attributes --topic-arn {} --query Attributes.KmsMasterKeyId --output text
```

Se o arquivo tiver um ID repetido, uma decisão inválida ou um AUTO sem `action`, o scan e o plan param com erro antes de qualquer mudança.

## Passo 8: arrume a casa

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy
```

---

## Versão falada (bloco 13:30 – 15:30 do ep. 4)

E para criar um controle novo, por exemplo um DP.19 para tópicos SNS? Passo um: um arquivo novo em config/controls, com o ID, a decisão e a ação. Passo dois: a verificação no scanner. Passo três: se for automático, a correção, respeitando o dry-run. Passo quatro: o caso no laboratório e nos testes. Passo cinco: rodar os testes e o ciclo de sempre.
