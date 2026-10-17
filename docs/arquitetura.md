# Arquitetura

```text
 99_dataprotection_lab_setup.py ──► stack dp-control-plane-lab (tudo com a tag dp-lab=true)
                                        │   buckets dp-lab-insecure-… e dp-lab-exception-…, chave sem rotação,
                                        │   secret sem rotação, fila sem criptografia e sem TLS, disco EBS sem cifra,
                                        │   policy IAM larga, certificado ACM de 10 dias (e RDS sem cifra com --with-rds)
                                        ▼
 00_dataprotection_scan.py ── S3, KMS, Secrets Manager, SQS, Macie, Organizations, EC2, RDS, ACM, IAM (só leitura)
                         ├──► scanner/inventory.py  (lista os recursos e as tags; separa o escopo)
                         └──► scanner/checks.py     (DP.1 a DP.17)
                                        │
                  outputs/20261015T143000Z/dataprotection_scan_export.yaml
                                        │
 01_dataprotection_plan.py ── config/protection_map.yaml + config/controls/DP.N.yaml
                                        │   AUTO / MANUAL / EXCEPTION / NO_ACTION + preview do impacto
                              outputs/remediation_plan.yaml
                                        │
 02_dataprotection_remediate.py ──► remediate/engine.py, para cada item AUTO:
   ├─ lê o recurso ao vivo (o plano pode estar velho)
   ├─ confere escopo e exceção de novo (tags ao vivo)
   ├─ já está PASS? NOOP
   ├─ chama a ação do REGISTRY (em dry-run, só descreve)
   └─ lê e avalia de novo (VERIFIED)
                                        │
          outputs/20261015T143500Z/dataprotection_remediation_results.{json,csv} + summary.md
```

Cada execução ganha a sua pasta, com a data e a hora em UTC no nome (`20261015T143000Z` é só um exemplo).

## Decisões de projeto

- **Escopo por tag, fechado por padrão.** `targets.mode: tagged` com `dp-lab: "true"`. Mapa com `mode: tagged` e sem tag é recusado: sem tag não existe escopo seguro. Fora do escopo, o scan só lê as tags (nunca a configuração) e conta quantos recursos ignorou.
- **Locator sem número de conta.** Nome do bucket, KeyId, nome do secret e nome da fila. O `test-control-plane.sh` troca números de conta por `123456789012` no YAML, e o remediate continua achando o recurso. Por isso os buckets do lab usam um sufixo tirado do ID da stack, e não o número da conta.
- **O scan nunca lê segredos.** Nada de `GetSecretValue` nem `GetObject`: só configuração e metadados.
- **Um passo a passo só para todas as ações.** O `remediate/engine.py` faz a parte chata (estado ao vivo, escopo, exceção, NOOP, verificação com nova tentativa para APIs que demoram a refletir a mudança). Cada ação em `remediate/` só sabe corrigir.
- **Chave do módulo com dono.** A `alias/dp-control-plane` nasce com `ManagedBy=aws-data-protection-control-plane` e rotação ligada. Alias com outro dono: `REFUSED`. Chave escolhida pelo dono do bucket: mantida.
- **Policy que só cresce.** O DP.2 junta o statement pelo `Sid`, mantém os outros, é idempotente e respeita o limite de 20 KB.
- **Decisões humanas ficam humanas.** DP.4 (exclusão de chave), DP.5 (key policy aberta) e DP.6 (rotação de segredo) são MANUAL com runbook. O DP.8 (Macie) é MANUAL por custo e vira AUTO trocando uma linha.
- **Destroy conservador.** Esvazia só os buckets da stack, apaga o certificado do lab, remove a SCP e agenda a exclusão da chave do módulo só se tiverem a tag `ManagedBy` (a chave, também só se nada fora do lab a usar: buckets, filas, grants), e nunca toca no Macie nem no EBS padrão.
- **Teto, cerca e chão.** O DP.9 é o teto das identidades (a SCP impede o erro em toda a OU) e o DP.18 é a cerca dos dados (a RCP vale nos recursos e alcança até quem é de fora da organização; EBS e RDS ficam na SCP porque a RCP só atua em alguns serviços). Os demais controles são o chão (descobrem e corrigem o que já existe). Disco e banco mostram bem a diferença: o DP.13 faz o futuro nascer cifrado, mas o que já existe só se cifra recriando (DP.12 e DP.14, MANUAL).
- **Estimar antes de ligar.** O `03_macie_cost_estimate.py` só lê métricas do CloudWatch e usa preços em `config/macie_pricing.yaml`; o Macie continua MANUAL.
- **Ligação com os outros episódios.** No ep. 3, uma SCP pode tornar esta proteção obrigatória (por exemplo, negar `kms:ScheduleKeyDeletion` fora da role de breakglass). No ep. 5, IAM & Identity, a pergunta passa a ser quem pode pedir para a chave decifrar.
