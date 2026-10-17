# Controles

| Controle | Pergunta | Verifica | Decisão | Ação | Security Hub | Observação |
|---|---|---|---|---|---|---|
| DP.1 | Cifrado? | Bucket com SSE-KMS (ou DSSE-KMS) padrão e S3 Bucket Key | AUTO | `s3_bucket_kms_encryption` | S3.17 | Usa `alias/dp-control-plane` (criada se faltar, com `ManagedBy` e rotação); mantém a chave que o dono escolheu e só liga o Bucket Key. Vale para objetos novos |
| DP.2 | Cifrado? | Bucket policy nega `aws:SecureTransport=false` | AUTO | `s3_bucket_deny_insecure_transport` | S3.5 | Junta o `DenyInsecureTransport` e mantém os outros statements; idempotente |
| DP.3 | Quem controla a chave? | Chave do cliente com rotação automática | AUTO | `kms_enable_rotation` | KMS.4 | Chaves da AWS ficam de fora; assimétricas, HMAC e material importado ficam `NOT_APPLICABLE` |
| DP.4 | Quem controla a chave? | Chave agendada para exclusão | MANUAL | — | KMS.3 | Confira no CloudTrail quem agendou e o que a chave protege; `aws kms cancel-key-deletion` se for engano |
| DP.5 | Quem controla a chave? | Key policy com Allow para `Principal "*"` sem condição | MANUAL | — | — | Restrinja por `aws:PrincipalAccount` ou `aws:PrincipalOrgID`; o IAM Access Analyzer ajuda a achar acesso de fora |
| DP.6 | Consigo provar? | Secret com rotação automática | MANUAL | — | SecretsManager.1 | A rotação precisa de uma Lambda que saiba trocar a credencial no destino |
| DP.7 | Cifrado? | Fila SQS com SSE-SQS ou SSE-KMS | AUTO | `sqs_enable_sse` | SQS.1 | SSE-SQS por padrão; `params.kms_key` para usar uma chave sua |
| DP.8 | Consigo provar? | Amazon Macie habilitado na região | MANUAL | (`macie_enable`) | Macie.1 | Custo por bucket e por GB analisado; para virar AUTO, troque `decision` e descomente `action` no `DP.8.yaml`. Estime antes com o `03_macie_cost_estimate.py` |
| DP.9 | Prática 1 (SCP) | SCP `scp-dp-encryption-guardrail` existe, tem os 4 statements (EBS, RDS e EBS padrão) e está anexada | AUTO | `org_scp_encryption_guardrail` | — | Só na conta de gerenciamento (nas outras: `NOT_APPLICABLE`). Anexa à OU de `params.target_name`; raiz só com `allow_root: true`. A SCP leva a tag `ManagedBy` |
| DP.10 | Prática 2 (trânsito) | Queue policy nega `aws:SecureTransport=false` | AUTO | `sqs_deny_insecure_transport` | — | Mesmo molde do DP.2; idempotente |
| DP.11 | Práticas 2 e 6 | Certificado ACM `ISSUED`, chave forte, mais de 30 dias para vencer | MANUAL | — | ACM.1 | `IMPORTED_EXPIRING` (importado não renova sozinho), `EXPIRING_SOON`, `EXPIRED`, `WEAK_KEY_ALGORITHM` |
| DP.12 | Prática 3 (repouso) | Volume EBS cifrado | MANUAL | — | EC2.3 | Volume existente não se cifra no lugar: snapshot, cópia cifrada, novo volume |
| DP.13 | Prática 3 (repouso) | Criptografia padrão do EBS ligada na região | AUTO | `ec2_enable_ebs_default_encryption` | EC2.7 | Só volumes novos. `params.kms_alias` usa a chave do módulo |
| DP.14 | Prática 3 (repouso) | Banco RDS com `StorageEncrypted` | MANUAL | — | RDS.3 | Snapshot, cópia cifrada e restauração |
| DP.15 | Prática 4 (PII) | Sem achados de dado sensível abertos no Macie | MANUAL | — | — | `NOT_APPLICABLE` com o Macie desligado. Lê só metadados dos achados |
| DP.16 | Prática 5 (acesso) | Policy IAM sem serviço de dados inteiro (`s3:*`, `kms:*`…) nem leitura sensível em `Resource "*"` | MANUAL | — | IAM.1 | Use o IAM Access Analyzer para gerar a policy enxuta |
| DP.18 | Práticas 1 e 2 (RCP) | RCP `rcp-dp-data-perimeter` existe, tem os 2 statements (`DenyInsecureTransport` e `DenyOutsideOrgAccess`) e está anexada | AUTO | `org_rcp_data_perimeter` | — | Só na conta de gerenciamento. Habilita o tipo RCP na raiz se faltar. Vale nos recursos (S3, SQS, KMS, Secrets Manager) das contas da OU, para qualquer principal; serviços da AWS ficam fora da regra de organização. A org vem de `DescribeOrganization` |
| DP.17 | Prática 5 (acesso) | S3 Block Public Access com as quatro opções | AUTO | `s3_bucket_block_public_access` | S3.8 | Site público de propósito: tag de exceção com dono |

Status do scan: `PASS`, `FAIL` (com motivo: `SSE_S3_ONLY`, `NO_DEFAULT_ENCRYPTION`, `BUCKET_KEY_DISABLED`, `TLS_NOT_ENFORCED`, `NO_BUCKET_POLICY`, `ROTATION_DISABLED`, `PENDING_DELETION`, `PUBLIC_PRINCIPAL`, `NOT_ENCRYPTED`, `MACIE_DISABLED`, `SCP_MISSING`, `SCP_OUTDATED`, `SCP_NOT_ATTACHED`, `RCP_MISSING`, `RCP_OUTDATED`, `RCP_NOT_ATTACHED`, `NO_QUEUE_POLICY`, `IMPORTED_EXPIRING`, `EXPIRING_SOON`, `VOLUME_NOT_ENCRYPTED`, `EBS_DEFAULT_ENCRYPTION_OFF`, `DB_NOT_ENCRYPTED`, `SENSITIVE_DATA_FOUND`, `BROAD_DATA_ACCESS`, `NO_PUBLIC_ACCESS_BLOCK`), `NOT_APPLICABLE` e `ERROR` (inclusive `NO_CHECK`, quando um controle do mapa ainda não tem verificador).

Decisões do plano: `AUTO`, `MANUAL` (com motivo e runbook), `EXCEPTION` (tag `dp-exception` com `exception-owner`; sem dono vira `MANUAL`) e `NO_ACTION`.

Mensagens do remediate: `DRY-RUN`, `OK … | VERIFIED`, `NOOP` (já estava conforme), `REFUSED` (saiu do escopo, ganhou exceção ou a chave é de outro dono), `VERIFY_FAILED`, `MANUAL_REQUIRED` e `EXCEPTION`.

## No laboratório

| Recurso (tag `dp-lab=true`) | Controles | Esperado no plano |
|---|---|---|
| Bucket `dp-lab-insecure-…` | DP.1, DP.2, DP.17 | AUTO |
| Bucket `dp-lab-exception-…` | DP.1, DP.2 | EXCEPTION (dono `data-platform-team`) |
| Chave `alias/dp-lab-no-rotation` | DP.3 (DP.4 e DP.5 passam) | AUTO |
| Secret `dp-lab/demo-app/db-password` | DP.6 | MANUAL |
| Fila `dp-lab-orders` | DP.7, DP.10 | AUTO |
| Disco `dp-lab-data-disk` | DP.12 | MANUAL |
| Certificado `dp-lab.example.com` | DP.11 | MANUAL |
| Policy IAM `…LabDataAdmin…` | DP.16 | MANUAL |
| Banco `dp-lab-db` (`--with-rds`) | DP.14 | MANUAL |
| Bucket `dp-lab-pii-…` (dados fictícios que parecem PII; conforme em DP.1, DP.2 e DP.17) | DP.8, DP.15 | MANUAL |
| Conta (região) | DP.8, DP.15 | MANUAL |
| Conta (região) | DP.13 | AUTO |
| Organização (conta de gerenciamento) | DP.9 e DP.18 | AUTO |

O DP.4 e o DP.5 não fazem parte do laboratório: uma chave agendada para exclusão não se cria pelo CloudFormation, e uma key policy aberta para o mundo não se cria nem de brincadeira. Os testes cobrem os dois com recursos simulados. Para ver o DP.4 de verdade, rode o scan logo depois do `--destroy`: a chave do laboratório fica 7 dias em `PendingDeletion`.
