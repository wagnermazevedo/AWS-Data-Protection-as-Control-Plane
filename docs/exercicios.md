# Exercícios do episódio 4: Data Protection as Control Plane

Cinco exercícios, na ordem. Juntos, eles cobrem as **seis práticas** do episódio:

| # | Prática | Controles | Exercício |
|---|---|---|---|
| 1 | Criptografia obrigatória e perímetro de dados em todas as contas, com SCP e RCP | DP.9, DP.18 | **1** |
| 2 | Dados em trânsito: TLS e os certificados | DP.2, DP.10, DP.11 | **2** |
| 3 | Dados em repouso: bucket, fila, disco da VM e disco do banco | DP.1, DP.7, DP.12, DP.13, DP.14 | **3** |
| 4 | Achar dado pessoal (PII) e saber quanto o Macie custa | DP.8, DP.15 | **4** |
| 5 | Controle de acesso: IAM com menor privilégio e bucket fechado | DP.16, DP.17 | **5** |
| 6 | Onde as chaves moram: KMS, ACM e Secrets Manager | DP.3, DP.4, DP.5, DP.6, DP.11 | **2, 3 e 5** |

## Antes de começar

- **Conta e usuário:** a conta de gerenciamento da organização do ep. 3, com o usuário `admin-setup`, no CloudShell em `us-east-1`. É lá que a SCP do exercício 1 é criada. Só o "teste de prova" do exercício 1 roda numa conta-membro.
- **Sem a organização do ep. 3?** Tudo funciona, menos o DP.9 e o DP.18: eles aparecem como `NOT_APPLICABLE` numa conta que não é de gerenciamento, ou `ERROR`/`REFUSED` se a OU `SCP-Lab` não existir. Troque o `target_name` em `config/controls/DP.9.yaml` pela OU que você tem.
- **Monte o laboratório uma vez** e use nos cinco exercícios:

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --list
```

O `--list` só mostra, não altera nada: o que o laboratório cria, o problema que cada item tem de propósito e o que existe agora. Para o exercício 3 (banco), monte com `--with-rds` (cerca de US$ 0,02 por hora, 10 minutos para criar).

- **O ciclo de sempre** (use em todos os exercícios):

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
```

- **Primeira leitura do scan:** o resultado inicial tem 16 FAIL (17 com o banco). É o esperado: o laboratório é inseguro de propósito.
- **Ao terminar:** `99 --destroy` desfaz tudo (veja o fim deste arquivo).

---

## Exercício 1: o teto e a cerca (SCP e RCP)

**Prática 1.** Fazer a criptografia valer para todas as contas, sem depender de cada time lembrar.

**Ideia:** são duas políticas da organização, cada uma fazendo o que só ela consegue.
- A **SCP** `scp-dp-encryption-guardrail` (DP.9) limita as **nossas identidades**: nega criar disco EBS sem cifra, criar instância com disco sem cifra, desligar a criptografia padrão do EBS e criar banco RDS sem cifra. EBS e RDS ficam na SCP porque criar um disco é uma ação de quem cria, e a RCP só atua em recursos de alguns serviços.
- A **RCP** `rcp-dp-data-perimeter` (DP.18) limita **quem acessa os nossos recursos** (S3, SQS, KMS e Secrets Manager): nega requisição sem TLS e nega acesso de principal de fora da organização. Isso vale até para quem é de outra conta, coisa que a SCP não alcança. Serviços da AWS ficam fora da regra de organização, para não quebrar CloudTrail, Config e CloudFront.

Nenhuma das duas cifra nada sozinha: elas impedem o erro.

**Passo 1. Veja o que falta (conta de gerenciamento):**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
```

Procure as linhas `DP.9 FAIL … SCP_MISSING` e `DP.18 FAIL … RCP_MISSING`.

**Passo 2. Plan e dry-run:**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
```

O dry-run diz o que faria: criar a SCP e anexar à OU `SCP-Lab`; e, para a RCP, habilitar o tipo de política na raiz, criar e anexar. Nada foi criado ainda.

**Passo 3. Apply:**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
```

Esperado: `OK: SCP scp-dp-encryption-guardrail aplicada na OU SCP-Lab … | VERIFIED` e `OK: RCP rcp-dp-data-perimeter aplicada na OU SCP-Lab … | VERIFIED`.

**Passo 4. Prove que bloqueia (conta-membro da `SCP-Lab`, CloudShell em `us-east-1`):**

```bash
BUCKET=$(aws cloudformation describe-stacks --stack-name dp-control-plane-lab --query "Stacks[0].Outputs[?OutputKey=='InsecureBucketName'].OutputValue" --output text)
aws ec2 create-volume --availability-zone us-east-1a --size 1 --no-encrypted
aws ec2 disable-ebs-encryption-by-default
aws s3api list-objects-v2 --bucket "$BUCKET" --endpoint-url http://s3.us-east-1.amazonaws.com
aws s3api list-objects-v2 --bucket "$BUCKET"
```

Os dois primeiros devem dar `AccessDenied` com "explicit deny in a service control policy" (a SCP). O terceiro é o TLS, e quem nega é a RCP (a mensagem cita a política da organização). O quarto, o mesmo comando por `https`, funciona e lista o `hello.txt`.

> A SCP não vale na conta de gerenciamento. Por isso o teste de prova é na conta-membro. Um banco RDS sem cifra também seria negado, mas não rode o teste de criar banco sem ter visto os três acima negados: se a SCP não estivesse ativa, você criaria um banco de verdade.

**Perguntas:**
1. Por que o remediate recusa anexar na raiz da organização sem `allow_root: true`? E por que a RCP começa na `SCP-Lab`, e não na raiz?
2. A SCP muda algo nos volumes que já existem? (Não. Ela só barra criações novas.)
3. Quantas SCPs cabem numa OU? (5, contando a `FullAWSAccess`.)
4. Por que a regra de "só acesso de dentro da organização" não é uma SCP? (A SCP só vale para as nossas identidades; quem é de fora não passa por ela. A RCP vale no recurso.)

**Console (conta de gerenciamento):** Organizations → Policies → Service control policies e Resource control policies. Em cada uma, a aba **Targets** mostra a OU `SCP-Lab` e a aba **Policy** mostra os statements.

> A regra de organização da RCP só pode ser provada ao vivo com um principal de outra organização. Sem uma conta externa, mostre a política anexada (Policy e Targets) e use o simulador de políticas do IAM.

---

## Exercício 2: dados em trânsito e certificados

**Práticas 2 e 6.** Garantir TLS e acompanhar a saúde dos certificados.

**Controles:** DP.2 (bucket S3 sem TLS), DP.10 (fila SQS sem TLS), DP.11 (certificado ACM).

**Passo 1. Rode o ciclo completo.** No scan, procure:
- `DP.2 FAIL dp-lab-insecure-… TLS_NOT_ENFORCED`
- `DP.10 FAIL dp-lab-orders NO_QUEUE_POLICY`
- `DP.11 FAIL dp-lab.example.com IMPORTED_EXPIRING`

No plan, DP.2 e DP.10 são `AUTO`; o DP.11 é `MANUAL`, porque renovar um certificado depende de quem é dono do domínio.

**Passo 2. Prove o TLS no S3** (o mesmo teste do README, com a URL pré-assinada sempre dentro de `$URL`):

```bash
cd ~
BUCKET=$(aws cloudformation describe-stacks --stack-name dp-control-plane-lab --query "Stacks[0].Outputs[?OutputKey=='InsecureBucketName'].OutputValue" --output text)
URL=$(aws s3 presign "s3://$BUCKET/hello.txt" --expires-in 300)
curl -s -o /dev/null -w "https: %{http_code}\n" "$URL"
curl -s -o /dev/null -w "http:  %{http_code}\n" "${URL/https:/http:}"
```

Depois do apply: `https: 200` e `http: 403`.

**Passo 3. Prove o TLS na fila:**

```bash
cd ~
Q=$(aws sqs get-queue-url --queue-name dp-lab-orders --query QueueUrl --output text)
aws sqs send-message --queue-url "$Q" --message-body "teste" --endpoint-url http://sqs.us-east-1.amazonaws.com
aws sqs send-message --queue-url "$Q" --message-body "teste"
```

O primeiro dá `AccessDenied` (sem TLS); o segundo devolve um `MessageId`.

**Passo 4. Olhe o certificado:**

```bash
cd ~
ARN=$(aws acm list-certificates --query "CertificateSummaryList[?DomainName=='dp-lab.example.com'].CertificateArn" --output text)
aws acm describe-certificate --certificate-arn "$ARN" --query "Certificate.[Status,Type,KeyAlgorithm,NotAfter]" --output table
```

O certificado do laboratório é autoassinado, importado, e vence em 10 dias: por isso aparece como `IMPORTED_EXPIRING`. Certificado importado **não renova sozinho**. Certificado emitido pelo ACM com validação por DNS, sim.

**Desafio:** mude `CERT_EXPIRY_DAYS` em `scanner/checks.py` de 30 para 7 e rode o scan de novo. O que muda? E o que mudaria se a chave fosse `RSA_1024`? (`WEAK_KEY_ALGORITHM`.)

---

## Exercício 3: dados em repouso (bucket, fila, disco da VM e disco do banco)

**Prática 3.** Tudo o que está gravado em disco precisa estar cifrado, e o que nasce depois precisa nascer cifrado.

**Controles:** DP.1 (bucket com SSE-KMS), DP.7 (fila), DP.13 (EBS cifrado por padrão, AUTO), DP.12 (disco EBS existente, MANUAL), DP.14 (banco RDS, MANUAL).

**Por que dois controles de disco?** O DP.13 muda o **futuro**: todo volume novo nasce cifrado. O DP.12 mostra o **passado**: o volume que já existe sem cifra não pode ser cifrado no lugar. Por isso um é AUTO e o outro é MANUAL.

**Passo 1. Rode o ciclo e confira:**

```bash
cd ~
aws ec2 get-ebs-encryption-by-default --region us-east-1
```

Antes do apply: `false`. Depois: `true`. Crie um volume de teste e veja que ele já nasce cifrado:

```bash
cd ~
VOL=$(aws ec2 create-volume --availability-zone us-east-1a --size 1 --query VolumeId --output text)
aws ec2 describe-volumes --volume-ids "$VOL" --query "Volumes[0].Encrypted"
aws ec2 delete-volume --volume-id "$VOL"
```

**Passo 2. Migre o volume do laboratório (DP.12, a mão):**

```bash
cd ~
OLD=$(aws ec2 describe-volumes --filters Name=tag:Name,Values=dp-lab-data-disk --query "Volumes[0].VolumeId" --output text)
SNAP=$(aws ec2 create-snapshot --volume-id "$OLD" --query SnapshotId --output text)
aws ec2 wait snapshot-completed --snapshot-ids "$SNAP"
ENC=$(aws ec2 copy-snapshot --source-region us-east-1 --source-snapshot-id "$SNAP" --encrypted --query SnapshotId --output text)
aws ec2 wait snapshot-completed --snapshot-ids "$ENC"
aws ec2 create-volume --availability-zone us-east-1a --snapshot-id "$ENC" --tag-specifications 'ResourceType=volume,Tags=[{Key=dp-lab,Value=true},{Key=Name,Value=dp-lab-data-disk-enc}]'
```

Numa VM de verdade, entre o snapshot e o novo volume há uma janela de parada para trocar o disco. Rode o scan: o volume novo é `PASS`, o antigo continua `FAIL`. Apague o antigo e os snapshots no fim:

```bash
cd ~
aws ec2 delete-volume --volume-id "$OLD"
aws ec2 delete-snapshot --snapshot-id "$SNAP"
aws ec2 delete-snapshot --snapshot-id "$ENC"
```

**Passo 3. O banco (DP.14), com `--with-rds`:** o scan mostra `DP.14 FAIL dp-lab-db DB_NOT_ENCRYPTED`. A migração é a mesma ideia: snapshot, cópia cifrada e restauração.

```bash
cd ~
aws rds create-db-snapshot --db-instance-identifier dp-lab-db --db-snapshot-identifier dp-lab-db-snap
aws rds wait db-snapshot-available --db-snapshot-identifier dp-lab-db-snap
aws rds copy-db-snapshot --source-db-snapshot-identifier dp-lab-db-snap --target-db-snapshot-identifier dp-lab-db-snap-enc --kms-key-id alias/aws/rds
aws rds wait db-snapshot-available --db-snapshot-identifier dp-lab-db-snap-enc
aws rds restore-db-instance-from-db-snapshot --db-instance-identifier dp-lab-db-enc --db-snapshot-identifier dp-lab-db-snap-enc --db-instance-class db.t4g.micro --no-publicly-accessible
```

O banco novo leva alguns minutos. Quando terminar, rode o scan: ele aparece cifrado. **Apague os dois bancos e os snapshots no mesmo dia** (`aws rds delete-db-instance --db-instance-identifier dp-lab-db-enc --skip-final-snapshot` e `aws rds delete-db-snapshot` para os dois snapshots). O `99 --destroy` apaga o `dp-lab-db`, mas não conhece o `dp-lab-db-enc`.

**Pergunta:** por que o DP.1 mantém a chave que o dono do bucket já escolheu e só liga o Bucket Key?

---

## Exercício 4: achar dados pessoais e calcular o custo do Macie

**Prática 4.** Cifrar não diz **o que** está guardado. O Macie procura dado sensível nos buckets, mas cobra por isso. Antes de ligar, calcule.

**Controles:** DP.8 (Macie ligado) e DP.15 (achados de dado sensível abertos). Os dois são MANUAL: ligar o Macie e decidir o que fazer com um achado são decisões de pessoas.

**Passo 1. Estime o custo (somente leitura, não liga nada):**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/03_macie_cost_estimate.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/03_macie_cost_estimate.py --region us-east-1 --all
```

O primeiro olha só os buckets do laboratório (o `dp-lab-pii-…` entra na conta). O segundo olha **todos** os buckets da região, e é o número que importa para decidir. O script lê o tamanho e a quantidade de objetos de cada bucket no CloudWatch (de graça) e mostra três cenários:

| Cenário | O que paga | Acha PII? |
|---|---|---|
| Só monitoramento | US$ 0,10 por bucket por mês, mais US$ 0,01 por 100 mil objetos | Não |
| Um job em tudo | US$ 1 por GB lido, uma vez, mais o monitoramento | Sim |
| Descoberta automática | Monitoramento, mais US$ 1 por GB da amostra analisada | Sim, por amostragem |

Os preços ficam em `config/macie_pricing.yaml`, com a data em que foram conferidos. O resultado é **ordem de grandeza**: confira em https://aws.amazon.com/macie/pricing/ antes de decidir. Os primeiros 30 dias são grátis (até 150 GB analisados), mas job direcionado não entra no teste grátis.

**Como reduzir a conta:** escolha só os buckets que podem ter dado pessoal, deixe de fora buckets de logs e de artefatos de build, e use a descoberta automática (amostra) antes de um job em tudo.

**Passo 2 (obrigatório, centavos). Ligue o Macie e ache PII de mentira:** este é o centro do exercício, não pule. o laboratório já criou o bucket `dp-lab-pii-…`, com arquivos 100% fictícios que parecem dado pessoal: `clientes-teste.csv` (nome, CPF válido gerado por algoritmo, cartão de teste público, e-mail `@example.com` e telefone), `notas-suporte.txt` (tickets com nome, CPF e e-mail) e um `LEIA-ME.txt` avisando que tudo é fictício. Nada ali é de uma pessoa real. O bucket está em conformidade de propósito (SSE-KMS, TLS e acesso público bloqueado): ele só serve para o Macie achar.

```bash
cd ~
BUCKET=$(aws cloudformation describe-stacks --stack-name dp-control-plane-lab --query "Stacks[0].Outputs[?OutputKey=='PiiBucketName'].OutputValue" --output text)
aws s3 ls "s3://$BUCKET/"
aws macie2 enable-macie
```

Depois crie um job de uma vez só no bucket:

```bash
cd ~
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
aws macie2 create-classification-job --job-type ONE_TIME --name dp-lab-pii \
  --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"$ACCOUNT\",\"buckets\":[\"$BUCKET\"]}]}"
```

O job leva alguns minutos (acompanhe em **Macie → Jobs**). Quando terminar, rode o scan: o DP.8 passa e o DP.15 aparece como `FAIL SENSITIVE_DATA_FOUND`, com a quantidade de achados por tipo. O scan lê só os **metadados** dos achados, nunca os dados.

**Passo 3. Veja os achados e desligue o Macie quando terminar:** no console, **Macie → Findings** mostra os tipos de dado sensível achados em cada arquivo (CPF, cartão, e-mail, telefone). Depois:

```bash
aws macie2 disable-macie
```

(O `99 --destroy` nunca mexe no Macie, de propósito.)

**Pergunta:** o que você faria com um achado de cartão de crédito em um bucket? (Apagar, mascarar, cifrar com uma chave própria ou justificar com dono. Quem decide é a pessoa responsável pelo dado.)

---

## Exercício 5: menor privilégio e bucket fechado

**Prática 5.** Quem pode acessar o dado importa tanto quanto a chave.

**Controles:** DP.16 (policy IAM larga demais) e DP.17 (S3 Block Public Access). O DP.5, do ep. 4, já cuida da key policy aberta.

**Passo 1. DP.17: feche o bucket.** O scan mostra `DP.17 FAIL dp-lab-insecure-… NO_PUBLIC_ACCESS_BLOCK`, e o remediate liga as quatro opções (AUTO). Confira:

```bash
cd ~
aws s3api get-public-access-block --bucket "$BUCKET"
```

Bucket que precisa ser público de propósito (site estático) deve ter as tags `dp-exception` e `exception-owner`. O plan o trata como `EXCEPTION` e não o altera.

**Passo 2. DP.16: ache a policy larga demais.** O scan mostra `DP.16 FAIL … BROAD_DATA_ACCESS`: a policy do laboratório libera `s3:*`, `kms:*` e `secretsmanager:*` em `Resource "*"`. É MANUAL porque só quem conhece a aplicação sabe o que ela realmente usa.

**Passo 3. Troque pela versão enxuta.** Primeiro ache a policy e a chave:

```bash
cd ~
POLICY=$(aws iam list-policies --scope Local --query "Policies[?contains(PolicyName,'LabDataAdmin')].Arn" --output text)
KEY=$(aws kms describe-key --key-id alias/dp-control-plane --query KeyMetadata.Arn --output text)
```

(Se a chave `alias/dp-control-plane` ainda não existir, rode o apply do exercício 3 antes.) Depois crie a versão nova, que só lê o bucket do laboratório e só usa a chave pelo S3:

```bash
cd ~
cat > /tmp/policy-enxuta.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "LerSoOBucketDoLab", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::$BUCKET/*"},
    {"Sid": "UsarSoAChaveDoModulo", "Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "$KEY",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}}
  ]
}
EOF
aws iam create-policy-version --policy-arn "$POLICY" --policy-document file:///tmp/policy-enxuta.json --set-as-default
```

Rode o scan de novo: o DP.16 passa. Repare no que mudou: ações específicas, recurso específico e uma condição. Para descobrir **o que a aplicação realmente usa**, em vez de chutar, use o IAM Access Analyzer: ele gera uma policy a partir do CloudTrail.

**Passo 4. As chaves, de ponta a ponta.** Leia no último scan o que ele disse de cada chave e de cada segredo:
- DP.3: a chave do laboratório sem rotação (AUTO, o apply liga).
- DP.4: chave agendada para exclusão (aparece depois do `--destroy`, MANUAL).
- DP.5: key policy com `Principal "*"` sem condição (MANUAL).
- DP.6: o secret sem rotação (MANUAL).

**Pergunta:** por que o `kms:Decrypt` com `kms:ViaService` é mais seguro do que o mesmo `kms:Decrypt` sem a condição?

---

## Arrume a casa

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy
```

O `--destroy` apaga as stacks (inclusive a do banco, se existir), o certificado do laboratório, a SCP `scp-dp-encryption-guardrail` e a RCP `rcp-dp-data-perimeter` (só se tiverem a tag `ManagedBy`), agenda a exclusão da chave `alias/dp-control-plane` e **nunca** mexe no Macie nem na criptografia padrão do EBS. A criptografia padrão ligada pode ficar: é uma boa proteção para a conta.

O que você criou à mão e o `--destroy` não conhece: os volumes e snapshots do exercício 3, o banco `dp-lab-db-enc`, o job e o Macie do exercício 4, e a versão nova da policy IAM (apagada junto com a policy, na stack).

## Quanto custa

| Item | Custo aproximado |
|---|---|
| Chave KMS (laboratório e `alias/dp-control-plane`) | US$ 1 por mês cada, proporcional |
| Secret | US$ 0,40 por mês, proporcional |
| Disco EBS de 1 GB | US$ 0,08 por mês, proporcional |
| Banco RDS (`--with-rds`) | cerca de US$ 0,02 por hora |
| Certificado importado, SCP, IAM, `--list` | grátis |
| Macie (exercício 4) | centavos para um bucket pequeno, com 30 dias grátis |

Montando e desmontando no mesmo dia, centavos; com o banco, alguns centavos a mais por hora.
