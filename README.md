# AWS Data Protection as Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <a href="#-português">Português</a> •
  <a href="#-english">English</a> •
  <a href="README.es.md">Español</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topologia do Data Protection as Control Plane" width="900">
</p>

---

## 🇧🇷 Português

No episódio anterior, as SCPs viraram o teto da organização: o que ninguém pode fazer, em conta nenhuma. É lá que dá para tornar a proteção de dados **obrigatória**, por exemplo negando `kms:ScheduleKeyDeletion` para quem não é da equipe de segurança. Hoje a gente desce do teto e cuida do que mora embaixo dele: **o dado**.

E começo com um mito. Desde 2023, todo objeto novo no S3 nasce cifrado. Então está resolvido? Não. Cifrado com qual chave? Quem controla essa chave? E quem consegue provar tudo isso amanhã de manhã, quando o auditor chegar?

Este repositório responde essas perguntas com o mesmo contrato de sempre, scan, plan e remediate, para S3, KMS, Secrets Manager, SQS, EBS, RDS, ACM, IAM, Organizations (SCP e RCP) e Macie.

> Este repositório faz parte da série **AWS Security Control Plane** e nasce do template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mesmo contrato, mesmas saídas, mesmo `test-control-plane.sh`.
>
> ⚠️ **Rode numa conta de testes.** O laboratório cria recursos sem proteção de propósito. E, por segurança, o módulo só enxerga recursos com a tag `dp-lab=true`.

### Antes de tudo: clone (ou atualize) a série no AWS CloudShell

O AWS CloudShell é um terminal no navegador que já vem autenticado, com a AWS CLI e o Git instalados. É o jeito mais rápido de testar a série inteira.

**Clone (ou atualize) os módulos da série no `$HOME`**

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # já clonado: só atualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primeira vez: clona
    fi
done
```

O mesmo comando serve para a primeira vez e para atualizar depois. O `--ff-only` nunca mistura mudanças: se você alterou algum arquivo localmente, o Git avisa e não mexe naquele repositório.

(Se a GitHub CLI não estiver autenticada, rode `gh auth login` antes. Ou clone só o módulo que quiser com `git clone`.)

### O que você vai aprender aqui

- Responder, com evidência, **as três perguntas** da proteção de dados: o dado está cifrado, quem controla a chave e se você consegue provar.
- Entender o KMS sem mistério: envelope encryption, chave da AWS ou chave sua, rotação e S3 Bucket Key.
- Juntar uma regra de TLS a uma bucket policy **sem apagar** o que já estava lá.
- Limitar o alcance de um script por **tag**, para ele nunca tocar em produção sem você mandar.
- Separar o que o script corrige sozinho do que precisa de gente: excluir uma chave, abrir uma key policy e girar um segredo são decisões humanas.

### As seis práticas do episódio

| # | Prática | Controles | Onde praticar |
|---|---|---|---|
| 1 | **Criptografia obrigatória e perímetro de dados em todas as contas**, com SCP e RCP | DP.9, DP.18 | [Exercício 1](docs/exercicios.md) |
| 2 | **Dados em trânsito**: TLS obrigatório e saúde dos certificados | DP.2, DP.10, DP.11 | Exercício 2 |
| 3 | **Dados em repouso**: bucket S3, fila, disco da VM (EBS) e disco do banco (RDS) | DP.1, DP.7, DP.12, DP.13, DP.14 | Exercício 3 |
| 4 | **Descobrir dado pessoal (PII)** e saber o custo do Macie antes de ligar | DP.8, DP.15 e o script 03 | Exercício 4 |
| 5 | **Controle de acesso**: IAM com menor privilégio e bucket fechado | DP.16, DP.17 | Exercício 5 |
| 6 | **Onde as chaves moram**: KMS, ACM e Secrets Manager | DP.3, DP.4, DP.5, DP.6, DP.11 | Exercícios 2, 3 e 5 |

Os cinco exercícios, com os comandos de cada um, estão em [docs/exercicios.md](docs/exercicios.md).

### A história em três perguntas

**1. O dado está cifrado?** Em repouso, no bucket e na fila. E em trânsito: dado que viaja sem TLS é dado que qualquer um no caminho consegue ler.

**2. Quem controla a chave?** Uma chave gerenciada pela AWS (`aws/s3`, `aws/sqs`) resolve o básico, mas você não escreve a política dela nem decide quando ela morre. Uma chave gerenciada por você no KMS dá esse controle, e controle traz responsabilidade: rotação, exclusão com cuidado e uma key policy que não seja aberta para o mundo.

**3. Eu consigo provar?** Segredos com rotação, um serviço que procura dado sensível onde ele não deveria estar (o Macie) e evidência guardada a cada execução.

> Criptografia que ninguém consegue provar que está ligada é só uma boa intenção.

### KMS em trinta segundos

O KMS não cifra o seu arquivo de dez gigas. Ele gera uma **chave de dados**, e é ela que cifra o arquivo. Depois, a chave do KMS cifra essa chave de dados, que fica guardada junto com o objeto. Isso se chama **envelope encryption**, e a chave principal nunca sai do KMS.

Por isso a **key policy** importa tanto: ela diz quem pode pedir para o KMS abrir o envelope. E o **S3 Bucket Key** faz o bucket reaproveitar a chave de dados por um tempo, em vez de chamar o KMS a cada objeto: menos chamadas, menos custo, mesma proteção.

### Os controles deste episódio

| Controle | Pergunta | O que ele verifica | O que o código faz |
|---|---|---|---|
| **DP.1** | Cifrado? | Bucket com criptografia padrão SSE-KMS e S3 Bucket Key | Corrige sozinho (AUTO): usa a chave `alias/dp-control-plane`, ou mantém a chave que o dono já escolheu e só liga o Bucket Key |
| **DP.2** | Cifrado? | Bucket policy nega requisições sem TLS (`aws:SecureTransport`) | Corrige sozinho (AUTO): junta o statement `DenyInsecureTransport` sem apagar os outros |
| **DP.7** | Cifrado? | Fila SQS criptografada em repouso | Corrige sozinho (AUTO): liga SSE-SQS, sem custo de KMS |
| **DP.3** | Quem controla a chave? | Chave KMS do cliente com rotação automática | Corrige sozinho (AUTO) |
| **DP.4** | Quem controla a chave? | Chave KMS agendada para exclusão | Avisa, com runbook (MANUAL) |
| **DP.5** | Quem controla a chave? | Key policy com `Principal "*"` sem condição | Avisa, com runbook (MANUAL) |
| **DP.6** | Consigo provar? | Secret do Secrets Manager com rotação automática | Avisa, com runbook (MANUAL) |
| **DP.8** | Consigo provar? | Amazon Macie habilitado na região | Avisa (MANUAL, por causa do custo); vira AUTO trocando uma linha |
| **DP.9** | Prática 1 | SCP `scp-dp-encryption-guardrail` anexada: nega criar disco EBS ou banco RDS sem cifra e desligar o EBS padrão | Corrige sozinho (AUTO): cria e anexa a uma OU (`SCP-Lab`). Só na conta de gerenciamento |
| **DP.10** | Prática 2 | Queue policy nega requisições sem TLS | Corrige sozinho (AUTO): junta o `DenyInsecureTransport` |
| **DP.11** | Práticas 2 e 6 | Certificado ACM emitido, chave forte, mais de 30 dias para vencer | Avisa, com runbook (MANUAL) |
| **DP.12** | Prática 3 | Disco EBS cifrado | Avisa, com runbook (MANUAL): volume existente não se cifra no lugar |
| **DP.13** | Prática 3 | Criptografia padrão do EBS ligada na região | Corrige sozinho (AUTO): volumes novos já nascem cifrados |
| **DP.14** | Prática 3 | Banco RDS com storage cifrado | Avisa, com runbook (MANUAL): restaurar de snapshot cifrado |
| **DP.15** | Prática 4 | Sem achados de dado sensível abertos no Macie | Avisa (MANUAL): quem decide é o dono do dado |
| **DP.16** | Prática 5 | Policy IAM sem serviço de dados inteiro nem leitura sensível em `Resource "*"` | Avisa, com runbook (MANUAL) |
| **DP.18** | Práticas 1 e 2 | RCP `rcp-dp-data-perimeter` anexada: nega requisição sem TLS e acesso de fora da organização a S3, SQS, KMS e Secrets Manager | Corrige sozinho (AUTO): habilita o tipo RCP, cria e anexa à mesma OU. Só na conta de gerenciamento |
| **DP.17** | Prática 5 | S3 Block Public Access com as quatro opções ligadas | Corrige sozinho (AUTO); site público de propósito entra como exceção |

Os manuais são manuais de propósito. Cancelar a exclusão de uma chave é decisão de quem a agendou. Reescrever uma key policy por script pode trancar a chave para sempre. Ligar a rotação de um segredo sem uma função que saiba trocar a senha no banco quebra a aplicação. E o Macie cobra por bucket e por volume analisado: ligar é decisão de orçamento, não de script.

Cada controle mora no seu próprio arquivo, em `config/controls/DP.N.yaml`, com o equivalente no Security Hub (`S3.17`, `S3.5`, `KMS.4`, `KMS.3`, `SecretsManager.1`, `SQS.1`, `Macie.1`, `ACM.1`, `EC2.3`, `EC2.7`, `RDS.3`, `IAM.1`, `S3.8`) e a técnica do MITRE ATT&CK. Os detalhes estão em [docs/controles.md](docs/controles.md).

### Como funciona: scan, plan e remediate

1. **Scan, que só olha.** Lista buckets, chaves, secrets, filas, discos, bancos, certificados e policies IAM da região, separa os que têm a tag do escopo e avalia cada controle neles. Os outros nem têm a configuração lida: só entram na contagem de "fora do escopo", para você saber que existem. O scan nunca lê o valor de um secret nem o conteúdo de um objeto.
2. **Plan, que só decide.** Cruza cada item com o `config/protection_map.yaml` e os arquivos de `config/controls/`, e escreve um plano: `AUTO`, `MANUAL` (com motivo e runbook), `EXCEPTION` ou `NO_ACTION`. Ele também mostra o preview do impacto: o estado atual e o esperado depois da correção.
3. **Remediate, que age com cuidado.** Por padrão roda em dry-run. No modo apply, lê cada recurso ao vivo de novo, confere se ele continua no escopo e sem exceção, corrige e confere outra vez no final (`VERIFIED`).

> **A regra de ouro:** nada é alterado sem querer. Em dry-run, nenhuma API de escrita é chamada.

**As travas de segurança do próprio módulo:**
- **Escopo por tag.** Por padrão, só recursos com `dp-lab=true` (`targets` no mapa). Para olhar a conta inteira, troque para `mode: all`, conscientemente, e leia o dry-run antes de qualquer apply.
- **Exceção com dono.** Um recurso com a tag `dp-exception` (o motivo) e `exception-owner` (o responsável) vira `EXCEPTION`. Sem dono, volta para `MANUAL`.
- **Tags conferidas ao vivo.** Se alguém tirar a tag do escopo, ou colocar a de exceção, entre o plan e o apply, o remediate recusa (`REFUSED`) e não mexe em nada.
- **A chave de cada um.** O DP.1 nunca troca uma chave KMS que o dono escolheu. E só usa a `alias/dp-control-plane` se ela tiver a tag `ManagedBy=aws-data-protection-control-plane`; se o alias existir com outro dono, ele para e pede revisão.
- **Policy que só cresce.** O DP.2 lê a bucket policy, junta o statement dele pelo `Sid` e mantém todos os outros. Rodar duas vezes dá a mesma policy, e ele respeita o limite de 20 KB do S3.

### Mão na massa no AWS CloudShell

Todos os comandos rodam a partir do seu `$HOME`, numa conta de testes, em `us-east-1`.

**1. Clone e instale**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-Data-Protection-as-Control-Plane.git
pip3 install -r ~/AWS-Data-Protection-as-Control-Plane/requirements.txt
```

**2. Monte o laboratório**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1
```

Digite `LAB` para confirmar. O script 99 sobe a stack `dp-control-plane-lab` (o CloudFormation está em `lab_insecure/dataprotection-lab.yaml`), com tudo marcado com `dp-lab=true`. Para incluir o banco do DP.14, acrescente `--with-rds` (cerca de US$ 0,02 por hora; leva uns 10 minutos). Para só ver o que o laboratório cria e o que existe agora, sem mudar nada, use `--list`:

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --list
```


| Recurso | O problema | Controle |
|---|---|---|
| Bucket `dp-lab-insecure-…` | Só SSE-S3, nenhuma regra de TLS e sem Block Public Access (a policy tem um statement `AllowAccountRead`, que precisa sobreviver) | DP.1, DP.2 e DP.17 |
| Bucket `dp-lab-exception-…` | O mesmo problema, com `dp-exception` e `exception-owner=data-platform-team` | EXCEPTION |
| Chave `alias/dp-lab-no-rotation` | Chave do cliente sem rotação | DP.3 |
| Secret `dp-lab/demo-app/db-password` | Valor de mentira, sem rotação | DP.6 |
| Fila `dp-lab-orders` | `SqsManagedSseEnabled: false` e sem regra de TLS | DP.7 e DP.10 |
| Disco EBS `dp-lab-data-disk` | 1 GB sem cifra | DP.12 |
| Policy IAM `…LabDataAdmin…` | `s3:*`, `kms:*` e `secretsmanager:*` em `Resource "*"` (o script 99 coloca a tag, o CloudFormation não etiqueta policy) | DP.16 |
| Certificado `dp-lab.example.com` | Autoassinado, importado no ACM com o `openssl`, vence em 10 dias | DP.11 |
| Bucket `dp-lab-pii-…` | Em conformidade (SSE-KMS, TLS, acesso público bloqueado), com arquivos **fictícios** que parecem dado pessoal (CPF válido gerado por algoritmo, cartão de teste público, e-mails `@example.com`) para o Macie achar | DP.8 e DP.15 |
| Banco `dp-lab-db` (só com `--with-rds`) | Storage sem cifra | DP.14 |

O DP.9 (SCP), o DP.18 (RCP) e o DP.13 (EBS padrão) não precisam de recurso: são da organização e da região.

Ele também grava um `hello.txt` no bucket inseguro, para a demonstração do TLS. O DP.4 e o DP.5 ficam de fora do laboratório: uma chave agendada para exclusão não se cria pelo CloudFormation, e abrir uma key policy para o mundo não é algo que a gente faça nem de brincadeira. Os testes cobrem os dois com recursos simulados (e veja a dica do passo 6).

**3. Rode o ciclo**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
```

O que você deve ver:
- **Scan:** DP.1, DP.2 e DP.17 com FAIL no bucket inseguro, DP.3 na chave, DP.6 no secret, DP.7 e DP.10 na fila, DP.8 dizendo que o Macie não está habilitado (e o DP.15 como `NOT_APPLICABLE`), DP.9 e DP.18 sem a SCP e a RCP, DP.11 no certificado, DP.12 no disco, DP.13 com o EBS padrão desligado e DP.16 na policy larga. O bucket de exceção também falha, mas com o dono anotado. E a linha de escopo diz quantos recursos sem a tag ficaram de fora.
- **Plan:** 9 AUTO (DP.1, DP.2, DP.3, DP.7, DP.9, DP.10, DP.13, DP.17 e DP.18), 2 EXCEPTION (o bucket de exceção) e 5 MANUAL (DP.6, DP.8, DP.11, DP.12 e DP.16, mais o DP.14 com `--with-rds`, todos com o link do runbook). Não precisa passar caminho nenhum: o plan pega sozinho o scan mais recente em `outputs/` e grava `outputs/remediation_plan.yaml`, que o remediate lê.
- **Dry-run:** só mensagens `DRY-RUN`, inclusive "criaria a chave alias/dp-control-plane".
- **Apply:** cria a chave do módulo (com rotação e a tag `ManagedBy`), a SCP e a RCP (anexadas à OU `SCP-Lab`), corrige os nove itens AUTO e termina cada um com `VERIFIED`. Rode o scan de novo e eles aparecem como PASS.

Ou deixe o orquestrador do template fazer tudo:

```bash
cd ~
~/AWS-Data-Protection-as-Control-Plane/test-control-plane.sh AWS-Data-Protection-as-Control-Plane dry-run
```

**4. Prove que o TLS é obrigatório**

```bash
cd ~
BUCKET=$(aws cloudformation describe-stacks --stack-name dp-control-plane-lab --query "Stacks[0].Outputs[?OutputKey=='InsecureBucketName'].OutputValue" --output text)
URL=$(aws s3 presign "s3://$BUCKET/hello.txt" --expires-in 300)
curl -s "$URL"
curl -s -o /dev/null -w "https: %{http_code}\n" "$URL"
curl -s -o /dev/null -w "http:  %{http_code}\n" "${URL/https:/http:}"
```

Com `https`, o `hello.txt` aparece e o status é `200`. Com `http`, o status é `403`: o S3 negou por causa do `DenyInsecureTransport`. Rode os mesmos comandos antes do apply e os dois dão `200`: é o DP.2 fazendo efeito.

> **Gravando?** A URL pré-assinada carrega a sua credencial na própria URL (`X-Amz-Credential`, `X-Amz-Signature` e, no CloudShell, `X-Amz-Security-Token`). Por isso ela fica guardada em `$URL` e nunca aparece na tela: nada de `echo $URL`, nada de `curl -v`. O `curl` acima mostra só o conteúdo e o código HTTP.

**5. Confira a policy que sobreviveu**

```bash
cd ~
aws s3api get-bucket-policy --bucket "$BUCKET" --query Policy --output text | python3 -m json.tool
```

Lá estão os dois statements: o `AllowAccountRead`, que já existia, e o `DenyInsecureTransport`, que o DP.2 juntou.

**6. Arrume a casa**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy
```

O `--destroy` desfaz tudo o que o laboratório e o apply criaram, com cuidado:
- esvazia e apaga os buckets da stack, e apaga a stack (o secret e a fila vão junto, e a chave do laboratório fica 7 dias em `PendingDeletion`);
- agenda a exclusão, também em 7 dias, da chave `alias/dp-control-plane`, **só** se ela tiver a tag `ManagedBy=aws-data-protection-control-plane` e nada fora do laboratório depender dela (buckets, filas ou grants). Se depender, ela fica e o script avisa;
- apaga o certificado `dp-lab.example.com` e a stack do banco, se existirem;
- remove a SCP `scp-dp-encryption-guardrail` e a RCP `rcp-dp-data-perimeter`, **só** se tiverem a tag `ManagedBy` (precisa rodar na conta de gerenciamento);
- **nunca** mexe no Macie nem na criptografia padrão do EBS.

> **Dica para ver o DP.4:** rode o scan logo depois do `--destroy`. A chave do laboratório ainda tem a tag `dp-lab` e está em `PendingDeletion`: o DP.4 aparece como FAIL, e o plan manda para MANUAL. O script não decide sozinho se uma chave vive ou morre. Se mudar de ideia, ainda dá tempo: `aws kms cancel-key-deletion`.

### Quanto o Macie vai custar? (script 03)

Antes de ligar o Macie, estime. O script lê só o tamanho e a quantidade de objetos dos buckets (métricas gratuitas do CloudWatch), não liga nada e não lê nenhum objeto:

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/03_macie_cost_estimate.py --region us-east-1 --all
```

Ele mostra três cenários: só monitoramento (US$ 0,10 por bucket por mês, mais US$ 0,01 por 100 mil objetos, sem achar PII), um job que lê tudo uma vez (US$ 1 por GB) e a descoberta automática por amostragem. Os preços ficam em `config/macie_pricing.yaml`, com a data da conferência. O número é **ordem de grandeza**: confira na [página de preços do Macie](https://aws.amazon.com/macie/pricing/) antes de decidir.

### Quer adicionar um controle novo?

Vamos usar como exemplo o **DP.19: tópico SNS criptografado em repouso**. Ele segue o mesmo caminho do DP.7, da fila SQS:

1. **Declare o controle.** Crie `config/controls/DP.19.yaml` com o `id`, a `decision` (`AUTO`), a `action` (`sns_enable_sse`) e o parâmetro da chave (`alias/aws/sns` ou a `alias/dp-control-plane`). O `include` do mapa já lê o arquivo novo. Só com esse arquivo, o scan já avisa: `ERROR NO_CHECK`, porque falta o próximo passo.
2. **Ensine o inventário e o scanner.** Em `scanner/inventory.py`, um `list_topics` e um `load_topic` (o nome do tópico como locator, com as tags) e um tipo `topic` em `KINDS`. Em `scanner/checks.py`, um `check_topic_encryption` que lê o atributo `KmsMasterKeyId`, registrado em `CHECKS` como `"DP.19": ("topic", ...)`, e uma linha em `EXPECTED`.
3. **Escreva a correção.** Crie `remediate/sns_enable_sse.py`, que chama `set_topic_attributes` com `KmsMasterKeyId`, sempre respeitando o dry-run, e registre no `REGISTRY` do `remediate/__init__.py`. O `remediate/engine.py` cuida do resto: escopo, exceção, NOOP e `VERIFIED`.
4. **Libere o serviço.** Adicione `"sns"` ao `SERVICES` do `lib/aws.py` e as permissões `sns:ListTopics`, `sns:ListTagsForResource`, `sns:GetTopicAttributes` e `sns:SetTopicAttributes`.
5. **Laboratório e testes.** Um `AWS::SNS::Topic` sem `KmsMasterKeyId` e com a tag `dp-lab` no `lab_insecure/dataprotection-lab.yaml`, e um `FakeSNS` no `tests/fakes.py`. Rode os testes e o ciclo.

O passo a passo completo, com o código, está em [docs/novo-controle-dp19.md](docs/novo-controle-dp19.md). Se o arquivo tiver um ID repetido, uma decisão inválida ou um AUTO sem `action`, o scan e o plan param com erro antes de qualquer mudança.

### O que fica salvo em cada execução

Cada execução cria uma pasta nova dentro de `outputs/`, com a data e a hora no nome (por exemplo, `outputs/20261015T143000Z/`), e nada é sobrescrito:

- **YAML** (`dataprotection_scan_export.yaml`): a entrada do plan.
- **JSON** (`dataprotection_scan_export.json`): a fonte da verdade.
- **CSV** (`dataprotection_scan_export.csv`): pronto para o Amazon Athena. Por causa do modo gravação, ele sai mascarado: para analisar os valores reais no Athena, rode com `--no-mask`.
- **Markdown** (`summary.md`): um resumo para ler rápido, com a linha de escopo.

O plano fica em `outputs/remediation_plan.yaml`. O remediate grava `dataprotection_remediation_results.json`, `.csv` e o `summary.md` numa pasta nova, com cada chamada de API que fez (`changes`). Se o auditor perguntar se o bucket está cifrado, desde quando e com qual chave, a resposta está ali. O remediate não grava YAML de propósito, para o `test-control-plane.sh` continuar achando o YAML do scan mais recente.

### Gravando ou compartilhando a tela? Modo gravação

O modo gravação vem **ligado por padrão**. No terminal, no `summary.md` e nos CSVs, o número da conta, ARNs, IDs de chave KMS, e-mails, IPs públicos e nomes de recursos fora do laboratório viram apelidos (por exemplo, a conta fica visivelmente mascarada terminando em `XXXX`, como `47130982XXXX`, ou `bucket-3f9a1c2e` no lugar de um bucket de produção). O mesmo valor vira sempre o mesmo apelido, então dá para acompanhar a demo. Os nomes do laboratório (`dp-lab-…`, `dp-lab/…`, `alias/dp-lab-…`, `alias/dp-control-plane` e a stack `dp-control-plane-lab`) continuam legíveis.

- Os arquivos **YAML e JSON continuam com os valores reais**, porque o plan e o remediate precisam deles para agir. Não abra esses arquivos na gravação.
- Para ver tudo real no terminal, acrescente `--no-mask` ao comando, ou use `SCP_MASK=0`:

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1 --no-mask
SCP_MASK=0 python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
```

- Os apelidos saem de uma chave local, `outputs/.mask-key`, criada na primeira execução. Ela já está no `.gitignore`: **nunca** faça commit dela nem a compartilhe.

### Permissões necessárias

- **Scan:** `s3:ListAllMyBuckets`, `s3:GetBucketTagging`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPolicy`, `kms:ListKeys`, `kms:DescribeKey`, `kms:ListAliases`, `kms:ListResourceTags`, `kms:GetKeyRotationStatus`, `kms:GetKeyPolicy`, `secretsmanager:ListSecrets`, `secretsmanager:DescribeSecret`, `sqs:ListQueues`, `sqs:ListQueueTags`, `sqs:GetQueueUrl`, `sqs:GetQueueAttributes`, `macie2:GetMacieSession`, `macie2:GetFindingStatistics`, `s3:GetBucketPublicAccessBlock`, `sqs:GetQueueAttributes` (inclui a policy), `ec2:DescribeVolumes`, `ec2:GetEbsEncryptionByDefault`, `ec2:GetEbsDefaultKmsKeyId`, `rds:DescribeDBInstances`, `acm:ListCertificates`, `acm:DescribeCertificate`, `acm:ListTagsForCertificate`, `iam:ListPolicies`, `iam:ListPolicyTags`, `iam:GetPolicyVersion`, `organizations:ListPolicies`, `organizations:DescribePolicy`, `organizations:ListTargetsForPolicy`, `organizations:DescribeOrganization` (as de Organizations só na conta de gerenciamento) e `sts:GetCallerIdentity`. Repare: nada de `secretsmanager:GetSecretValue`.
- **Estimativa do Macie (script 03):** `s3:ListAllMyBuckets`, `s3:GetBucketTagging` e `cloudwatch:GetMetricStatistics`.
- **Apply:** além das de scan, `s3:PutEncryptionConfiguration`, `s3:PutBucketPolicy`, `kms:CreateKey`, `kms:TagResource`, `kms:EnableKeyRotation`, `kms:CreateAlias` `sqs:SetQueueAttributes`, `s3:PutBucketPublicAccessBlock`, `ec2:EnableEbsEncryptionByDefault` e, na conta de gerenciamento, `organizations:ListRoots`, `organizations:ListOrganizationalUnitsForParent`, `organizations:EnablePolicyType`, `organizations:CreatePolicy`, `organizations:UpdatePolicy`, `organizations:AttachPolicy` e `organizations:TagResource`. Com o DP.8 em AUTO, também `macie2:EnableMacie`, `macie2:UpdateMacieSession` e `iam:CreateServiceLinkedRole`.
- **Laboratório:** `cloudformation:*` na stack do lab, a criação e a exclusão dos recursos dela (S3, KMS, Secrets Manager, SQS, EC2/EBS e IAM), `iam:TagPolicy`, `acm:ImportCertificate`, `acm:DeleteCertificate`, `organizations:DetachPolicy`, `organizations:DeletePolicy`, `organizations:ListTagsForResource`, `s3:PutObject`, `s3:ListBucketVersions`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, `kms:ListGrants`, `kms:DeleteAlias` e `kms:ScheduleKeyDeletion`.

### Quanto custa

- **Chaves KMS:** cerca de US$ 1 por mês cada uma, proporcional às horas de uso. O laboratório cria uma, e o apply cria a `alias/dp-control-plane`. As chamadas ao KMS têm uma camada gratuita mensal, e o Bucket Key diminui o número delas.
- **Secret:** cerca de US$ 0,40 por mês, também proporcional.
- **S3 e SQS:** centavos, com o volume do laboratório.
- **Disco EBS de 1 GB:** cerca de US$ 0,08 por mês, proporcional.
- **Banco RDS (`--with-rds`):** cerca de US$ 0,02 por hora. É o único item do laboratório que vale apagar no mesmo dia.
- **Certificado importado, SCP e IAM:** grátis.
- **Macie:** o módulo **não** liga o Macie (DP.8 é MANUAL). Se você trocar para AUTO, são 30 dias grátis e depois cobrança por bucket monitorado e por GB analisado. Rode o `03_macie_cost_estimate.py` antes de decidir.

Montando e desmontando no mesmo dia, o laboratório fica em centavos. Confira sempre a página de preços da AWS da sua região.

### Testes

```bash
cd ~
python3 -m unittest discover -s ~/AWS-Data-Protection-as-Control-Plane/tests -v
```

Os testes rodam numa conta simulada, sem precisar de AWS, e validam cada chamada contra o modelo oficial da API do botocore. Eles cobrem o scan do laboratório sem escrita, os recursos sem a tag ignorados, as decisões do plano (AUTO, MANUAL, EXCEPTION e exceção sem dono), o dry-run sem nenhuma chamada de escrita, o apply seguido de um scan com PASS, o merge do DP.2 mantendo os statements, a chave escolhida pelo dono, o alias de outro dono, o recurso que saiu do escopo, o DP.4 e o DP.5 com recursos simulados, o Macie em AUTO, os erros do mapa, o setup, o `--list` e o destroy do laboratório, a SCP e a RCP (criar, habilitar o tipo, atualizar, repetir e recusar alvo desconhecido ou raiz), o EBS padrão, o certificado, as regras de menor privilégio, o Macie com achados, a estimativa de custo do Macie e o modo gravação (tela, CSV e `summary.md` mascarados; YAML e JSON reais; `--no-mask` e `SCP_MASK=0`).

### Onde fica cada coisa

```text
AWS-Data-Protection-as-Control-Plane/
├── test-control-plane.sh               # Orquestrador de testes do template
├── scripts/
│   ├── 00_dataprotection_scan.py       # Olha
│   ├── 01_dataprotection_plan.py       # Decide
│   ├── 02_dataprotection_remediate.py  # Age
│   ├── 03_macie_cost_estimate.py       # Estima o custo do Macie (só leitura)
│   └── 99_dataprotection_lab_setup.py  # Monta, lista (--list) e desmonta o laboratório
├── config/
│   ├── protection_map.yaml             # O cérebro: escopo, exceções e include
│   ├── macie_pricing.yaml              # Preços do Macie usados pelo script 03
│   └── controls/DP.1.yaml … DP.18.yaml # Um arquivo por controle
├── scanner/
│   ├── inventory.py                    # Lista e lê buckets, chaves, secrets, filas, discos, bancos, certificados e policies (só leitura)
│   └── checks.py                       # Avalia DP.1 a DP.18
├── remediate/                          # engine.py (o passo a passo) e uma correção pequena por ação
├── lab_insecure/                       # CloudFormation do laboratório (e do banco opcional)
├── lib/                                # Clientes AWS, saídas, policies, escopo, leitor do mapa e mask.py (modo gravação)
├── tests/                              # Testes offline
├── reports/                            # Relatórios consolidados
├── outputs/                            # Saídas de cada execução
└── docs/                               # Arquitetura, controles, topologia, exercícios e o passo a passo do DP.19
```

### Desafio da semana

Escreva o **DP.19: tópico SNS criptografado em repouso**! Siga o passo a passo de [docs/novo-controle-dp19.md](docs/novo-controle-dp19.md), use o DP.7 como modelo, coloque um tópico inseguro no laboratório e mande um pull request. Os melhores aparecem no próximo episódio. E no final, não esqueça do `--destroy`.

### Próximo episódio

Hoje a gente garantiu que o dado está cifrado e que a chave está sob controle. Mas quem pode pedir para a chave decifrar? Isso é identidade. No episódio 5, **IAM & Identity as Control Plane**: privilégio em excesso, permission sets e CIEM.

---

## 🇺🇸 English

In the previous episode, SCPs became the organization's ceiling, and that is where data protection can be made **mandatory**. Today we look at what lives under that ceiling: **the data**. Since 2023 every new S3 object is encrypted, but with which key? Who controls that key? And who can prove it tomorrow morning when the auditor shows up?

This repository answers three questions with the series contract (scan, plan, remediate) for S3, KMS, Secrets Manager, SQS, EBS, RDS, ACM, IAM, Organizations (SCP) and Macie: **Is the data encrypted? Who controls the key? Can I prove it?**

> Part of the **AWS Security Control Plane** series, created from the [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts) template.
>
> ⚠️ **Use a test account.** The module only sees resources tagged `dp-lab=true` by default.

### Before anything: clone (or update) the series in AWS CloudShell

AWS CloudShell is a browser-based terminal that comes already authenticated, with the AWS CLI and Git installed. It is the fastest way to try the whole series.

**Clone (or update) the series modules in `$HOME`**

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # already cloned: just update
    else
        gh repo clone "wagnermazevedo/$repo"   # first time: clone
    fi
done
```

The same command works the first time and for later updates. `--ff-only` never mixes changes: if you changed a file locally, Git warns you and leaves that repository alone.

(If the GitHub CLI is not authenticated, run `gh auth login` first. Or clone only the module you want with `git clone`.)

### Controls

| Control | Checks | Decision |
|---|---|---|
| DP.1 | Bucket default encryption SSE-KMS with S3 Bucket Key | AUTO (`s3_bucket_kms_encryption`): module key `alias/dp-control-plane`, or keeps the owner's KMS key and only enables Bucket Key |
| DP.2 | Bucket policy denies non-TLS requests | AUTO (`s3_bucket_deny_insecure_transport`): merges `DenyInsecureTransport`, keeps every other statement |
| DP.3 | Customer managed KMS key with automatic rotation | AUTO (`kms_enable_rotation`) |
| DP.4 | KMS key pending deletion | MANUAL, with runbook |
| DP.5 | Key policy allows `Principal "*"` with no condition | MANUAL, with runbook |
| DP.6 | Secrets Manager secret with rotation | MANUAL, with runbook |
| DP.7 | SQS queue encrypted at rest | AUTO (`sqs_enable_sse`, SSE-SQS by default) |
| DP.8 | Amazon Macie enabled in the region | MANUAL because of cost; flip to AUTO with `action: macie_enable` |
| DP.9 | SCP `scp-dp-encryption-guardrail` attached (denies unencrypted EBS/RDS and disabling EBS default encryption) | AUTO (`org_scp_encryption_guardrail`): management account only, attaches to the OU in `params.target_name` |
| DP.10 | SQS queue policy denies non-TLS requests | AUTO (`sqs_deny_insecure_transport`) |
| DP.11 | ACM certificate issued, strong key, more than 30 days to expiry | MANUAL |
| DP.12 | EBS volume encrypted | MANUAL (an existing volume cannot be encrypted in place) |
| DP.13 | EBS encryption by default enabled in the region | AUTO (`ec2_enable_ebs_default_encryption`) |
| DP.14 | RDS storage encrypted | MANUAL (restore from an encrypted snapshot) |
| DP.15 | No open sensitive-data findings in Macie | MANUAL |
| DP.16 | IAM policy without whole-service or sensitive reads on `Resource "*"` | MANUAL |
| DP.17 | S3 Block Public Access fully on | AUTO (`s3_bucket_block_public_access`) |
| DP.18 | RCP `rcp-dp-data-perimeter` attached: denies non-TLS requests and access from outside the organization on S3, SQS, KMS and Secrets Manager (AWS service principals exempt) | AUTO (`org_rcp_data_perimeter`): enables the RCP policy type, management account only |

The six practices: (1) mandatory encryption and a data perimeter with an SCP (EBS/RDS) and an RCP (TLS and org-only access), (2) data in transit (TLS and certificates), (3) data at rest (S3, SQS, EBS, RDS), (4) PII discovery and the Macie cost estimate (`scripts/03_macie_cost_estimate.py`), (5) access control (least-privilege IAM, Block Public Access), (6) where keys live (KMS, ACM, Secrets Manager). Five exercises cover all of them: [docs/exercicios.md](docs/exercicios.md).

### Safety rails

Tag-based scope (`targets` in `config/protection_map.yaml`); resources tagged `dp-exception` with an `exception-owner` become `EXCEPTION` (no owner means `MANUAL`); scope and exception tags are re-checked live before every change; the module key is only used when tagged `ManagedBy=aws-data-protection-control-plane`; owner-chosen KMS keys are never replaced; dry-run is the default and every applied change ends with `VERIFIED`.

### Quick start (AWS CloudShell, test account)

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-Data-Protection-as-Control-Plane.git
pip3 install -r ~/AWS-Data-Protection-as-Control-Plane/requirements.txt
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy
```

The lab (stack `dp-control-plane-lab`) creates an SSE-S3 bucket with no TLS rule, an exception bucket, a KMS key without rotation, a dummy secret without rotation, an unencrypted SQS queue, a 1 GB unencrypted EBS volume, an over-broad IAM policy and a self-signed ACM certificate expiring in 10 days; `--with-rds` adds an unencrypted RDS instance (about US$ 0.02/hour). `--list` shows what the lab creates and what exists now, read-only. DP.4 and DP.5 are not part of the lab (they cannot be created safely) and are covered by the offline tests. `--destroy` empties and deletes the stack buckets, deletes the stacks and the lab certificate, removes the `ManagedBy`-tagged SCP, schedules the module key for deletion (7 days) only if it is tagged `ManagedBy` and unused outside the lab, and never touches Macie or EBS default encryption.

### Recording or sharing your screen? Recording mode

Recording mode is **on by default**. In the terminal, `summary.md` and the CSVs, account IDs, ARNs, KMS key IDs, emails, public IPs and names of resources outside the lab are replaced by stable aliases (same real value, same alias). Lab names (`dp-lab-…`, `dp-lab/…`, `alias/dp-lab-…`, `alias/dp-control-plane`, the `dp-control-plane-lab` stack) stay readable. **YAML and JSON keep the real values** because plan and remediate need them, so don't open them on camera. Add `--no-mask` to any script (or set `SCP_MASK=0`) to see real values, e.g. `cd ~` then `python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1 --no-mask`. Aliases come from a local key at `outputs/.mask-key` (already in `.gitignore`): never commit or share it. In the TLS demo, the presigned URL stays in `$URL` and is never echoed (it carries `X-Amz-Credential`, `X-Amz-Signature` and `X-Amz-Security-Token`); `curl -s -o /dev/null -w "%{http_code}\n" "$URL"` prints only the status (`200` over https, `403` over http after the apply).

### Costs

About US$ 1/month per KMS key (prorated hourly), about US$ 0.40/month for the secret, US$ 0.08/month for the EBS volume, cents for S3 and SQS, about US$ 0.02/hour for the optional RDS. Macie is never enabled by default; run `03_macie_cost_estimate.py` first.

### Adding a control

DP.19 (SNS topic encrypted at rest) is the worked example and this week's challenge: a `config/controls/DP.19.yaml` file, an inventory kind and a check in `scanner/`, a `remediate/sns_enable_sse.py` action in the `REGISTRY`, `"sns"` in `lib/aws.py`, and a lab resource plus a fake for the tests. See [docs/novo-controle-dp19.md](docs/novo-controle-dp19.md).

### Outputs and tests

Every run writes a new timestamped folder under `outputs/` (YAML, JSON, CSV for Athena, and `summary.md`) that is never overwritten. Offline tests: `python3 -m unittest discover -s ~/AWS-Data-Protection-as-Control-Plane/tests -v`.

Next episode: **IAM & Identity as Control Plane**, because the next question is who is allowed to ask the key to decrypt.
