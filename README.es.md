# AWS Data Protection as Control Plane

**Youtube Link:** &lt;incluir URL&gt;

<p align="center">
  <b>Español</b> •
  <a href="README.md">Português / English</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topología del Data Protection as Control Plane" width="900">
</p>

---

## 🌎 Español

En el episodio anterior, las SCPs se volvieron el techo de la organización. Hoy bajamos del techo y cuidamos lo que vive debajo de él: **el dato**.

Y empiezo con un mito. Desde 2023, todo objeto nuevo en S3 nace cifrado. ¿Entonces está resuelto? No. ¿Cifrado con qué clave? ¿Quién controla esa clave? ¿Y quién puede probar todo eso mañana temprano, cuando llegue el auditor?

Este repositorio responde esas preguntas con el mismo contrato de siempre, scan, plan y remediate, para S3, KMS, Secrets Manager, SQS, EBS, RDS, ACM, IAM, Organizations (SCP y RCP) y Macie.

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta guía en español cubre las **instrucciones de uso**. Permisos, costos detallados, cómo agregar un control y la estructura completa están en el [README principal](README.md) (portugués e inglés).
>
> ⚠️ **Ejecútalo en una cuenta de pruebas.** El laboratorio crea recursos sin protección a propósito. Y, por seguridad, el módulo solo ve recursos con la etiqueta `dp-lab=true`.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### La historia en tres preguntas

1. **¿El dato está cifrado?** En reposo, en el bucket y en la cola. Y en tránsito: un dato que viaja sin TLS lo puede leer cualquiera en el camino.
2. **¿Quién controla la clave?** Una clave administrada por AWS (`aws/s3`, `aws/sqs`) resuelve lo básico, pero tú no escribes su política ni decides cuándo muere. Una clave administrada por ti en KMS te da ese control, y el control trae responsabilidad: rotación, borrado con cuidado y una key policy que no esté abierta al mundo.
3. **¿Lo puedo probar?** Secretos con rotación, un servicio que busca datos sensibles donde no deberían estar (Macie) y evidencia guardada en cada ejecución.

> Un cifrado que nadie puede probar que está activado es solo una buena intención.

### Los controles de este episodio

| Control | Qué verifica | Qué hace el código |
|---|---|---|
| **DP.1** | Bucket con cifrado por defecto SSE-KMS y S3 Bucket Key | Corrige solo (AUTO) |
| **DP.2** | Bucket policy niega solicitudes sin TLS (`aws:SecureTransport`) | Corrige solo (AUTO), sin borrar los otros statements |
| **DP.3** | Clave KMS del cliente con rotación automática | Corrige solo (AUTO) |
| **DP.4** | Clave KMS programada para borrado | Avisa, con runbook (MANUAL) |
| **DP.5** | Key policy con `Principal "*"` sin condición | Avisa, con runbook (MANUAL) |
| **DP.6** | Secret de Secrets Manager con rotación automática | Avisa, con runbook (MANUAL) |
| **DP.7** | Cola SQS cifrada en reposo | Corrige solo (AUTO) |
| **DP.8** | Amazon Macie habilitado en la región | Avisa (MANUAL, por el costo) |
| **DP.9** | SCP `scp-dp-encryption-guardrail` adjunta | Corrige solo (AUTO), solo en la cuenta de administración |
| **DP.10** | Queue policy niega solicitudes sin TLS | Corrige solo (AUTO) |
| **DP.11** | Certificado ACM emitido, clave fuerte, más de 30 días para vencer | Avisa, con runbook (MANUAL) |
| **DP.12** | Disco EBS cifrado | Avisa, con runbook (MANUAL) |
| **DP.13** | Cifrado por defecto de EBS activado en la región | Corrige solo (AUTO) |
| **DP.14** | Base de datos RDS con storage cifrado | Avisa, con runbook (MANUAL) |
| **DP.15** | Sin hallazgos abiertos de datos sensibles en Macie | Avisa (MANUAL) |
| **DP.16** | Policy IAM sin un servicio de datos entero en `Resource "*"` | Avisa, con runbook (MANUAL) |
| **DP.17** | S3 Block Public Access con las cuatro opciones activadas | Corrige solo (AUTO) |
| **DP.18** | RCP `rcp-dp-data-perimeter` adjunta (perímetro de datos) | Corrige solo (AUTO), solo en la cuenta de administración |

Los manuales son manuales a propósito. Cancelar el borrado de una clave es decisión de quien lo programó. Reescribir una key policy con un script puede bloquear la clave para siempre. Y Macie cobra por bucket y por volumen analizado: activarlo es una decisión de presupuesto, no de un script.

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Lista buckets, claves, secrets, colas, discos, bases de datos, certificados y policies IAM de la región, separa los que tienen la etiqueta del alcance y evalúa cada control. Nunca lee el valor de un secret ni el contenido de un objeto.
2. **Plan, que solo decide.** Cruza cada ítem con `config/protection_map.yaml` y los archivos de `config/controls/`, y escribe un plan: `AUTO`, `MANUAL` (con motivo y runbook), `EXCEPTION` o `NO_ACTION`, con la vista previa del estado actual y el esperado.
3. **Remediate, que actúa con cuidado.** Por defecto se ejecuta en dry-run. En modo apply lee cada recurso en vivo otra vez, verifica que siga en el alcance y sin excepción, corrige y verifica de nuevo al final (`VERIFIED`).

> **La regla de oro:** nada se cambia por accidente. En dry-run no se llama ninguna API de escritura.

### Manos a la obra en AWS CloudShell

Todos los comandos se ejecutan desde tu `$HOME`, en una cuenta de pruebas, en `us-east-1`.

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-Data-Protection-as-Control-Plane.git
pip3 install -r ~/AWS-Data-Protection-as-Control-Plane/requirements.txt
```

**2. Monta el laboratorio**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1
```

Escribe `LAB` para confirmar. El script 99 crea el stack `dp-control-plane-lab` (el CloudFormation está en `lab_insecure/dataprotection-lab.yaml`), con todo etiquetado con `dp-lab=true`: un bucket inseguro, un bucket de excepción, una clave sin rotación, un secret sin rotación, una cola sin cifrado ni TLS, un disco EBS sin cifrar, una policy IAM demasiado amplia, un certificado que vence en 10 días y un bucket con datos personales **ficticios** para que Macie los encuentre. Para incluir la base de datos del DP.14, agrega `--with-rds` (cerca de US$ 0,02 por hora; tarda unos 10 minutos). Para solo ver lo que existe, sin cambiar nada, usa `--list`:

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --list
```

**3. Ejecuta el ciclo**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/00_dataprotection_scan.py --region us-east-1
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/01_dataprotection_plan.py
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/02_dataprotection_remediate.py --region us-east-1 --mode apply
```

Lo que deberías ver:
- **Scan:** FAIL en los recursos del laboratorio, el bucket de excepción también falla pero con el responsable anotado, y la línea de alcance dice cuántos recursos sin la etiqueta quedaron fuera.
- **Plan:** 9 AUTO (DP.1, DP.2, DP.3, DP.7, DP.9, DP.10, DP.13, DP.17 y DP.18), 2 EXCEPTION y 5 MANUAL (DP.6, DP.8, DP.11, DP.12 y DP.16, más DP.14 con `--with-rds`). El plan toma solo el scan más reciente en `outputs/` y guarda `outputs/remediation_plan.yaml`.
- **Dry-run:** solo mensajes `DRY-RUN`.
- **Apply:** crea la clave del módulo (`alias/dp-control-plane`), la SCP y la RCP (adjuntas a la OU `SCP-Lab`), corrige los nueve ítems AUTO y termina cada uno con `VERIFIED`. Ejecuta el scan otra vez y aparecen como PASS.

O deja que el orquestador del template haga todo:

```bash
cd ~
~/AWS-Data-Protection-as-Control-Plane/test-control-plane.sh AWS-Data-Protection-as-Control-Plane dry-run
```

**4. Prueba que el TLS es obligatorio**

```bash
cd ~
BUCKET=$(aws cloudformation describe-stacks --stack-name dp-control-plane-lab --query "Stacks[0].Outputs[?OutputKey=='InsecureBucketName'].OutputValue" --output text)
URL=$(aws s3 presign "s3://$BUCKET/hello.txt" --expires-in 300)
curl -s "$URL"
curl -s -o /dev/null -w "https: %{http_code}\n" "$URL"
curl -s -o /dev/null -w "http:  %{http_code}\n" "${URL/https:/http:}"
```

Con `https`, aparece el `hello.txt` y el estado es `200`. Con `http`, el estado es `403`: S3 lo negó por el `DenyInsecureTransport`. Antes del apply, los dos dan `200`: es el DP.2 haciendo efecto.

> **¿Grabando?** La URL prefirmada lleva tu credencial en la propia URL. Por eso queda guardada en `$URL` y nunca aparece en pantalla: nada de `echo $URL` ni `curl -v`.

**5. Revisa la policy que sobrevivió**

```bash
cd ~
aws s3api get-bucket-policy --bucket "$BUCKET" --query Policy --output text | python3 -m json.tool
```

Ahí están los dos statements: el `AllowAccountRead`, que ya existía, y el `DenyInsecureTransport`, que agregó el DP.2.

**6. ¿Cuánto va a costar Macie? (script 03, solo lectura)**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/03_macie_cost_estimate.py --region us-east-1 --all
```

Lee solo el tamaño y la cantidad de objetos de los buckets (métricas gratuitas de CloudWatch), no activa nada y no lee ningún objeto. El número es un **orden de magnitud**: revisa la [página de precios de Macie](https://aws.amazon.com/macie/pricing/) antes de decidir.

**7. Deja la casa en orden**

```bash
cd ~
python3 ~/AWS-Data-Protection-as-Control-Plane/scripts/99_dataprotection_lab_setup.py --region us-east-1 --destroy
```

El `--destroy` deshace todo lo que crearon el laboratorio y el apply, con cuidado: vacía y borra los buckets del stack, programa el borrado de las claves del módulo en 7 días (solo si tienen la etiqueta `ManagedBy` y nada fuera del laboratorio depende de ellas), borra el certificado y elimina la SCP y la RCP del módulo. **Nunca** toca Macie ni el cifrado por defecto de EBS.

> **Consejo para ver el DP.4:** ejecuta el scan justo después del `--destroy`. La clave del laboratorio todavía tiene la etiqueta `dp-lab` y está en `PendingDeletion`: DP.4 aparece como FAIL y el plan la envía a MANUAL. Si cambias de opinión, todavía hay tiempo: `aws kms cancel-key-deletion`.

### Modo grabación

Viene **activado por defecto**: en la terminal, en el `summary.md` y en los CSV, el número de cuenta, ARNs, IDs de clave, correos e IPs públicas se enmascaran. Los nombres del laboratorio (`dp-lab-…`, `alias/dp-control-plane`) siguen legibles. YAML y JSON quedan con los valores reales: no los abras durante la grabación. Para ver todo real, agrega `--no-mask` (o `SCP_MASK=0`). Nunca hagas commit de `outputs/.mask-key`.

### Pruebas

```bash
cd ~
python3 -m unittest discover -s ~/AWS-Data-Protection-as-Control-Plane/tests -v
```

Las pruebas se ejecutan en una cuenta simulada, sin necesitar AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Desafío de la semana

¡Escribe el **DP.19: tópico SNS cifrado en reposo**! Usa el DP.7 como modelo y sigue el paso a paso de [docs/novo-controle-dp19.md](docs/novo-controle-dp19.md) (en portugués). Envía un pull request: los mejores aparecen en el próximo episodio. Y al final, no olvides el `--destroy`.
