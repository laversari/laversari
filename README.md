# Wazuh + MongoDB Atlas (AtlasDB) — Integração via S3

Guia completo para configurar o Wazuh para ler e alertar sobre logs do **MongoDB Atlas** exportados para um bucket **S3**, rodando em uma **EC2 na AWS**.

---

## Estrutura do Repositório

```
wazuh/
├── ossec.conf.snippet              # Bloco de configuração para adicionar ao ossec.conf
├── decoders/
│   └── mongodb-atlas-decoder.xml  # Decoders customizados para logs do Atlas
├── rules/
│   └── mongodb-atlas-rules.xml    # Regras de alerta para eventos do Atlas
└── scripts/
    ├── install.sh                  # Script de instalação automática
    └── diagnose.sh                 # Script de diagnóstico quando logs não aparecem
```

---

## Por que os logs não aparecem? — Diagnóstico Rápido

Se você já tem o S3 configurado mas os eventos não aparecem no Wazuh Dashboard, as causas mais comuns são:

| Causa | Solução |
|-------|---------|
| Bucket configurado com tipo errado | Use `type="custom"` para logs do Atlas |
| Módulo aws-s3 desabilitado | Verifique `<disabled>no</disabled>` |
| Sem permissão IAM para o S3 | Adicione `s3:GetObject` + `s3:ListBucket` à Role da EC2 |
| Decoder não instalado | Instale `mongodb-atlas-decoder.xml` |
| Formato de log diferente do esperado | Teste com `wazuh-logtest` (veja seção abaixo) |

Execute o script de diagnóstico para verificar todos os pontos automaticamente:

```bash
sudo bash wazuh/scripts/diagnose.sh
```

---

## Pré-requisitos

- Wazuh Manager instalado na EC2 (versão 4.x ou superior)
- MongoDB Atlas com exportação de logs ativada para S3
- EC2 com IAM Role que tenha permissão no bucket S3

---

## Passo a Passo

### 1. Ativar exportação de logs no MongoDB Atlas

No portal do Atlas:

1. Acesse o seu **Project**
2. Vá em **Security > Audit Log**
3. Ative o **Database Auditing**
4. Configure **Export to S3**:
   - Selecione o bucket S3
   - Defina o prefixo (ex: `mongodb-atlas/audit/`)
   - Autorize o Atlas a escrever no bucket (o Atlas pedirá para adicionar uma policy no S3)

> **Dica:** O Atlas também exporta logs de sistema (mongod/mongos). Eles ficam em um prefixo diferente do audit log.

---

### 2. Configurar permissão IAM na EC2

A EC2 onde roda o Wazuh precisa de permissão para ler o bucket S3. A forma mais segura é usar uma **IAM Role**.

**Policy mínima necessária:**

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "s3:ListBucket"
            ],
            "Resource": [
                "arn:aws:s3:::SEU-BUCKET-DE-LOGS",
                "arn:aws:s3:::SEU-BUCKET-DE-LOGS/*"
            ]
        }
    ]
}
```

Para associar a Role à EC2:
1. AWS Console > EC2 > selecione a instância
2. **Actions > Security > Modify IAM Role**
3. Selecione ou crie a Role com a policy acima

---

### 3. Instalar os arquivos de configuração

**Opção A — Instalação automática:**

```bash
# Na EC2, clone ou copie este repositório e execute:
sudo bash wazuh/scripts/install.sh
```

**Opção B — Instalação manual:**

```bash
# Copia o decoder
sudo cp wazuh/decoders/mongodb-atlas-decoder.xml /var/ossec/etc/decoders/

# Copia as regras
sudo cp wazuh/rules/mongodb-atlas-rules.xml /var/ossec/etc/rules/
```

---

### 4. Configurar o ossec.conf

Edite o arquivo de configuração principal do Wazuh:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Adicione o bloco abaixo **dentro da tag `<ossec_config>`**. Consulte o arquivo [`wazuh/ossec.conf.snippet`](wazuh/ossec.conf.snippet) para a versão completa com comentários.

```xml
<wodle name="aws-s3">
  <disabled>no</disabled>
  <interval>5m</interval>
  <run_on_start>yes</run_on_start>
  <skip_on_error>yes</skip_on_error>

  <bucket type="custom">
    <name>SEU-BUCKET-S3</name>
    <path>mongodb-atlas/audit/</path>
    <only_logs_after>2024-01-01</only_logs_after>
  </bucket>
</wodle>
```

> **IMPORTANTE:** Use `type="custom"` — esse é o ponto mais comum de erro. Logs do MongoDB Atlas **não são** logs de serviços AWS nativos (como CloudTrail), então precisam do tipo `custom`.

**Localização do arquivo de configuração na EC2:**
```
/var/ossec/etc/ossec.conf
```

---

### 5. Reiniciar o Wazuh

```bash
sudo systemctl restart wazuh-manager

# Verifique se subiu sem erros
sudo systemctl status wazuh-manager
sudo tail -f /var/ossec/logs/ossec.log
```

---

### 6. Testar o decoder

Antes de esperar logs reais, teste se o decoder está funcionando:

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Cole este log de exemplo (autenticação bem-sucedida):

```json
{"atype":"authenticate","ts":{"$date":"2024-01-01T00:00:00.000+00:00"},"local":{"ip":"10.0.0.1","port":27017},"remote":{"ip":"203.0.113.1","port":12345},"users":[{"user":"admin","db":"admin"}],"roles":[{"role":"root","db":"admin"}],"param":{"user":"admin","db":"admin","mechanism":"SCRAM-SHA-256"},"result":0}
```

Resultado esperado:
- **Decoder:** `mongodb-atlas-audit`
- **Rule ID:** `110010` — "MongoDB Atlas: autenticação bem-sucedida"

Cole este log (falha de autenticação — deve gerar alerta nível 5):

```json
{"atype":"authenticate","ts":{"$date":"2024-01-01T00:00:01.000+00:00"},"local":{"ip":"10.0.0.1","port":27017},"remote":{"ip":"203.0.113.99","port":54321},"users":[{"user":"hacker","db":"admin"}],"param":{"user":"hacker","db":"admin","mechanism":"SCRAM-SHA-256"},"result":18}
```

---

### 7. Verificar eventos no Wazuh Dashboard

No **Wazuh Dashboard** (Kibana/OpenSearch):

1. Vá em **Security Events** ou **Modules > Security information management**
2. Filtre por: `rule.groups: mongodb-atlas`
3. Ou filtre por `rule.id: 110000` a `110099`

---

## Regras Configuradas

| ID | Nível | Evento |
|----|-------|--------|
| 110010 | 3 | Autenticação bem-sucedida |
| 110011 | 5 | Falha de autenticação |
| 110012 | 10 | Brute force (5+ falhas em 2 minutos) |
| 110020 | 5 | Criação de usuário |
| 110021 | 5 | Remoção de usuário |
| 110023 | 5 | Concessão de roles (privilege escalation) |
| 110030 | 6 | Drop de collection |
| 110031 | 7 | Drop de DATABASE |
| 110043 | 4 | Remoção de dados |
| 110051 | 6 | Acesso de IP externo |
| 110061 | 7 | Erro no sistema MongoDB |
| 110062 | 12 | Erro FATAL no sistema MongoDB |

---

## Formatos de Log Suportados

### Audit Log (JSON) — Principal
```json
{
  "atype": "authenticate",
  "ts": {"$date": "2024-01-01T00:00:00.000+00:00"},
  "remote": {"ip": "203.0.113.1", "port": 12345},
  "users": [{"user": "admin", "db": "admin"}],
  "result": 0
}
```

### System Log JSON (MongoDB >= 4.4)
```json
{
  "t": {"$date": "2024-01-01T00:00:00.000+00:00"},
  "s": "I",
  "c": "NETWORK",
  "id": 22943,
  "ctx": "conn1",
  "msg": "Connection accepted"
}
```

### System Log texto (MongoDB < 4.4)
```
2024-01-01T00:00:00.000+0000 I  NETWORK  [conn1] connection accepted from 10.0.0.1:12345
```

---

## Troubleshooting

### Logs não aparecem após configurar

1. Execute o diagnóstico:
   ```bash
   sudo bash wazuh/scripts/diagnose.sh
   ```

2. Verifique o log do módulo AWS:
   ```bash
   sudo tail -f /var/ossec/logs/aws/aws.log
   ```

3. Force uma leitura imediata (reiniciando o módulo):
   ```bash
   sudo systemctl restart wazuh-manager
   ```

### Erro "No such bucket" ou "Access Denied"

- Verifique o nome do bucket (sem `s3://` no ossec.conf)
- Confirme que a IAM Role está associada à EC2
- Teste via AWS CLI: `aws s3 ls s3://SEU-BUCKET/`

### Eventos aparecem mas sem campos decodificados

- Confirme que o decoder foi copiado para `/var/ossec/etc/decoders/`
- Teste com `wazuh-logtest` (seção 6 acima)
- Verifique se o formato do seu log corresponde ao decoder

### O módulo aws-s3 não está disponível (Wazuh < 3.8)

Neste caso, use a alternativa com `aws s3 sync` + `localfile`:

```bash
# Cron a cada 5 minutos
*/5 * * * * aws s3 sync s3://SEU-BUCKET/audit/ /var/log/mongodb-atlas/ --quiet
```

```xml
<!-- No ossec.conf -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/mongodb-atlas/*.json</location>
</localfile>
```

---

## Referências

- [Wazuh - AWS S3 integration](https://documentation.wazuh.com/current/cloud-security/amazon/services/supported-services/custom-buckets.html)
- [MongoDB Atlas - Audit Logging](https://www.mongodb.com/docs/atlas/database-auditing/)
- [MongoDB Atlas - Export logs to S3](https://www.mongodb.com/docs/atlas/export-logs-to-s3/)
- [Wazuh - Custom decoders](https://documentation.wazuh.com/current/user-manual/ruleset/custom.html)
