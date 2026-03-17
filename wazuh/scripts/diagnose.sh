#!/bin/bash
# =============================================================================
# Script de diagnóstico - Integração Wazuh + MongoDB Atlas (AtlasDB)
# =============================================================================
# Uso: sudo bash diagnose.sh
#
# Verifica todos os pontos comuns de falha quando logs do Atlas não aparecem
# =============================================================================

set -uo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

WAZUH_HOME="/var/ossec"

ok()   { echo -e "  ${GREEN}✓${NC} $1"; }
fail() { echo -e "  ${RED}✗${NC} $1"; }
warn() { echo -e "  ${YELLOW}!${NC} $1"; }
info() { echo -e "  ${BLUE}→${NC} $1"; }

section() {
    echo ""
    echo -e "${CYAN}══════════════════════════════════════════${NC}"
    echo -e "${CYAN}  $1${NC}"
    echo -e "${CYAN}══════════════════════════════════════════${NC}"
}

# ================================================================
section "1. STATUS DO WAZUH MANAGER"
# ================================================================

if systemctl is-active --quiet wazuh-manager; then
    ok "wazuh-manager está rodando"
else
    fail "wazuh-manager NÃO está rodando"
    info "Execute: sudo systemctl start wazuh-manager"
fi

# Versão do Wazuh
if [[ -f "$WAZUH_HOME/bin/wazuh-control" ]]; then
    VERSION=$("$WAZUH_HOME/bin/wazuh-control" info -v 2>/dev/null || echo "desconhecida")
    info "Versão do Wazuh: $VERSION"
fi

# ================================================================
section "2. CONFIGURAÇÃO DO MÓDULO AWS-S3"
# ================================================================

if grep -q 'wodle name="aws-s3"' "$WAZUH_HOME/etc/ossec.conf" 2>/dev/null; then
    ok "Módulo aws-s3 encontrado no ossec.conf"
    
    # Verifica se está desabilitado
    if grep -A5 'wodle name="aws-s3"' "$WAZUH_HOME/etc/ossec.conf" | grep -q '<disabled>yes</disabled>'; then
        fail "Módulo aws-s3 está DESABILITADO (<disabled>yes</disabled>)"
        info "Altere para: <disabled>no</disabled>"
    else
        ok "Módulo aws-s3 está habilitado"
    fi
    
    # Verifica o tipo do bucket
    if grep -q 'bucket type="custom"' "$WAZUH_HOME/etc/ossec.conf" 2>/dev/null; then
        ok "Bucket configurado com type=\"custom\" (correto para Atlas)"
    else
        warn "Nenhum bucket type=\"custom\" encontrado"
        info "Para logs do MongoDB Atlas, use: <bucket type=\"custom\">"
    fi
    
    # Lista os buckets configurados
    BUCKETS=$(grep -oP '(?<=<name>)[^<]+' "$WAZUH_HOME/etc/ossec.conf" 2>/dev/null | head -5 || echo "")
    if [[ -n "$BUCKETS" ]]; then
        info "Buckets configurados:"
        echo "$BUCKETS" | while read -r bucket; do
            echo "      - $bucket"
        done
    fi
else
    fail "Módulo aws-s3 NÃO encontrado no ossec.conf"
    info "Adicione o bloco <wodle name=\"aws-s3\"> ao ossec.conf"
    info "Consulte: wazuh/ossec.conf.snippet"
fi

# ================================================================
section "3. DECODER E REGRAS DO MONGODB ATLAS"
# ================================================================

DECODER_FILE="$WAZUH_HOME/etc/decoders/mongodb-atlas-decoder.xml"
if [[ -f "$DECODER_FILE" ]]; then
    ok "Decoder instalado: $DECODER_FILE"
else
    fail "Decoder NÃO encontrado: $DECODER_FILE"
    info "Execute: sudo bash wazuh/scripts/install.sh"
fi

RULES_FILE="$WAZUH_HOME/etc/rules/mongodb-atlas-rules.xml"
if [[ -f "$RULES_FILE" ]]; then
    ok "Regras instaladas: $RULES_FILE"
else
    fail "Regras NÃO encontradas: $RULES_FILE"
    info "Execute: sudo bash wazuh/scripts/install.sh"
fi

# ================================================================
section "4. PERMISSÕES AWS (IAM)"
# ================================================================

# Testa acesso ao metadata da EC2 para verificar IAM Role
ROLE=$(curl -s --max-time 3 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null || echo "")

if [[ -n "$ROLE" ]]; then
    ok "IAM Role associada à EC2: $ROLE"
    
    # Verifica se as credenciais estão válidas
    CREDS=$(curl -s --max-time 3 "http://169.254.169.254/latest/meta-data/iam/security-credentials/$ROLE" 2>/dev/null || echo "")
    if echo "$CREDS" | grep -q '"Code" : "Success"'; then
        ok "Credenciais IAM válidas"
    else
        warn "Não foi possível verificar credenciais IAM"
    fi
else
    warn "Nenhuma IAM Role detectada na EC2"
    info "Verifique se a EC2 tem uma Role com permissão s3:GetObject e s3:ListBucket"
    info "Ou configure AWS credentials em /home/wazuh/.aws/credentials"
fi

# Verifica se o AWS CLI está disponível e configurado
if command -v aws &>/dev/null; then
    ok "AWS CLI instalado"
    
    AWS_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "")
    if [[ -n "$AWS_ID" ]]; then
        ok "AWS CLI autenticado - Account ID: $AWS_ID"
    else
        fail "AWS CLI não autenticado"
        info "Verifique as credenciais AWS"
    fi
else
    warn "AWS CLI não instalado (opcional, mas útil para debug)"
    info "Instale: pip3 install awscli"
fi

# ================================================================
section "5. LOGS DO WAZUH (erros recentes)"
# ================================================================

OSSEC_LOG="$WAZUH_HOME/logs/ossec.log"
if [[ -f "$OSSEC_LOG" ]]; then
    ok "Arquivo de log encontrado: $OSSEC_LOG"
    
    # Verifica erros recentes relacionados ao S3
    S3_ERRORS=$(grep -i "aws\|s3\|bucket" "$OSSEC_LOG" 2>/dev/null | grep -i "error\|warn\|fail" | tail -5 || echo "")
    if [[ -n "$S3_ERRORS" ]]; then
        warn "Erros/avisos recentes do módulo AWS/S3:"
        echo "$S3_ERRORS" | while read -r line; do
            echo "    $line"
        done
    else
        ok "Nenhum erro recente do módulo AWS/S3"
    fi
else
    warn "Arquivo de log não encontrado"
fi

# Log do módulo AWS
AWS_LOG="$WAZUH_HOME/logs/aws/aws.log"
if [[ -f "$AWS_LOG" ]]; then
    ok "Log do módulo AWS encontrado"
    
    RECENT=$(tail -20 "$AWS_LOG" 2>/dev/null || echo "")
    if echo "$RECENT" | grep -qi "error\|fail\|exception"; then
        warn "Erros recentes no log AWS:"
        echo "$RECENT" | grep -i "error\|fail\|exception" | tail -5 | while read -r line; do
            echo "    $line"
        done
    else
        ok "Nenhum erro recente no log AWS"
    fi
    
    info "Para ver os logs em tempo real: sudo tail -f $AWS_LOG"
else
    warn "Log do módulo AWS não encontrado ainda"
    info "Será criado quando o módulo processar o primeiro arquivo S3"
fi

# ================================================================
section "6. VERIFICAÇÃO DO BUCKET S3"
# ================================================================

# Extrai nome do bucket do ossec.conf
BUCKET_NAME=$(grep -A20 'wodle name="aws-s3"' "$WAZUH_HOME/etc/ossec.conf" 2>/dev/null | grep '<name>' | head -1 | grep -oP '(?<=<name>)[^<]+' || echo "")

if [[ -n "$BUCKET_NAME" ]] && [[ "$BUCKET_NAME" != *"<"* ]]; then
    info "Testando acesso ao bucket: $BUCKET_NAME"
    
    if command -v aws &>/dev/null; then
        if aws s3 ls "s3://$BUCKET_NAME" --max-items 1 &>/dev/null; then
            ok "Bucket S3 acessível: $BUCKET_NAME"
            
            # Conta arquivos no bucket
            COUNT=$(aws s3 ls "s3://$BUCKET_NAME" --recursive 2>/dev/null | wc -l || echo "0")
            info "Arquivos no bucket: $COUNT"
        else
            fail "Bucket S3 NÃO acessível: $BUCKET_NAME"
            info "Verifique as permissões IAM e o nome do bucket"
        fi
    else
        warn "AWS CLI não disponível para testar o bucket diretamente"
    fi
else
    warn "Nome do bucket não encontrado no ossec.conf (ou ainda não configurado)"
fi

# ================================================================
section "7. FORMATO DOS LOGS NO S3"
# ================================================================

echo ""
info "Formatos de log suportados por este decoder:"
echo "    1. Audit Log (JSON): {\"atype\":\"authenticate\", \"ts\":{...}, ...}"
echo "    2. System Log JSON (>= MongoDB 4.4): {\"t\":{\"${'$'}date\":\"...\"}, \"s\":\"I\", ...}"
echo "    3. System Log texto (< MongoDB 4.4): 2024-01-01T00:00:00.000+0000 I NETWORK ..."
echo ""
info "No MongoDB Atlas, ative a exportação de audit logs em:"
echo "    Project Settings > Security > Audit Log"

# ================================================================
section "8. TESTE DO DECODER"
# ================================================================

echo ""
info "Para testar o decoder manualmente, execute:"
echo ""
echo "    sudo $WAZUH_HOME/bin/wazuh-logtest"
echo ""
echo "    Cole este log de teste (auditoria - login bem-sucedido):"
echo '    {"atype":"authenticate","ts":{"$date":"2024-01-01T00:00:00.000+00:00"},"local":{"ip":"10.0.0.1","port":27017},"remote":{"ip":"203.0.113.1","port":12345},"users":[{"user":"admin","db":"admin"}],"roles":[{"role":"root","db":"admin"}],"param":{"user":"admin","db":"admin","mechanism":"SCRAM-SHA-256"},"result":0}'
echo ""
echo "    Cole este log de teste (auditoria - login com falha):"
echo '    {"atype":"authenticate","ts":{"$date":"2024-01-01T00:00:01.000+00:00"},"local":{"ip":"10.0.0.1","port":27017},"remote":{"ip":"203.0.113.99","port":54321},"users":[{"user":"hacker","db":"admin"}],"param":{"user":"hacker","db":"admin","mechanism":"SCRAM-SHA-256"},"result":18}'

# ================================================================
section "RESUMO"
# ================================================================

echo ""
echo "Se os logs não aparecem no Wazuh Dashboard, verifique:"
echo ""
echo "  1. O bucket S3 correto está configurado no ossec.conf"
echo "  2. A IAM Role da EC2 tem permissão de leitura no bucket"
echo "  3. Os logs do Atlas estão sendo exportados para o S3"
echo "  4. O decoder corresponde ao formato dos seus logs"
echo "  5. O módulo aws-s3 não está desabilitado"
echo ""
echo "Logs úteis:"
echo "  sudo tail -f $WAZUH_HOME/logs/ossec.log"
echo "  sudo tail -f $WAZUH_HOME/logs/aws/aws.log"
echo ""
