#!/bin/bash
# =============================================================================
# Script de instalação - Integração Wazuh + MongoDB Atlas (AtlasDB)
# =============================================================================
# Uso: sudo bash install.sh
#
# Este script:
#   1. Copia os decoders e regras customizados para o Wazuh
#   2. Faz backup da configuração atual
#   3. Valida a instalação
#   4. Reinicia o Wazuh Manager
# =============================================================================

set -euo pipefail

# Cores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

WAZUH_HOME="/var/ossec"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARENT_DIR="$(dirname "$SCRIPT_DIR")"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

log_info()    { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn()    { echo -e "${YELLOW}[AVISO]${NC} $1"; }
log_error()   { echo -e "${RED}[ERRO]${NC} $1"; }

# Verifica se está rodando como root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "Este script precisa ser executado como root (sudo)"
        exit 1
    fi
}

# Verifica se o Wazuh está instalado
check_wazuh() {
    if [[ ! -d "$WAZUH_HOME" ]]; then
        log_error "Wazuh não encontrado em $WAZUH_HOME"
        log_error "Certifique-se que o wazuh-manager está instalado"
        exit 1
    fi
    log_success "Wazuh encontrado em $WAZUH_HOME"
}

# Faz backup dos arquivos de configuração
backup_configs() {
    local backup_dir="$WAZUH_HOME/etc/backup_${TIMESTAMP}"
    mkdir -p "$backup_dir"
    
    log_info "Fazendo backup das configurações em $backup_dir"
    
    cp "$WAZUH_HOME/etc/ossec.conf" "$backup_dir/ossec.conf.bak" 2>/dev/null || true
    
    if ls "$WAZUH_HOME/etc/decoders/"*mongodb* 2>/dev/null; then
        cp "$WAZUH_HOME/etc/decoders/"*mongodb* "$backup_dir/" 2>/dev/null || true
    fi
    
    if ls "$WAZUH_HOME/etc/rules/"*mongodb* 2>/dev/null; then
        cp "$WAZUH_HOME/etc/rules/"*mongodb* "$backup_dir/" 2>/dev/null || true
    fi
    
    log_success "Backup salvo em $backup_dir"
}

# Instala o decoder
install_decoder() {
    local src="$PARENT_DIR/decoders/mongodb-atlas-decoder.xml"
    local dst="$WAZUH_HOME/etc/decoders/mongodb-atlas-decoder.xml"
    
    if [[ ! -f "$src" ]]; then
        log_error "Decoder não encontrado: $src"
        exit 1
    fi
    
    cp "$src" "$dst"
    chown root:wazuh "$dst" 2>/dev/null || chown root:root "$dst"
    chmod 660 "$dst"
    log_success "Decoder instalado: $dst"
}

# Instala as regras
install_rules() {
    local src="$PARENT_DIR/rules/mongodb-atlas-rules.xml"
    local dst="$WAZUH_HOME/etc/rules/mongodb-atlas-rules.xml"
    
    if [[ ! -f "$src" ]]; then
        log_error "Arquivo de regras não encontrado: $src"
        exit 1
    fi
    
    cp "$src" "$dst"
    chown root:wazuh "$dst" 2>/dev/null || chown root:root "$dst"
    chmod 660 "$dst"
    log_success "Regras instaladas: $dst"
}

# Verifica se o bloco do S3 já existe na configuração
check_s3_config() {
    if grep -q 'aws-s3' "$WAZUH_HOME/etc/ossec.conf" 2>/dev/null; then
        log_warn "Configuração de aws-s3 já existe no ossec.conf"
        log_warn "Verifique manualmente o arquivo ossec.conf.snippet para adicionar o bucket do Atlas"
        log_warn "Arquivo de referência: $PARENT_DIR/ossec.conf.snippet"
    else
        log_warn "Configuração de aws-s3 NÃO encontrada no ossec.conf"
        log_warn "Você precisa adicionar manualmente o bloco do wodle aws-s3"
        log_warn "Consulte o arquivo: $PARENT_DIR/ossec.conf.snippet"
        echo ""
        echo "Para editar o ossec.conf execute:"
        echo "  sudo nano $WAZUH_HOME/etc/ossec.conf"
    fi
}

# Valida a configuração do Wazuh
validate_config() {
    log_info "Validando configuração do Wazuh..."
    
    if "$WAZUH_HOME/bin/wazuh-logtest" -t 2>/dev/null; then
        log_success "Configuração válida"
    else
        log_warn "Não foi possível validar automaticamente"
        log_warn "Execute manualmente: sudo $WAZUH_HOME/bin/wazuh-logtest"
    fi
}

# Reinicia o Wazuh Manager
restart_wazuh() {
    log_info "Reiniciando o Wazuh Manager..."
    
    if systemctl is-active --quiet wazuh-manager; then
        systemctl restart wazuh-manager
        sleep 3
        
        if systemctl is-active --quiet wazuh-manager; then
            log_success "Wazuh Manager reiniciado com sucesso"
        else
            log_error "Falha ao reiniciar o Wazuh Manager"
            log_error "Verifique os logs: sudo journalctl -u wazuh-manager -n 50"
            exit 1
        fi
    else
        log_warn "Wazuh Manager não estava rodando. Iniciando..."
        systemctl start wazuh-manager
    fi
}

# Testa o decoder com um log de exemplo
test_decoder() {
    log_info "Testando decoder com log de exemplo..."
    
    local test_log='{"atype":"authenticate","ts":{"$date":"2024-01-01T00:00:00.000+00:00"},"uuid":{"$binary":"test","$type":"04"},"local":{"ip":"10.0.0.1","port":27017},"remote":{"ip":"203.0.113.1","port":12345},"users":[{"user":"admin","db":"admin"}],"roles":[{"role":"root","db":"admin"}],"param":{"user":"admin","db":"admin","mechanism":"SCRAM-SHA-256"},"result":0}'
    
    echo ""
    echo "Log de teste:"
    echo "$test_log"
    echo ""
    echo "Para testar manualmente, execute:"
    echo "  sudo $WAZUH_HOME/bin/wazuh-logtest"
    echo "  Cole o log acima e pressione Enter duas vezes"
}

# Exibe instruções finais
show_next_steps() {
    echo ""
    echo "============================================================"
    echo -e "${GREEN}Instalação concluída!${NC}"
    echo "============================================================"
    echo ""
    echo "PRÓXIMOS PASSOS:"
    echo ""
    echo "1. Configure o bucket S3 no ossec.conf:"
    echo "   sudo nano $WAZUH_HOME/etc/ossec.conf"
    echo "   (consulte $PARENT_DIR/ossec.conf.snippet)"
    echo ""
    echo "2. Certifique-se que a EC2 tem permissão IAM para o S3:"
    echo "   - s3:GetObject"
    echo "   - s3:ListBucket"
    echo "   no bucket dos logs do Atlas"
    echo ""
    echo "3. Verifique os logs após a configuração:"
    echo "   sudo tail -f $WAZUH_HOME/logs/ossec.log"
    echo "   sudo tail -f $WAZUH_HOME/logs/aws/aws.log"
    echo ""
    echo "4. No Wazuh Dashboard, filtre os eventos por:"
    echo "   rule.groups: mongodb-atlas"
    echo ""
    echo "Para diagnóstico, execute:"
    echo "   sudo bash $SCRIPT_DIR/diagnose.sh"
}

# Main
main() {
    echo "============================================================"
    echo "  Instalação: Wazuh + MongoDB Atlas (AtlasDB) via S3"
    echo "============================================================"
    echo ""
    
    check_root
    check_wazuh
    backup_configs
    install_decoder
    install_rules
    check_s3_config
    validate_config
    restart_wazuh
    test_decoder
    show_next_steps
}

main "$@"
