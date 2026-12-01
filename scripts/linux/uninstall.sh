#!/usr/bin/env bash

#=============================================================================
# Modern Suricata Uninstallation Script
# Removes Suricata packages installed via the new package-based installation
# Handles installations in /opt/wazuh/suricata
#=============================================================================

# Set shell options based on shell type
if [[ -n "${BASH_VERSION:-}" ]]; then
    set -euo pipefail
else
    set -eu
fi

# OS guard
if [[ "$(uname -s)" != "Linux" ]]; then
    printf "%s\n" "[ERROR] This uninstallation script is intended for Linux systems." >&2
    exit 1
fi

# Variables
WAZUH_SURICATA_REPO_REF=${WAZUH_SURICATA_REPO_REF:-"v0.2.2"}
WAZUH_SURICATA_REPO_URL="https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-suricata/${WAZUH_SURICATA_REPO_REF}"

# OS Detection
OS="linux"

# Installation paths (defined once to avoid repeated literals)
LEGACY_SURICATA_DIR="/opt/suricata"
SURICATA_INSTALL_DIR="/opt/wazuh/suricata"
SURICATA_BIN_PATH="/usr/local/bin/suricata"

CONFIG_DIR="${SURICATA_INSTALL_DIR}/etc/suricata"
LOG_DIR="${SURICATA_INSTALL_DIR}/var/log/suricata"
RULES_DIR="${SURICATA_INSTALL_DIR}/var/lib/suricata"
OSSEC_CONF_PATH="/var/ossec/etc/ossec.conf"
WAZUH_CONTROL_BIN_PATH="/var/ossec/bin/wazuh-control"

TMP_DIR=$(mktemp -d)

# Source shared utilities
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/scripts/shared/utils.sh" -o "$TMP_DIR/utils.sh"; then
    echo "Failed to download utils.sh"
    exit 1
fi

# Function to calculate SHA256 (bootstrap)
calculate_sha256_bootstrap() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    else
        shasum -a 256 "$file" | awk '{print $1}'
    fi
    return 0
}

# Download checksums and verify utils.sh
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/checksums.sha256" -o "$TMP_DIR/checksums.sha256"; then
    echo "Failed to download checksums.sha256"
    exit 1
fi

EXPECTED_HASH=$(grep "scripts/shared/utils.sh" "$TMP_DIR/checksums.sha256" | awk '{print $1}')
ACTUAL_HASH=$(calculate_sha256_bootstrap "$TMP_DIR/utils.sh")

if [[ -z "$EXPECTED_HASH" ]] || [[ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]]; then
    echo "Error: Checksum verification failed for utils.sh" >&2
    exit 1
fi

# shellcheck disable=SC1091
. "$TMP_DIR/utils.sh"

# Register cleanup to run on exit
trap cleanup EXIT

# Set up global checksums file
export CHECKSUMS_FILE="$TMP_DIR/checksums.sha256"

# Detect distribution and architecture are now handled by utils.sh
DISTRO=$(detect_distro)

# Remote script URLs
LEGACY_UNINSTALL_URL="https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-suricata/refs/tags/v0.1.5/scripts/uninstall.sh"
# Linux sed function
sed_inplace() {
    maybe_sudo sed -i "$@" 2>/dev/null || true
    return 0
}

# Detect Suricata installations - check for both legacy and modern
detect_suricata_installation() {
    local has_legacy=0
    local has_modern=0
    local has_softlink=0
    
    # Check for legacy installation in /opt/suricata
    if [[ -d "$LEGACY_SURICATA_DIR" ]] ; then
        has_legacy=1
    fi
    
    # Check for modern installation in /opt/wazuh/suricata
    if [[ -d "$SURICATA_INSTALL_DIR" ]] ; then
        has_modern=1
    fi
    
    # Check for softlink in /usr/local/bin/suricata
    if [[ -L "$SURICATA_BIN_PATH" ]]  || [[ -f "$SURICATA_BIN_PATH" ]] ; then
        has_softlink=1
    fi
    
    # Check if Suricata is installed via package manager (modern)
    case "$DISTRO" in
        centos|rhel|redhat|rocky|almalinux|fedora)
            if command_exists rpm && rpm -q suricata >/dev/null 2>&1; then
                has_modern=1
            fi
            ;;
        ubuntu|debian)
            if command_exists dpkg && dpkg-query -W -f='${Status}' suricata 2>/dev/null | grep -q "ok installed"; then
                has_modern=1
            fi
            ;;
        *)
            # Unsupported/unknown distribution: no package-manager detection possible
            ;;
    esac
    
    # Return result as "legacy,modern,softlink" format
    echo "${has_legacy},${has_modern},${has_softlink}"
    return 0
}

# Download and execute legacy cleanup script
run_legacy_cleanup_script() {
    local cleanup_script="$TMP_DIR/legacy-uninstall.sh"
    
    info_message "Downloading legacy uninstall script..."
    
    if ! download_file "$LEGACY_UNINSTALL_URL" "$cleanup_script" "legacy uninstall script"; then
        warn_message "Failed to download legacy uninstall script from $LEGACY_UNINSTALL_URL"
        warn_message "Attempting manual legacy cleanup..."
        
        # Fallback: Manual cleanup of legacy installation
        if [[ -d "$LEGACY_SURICATA_DIR" ]] ; then
            info_message "Removing legacy Suricata directory: $LEGACY_SURICATA_DIR"
            if maybe_sudo rm -rf "$LEGACY_SURICATA_DIR"; then
                success_message "Legacy directory removed successfully"
            else
                warn_message "Failed to remove legacy directory"
            fi
        fi
        
        # Remove legacy symlinks
        for link in "$SURICATA_BIN_PATH" "/usr/bin/suricata"; do
            if [[ -L "$link" ]]  || [[ -f "$link" ]] ; then
                info_message "Removing legacy symlink: $link"
                maybe_sudo rm -f "$link" 2>/dev/null || true
            fi
        done
        
        success_message "Manual legacy cleanup completed"
        return 0
    fi
    
    maybe_sudo chmod +x "$cleanup_script"
    
    info_message "Running legacy uninstall script..."
    if bash "$cleanup_script" --silent 2>/dev/null || bash "$cleanup_script" 2>/dev/null; then
        success_message "Legacy cleanup completed successfully"
        return 0
    else
        error_message "Legacy uninstall script failed"
        return 1
    fi
    return 0
}

# Restart Wazuh agent
restart_wazuh_agent() {
    if maybe_sudo "$WAZUH_CONTROL_BIN_PATH" restart >/dev/null 2>&1; then
        success_message "Wazuh agent restarted successfully."
    else
        warn_message "Could not restart Wazuh agent (may not be running)."
    fi
    return 0
}

# Stop Suricata services
stop_suricata_services() {
    # Log rotation installed by install.sh
    if command_exists systemctl; then
        maybe_sudo systemctl disable --now wazuh-suricata-logrotate.timer 2>/dev/null || true
    fi
    maybe_sudo rm -f /etc/systemd/system/wazuh-suricata-logrotate.service \
        /etc/systemd/system/wazuh-suricata-logrotate.timer \
        /etc/cron.hourly/wazuh-suricata-logrotate 2>/dev/null || true

    info_message "Stopping Suricata services..."
    
    if command_exists systemctl; then
        if maybe_sudo systemctl is-active --quiet suricata 2>/dev/null; then
            info_message "Stopping Suricata systemd service..."
            maybe_sudo systemctl stop suricata 2>/dev/null || warn_message "Failed to stop Suricata service"
            maybe_sudo systemctl disable suricata 2>/dev/null || warn_message "Failed to disable Suricata service"
            success_message "Suricata service stopped and disabled"
        else
            info_message "Suricata service is not running"
        fi

        # Also stop the custom wazuh-plugins suricata service (suricata-wazuh.service),
        # which runs suricata as the "wazuh" user. If left running, the wazuh-agent
        # DEB postrm `userdel wazuh` fails with exit status 82. The unit may appear
        # as "not-found active running" if the package prerm already removed the unit
        # file but the process is still alive, so check both the unit file and the
        # live status.
        local suricata_wazuh_unit="suricata-wazuh.service"
        if [[ -f "/lib/systemd/system/${suricata_wazuh_unit}" ]]  \
           || [[ -f "/usr/lib/systemd/system/${suricata_wazuh_unit}" ]]  \
           || [[ -f "/etc/systemd/system/${suricata_wazuh_unit}" ]]  \
           || maybe_sudo systemctl status "$suricata_wazuh_unit" >/dev/null 2>&1; then
            info_message "Stopping ${suricata_wazuh_unit} (custom wazuh-plugins suricata)..."
            maybe_sudo systemctl stop "$suricata_wazuh_unit" 2>/dev/null || \
                warn_message "Failed to stop ${suricata_wazuh_unit}"
            maybe_sudo systemctl disable "$suricata_wazuh_unit" 2>/dev/null || true
            success_message "${suricata_wazuh_unit} stopped and disabled"
        else
            info_message "${suricata_wazuh_unit} is not present"
        fi
    fi
    return 0
}

# Remove Suricata packages installed via package managers
remove_suricata_packages() {
    info_message "Removing Suricata packages..."
    local removed=0
    
    case "$DISTRO" in
        centos|rhel|redhat|rocky|almalinux|fedora)
            # Check if Suricata is installed via RPM
            if command_exists rpm && rpm -q suricata >/dev/null 2>&1; then
                info_message "Detected RPM-installed Suricata package"
                if command_exists dnf; then
                    if maybe_sudo dnf remove -y suricata; then
                        success_message "Removed Suricata via dnf"
                        removed=1
                    fi
                elif command_exists yum; then
                    if maybe_sudo yum remove -y suricata; then
                        success_message "Removed Suricata via yum"
                        removed=1
                    fi
                fi
            else
                info_message "No RPM-installed Suricata package found"
            fi
            ;;
        ubuntu|debian)
            # Check if Suricata is installed via DEB
            if command_exists dpkg && dpkg-query -W -f='${Status}' suricata 2>/dev/null | grep -q "ok installed"; then
                info_message "Detected DEB-installed Suricata package"
                if maybe_sudo apt-get remove -y suricata; then
                    maybe_sudo apt-get autoremove -y
                    success_message "Removed Suricata via apt"
                    removed=1
                fi
            else
                info_message "No DEB-installed Suricata package found"
            fi
            ;;
        *)
            warn_message "Unsupported Linux distribution for package removal: $DISTRO"
            ;;
    esac
    
    return 0
}

# Remove custom Suricata installation from /opt/wazuh/suricata
remove_custom_suricata_installation() {
    info_message "Removing custom Suricata installation..."
    local removed=0
    
    # Remove Suricata binary directory
    local suricata_install_dir="$SURICATA_INSTALL_DIR"
    if [[ -d "$suricata_install_dir" ]] ; then
        info_message "Removing Suricata installation directory: $suricata_install_dir"
        if maybe_sudo rm -rf "$suricata_install_dir"; then
            success_message "Removed Suricata installation directory"
            removed=1
        else
            error_message "Failed to remove Suricata installation directory"
        fi
    else
        info_message "Suricata installation directory not found: $suricata_install_dir"
    fi
    
    # Remove symbolic links
    local symlinks=("$SURICATA_BIN_PATH" "/usr/bin/suricata")
    for suricata_symlink in "${symlinks[@]}"; do
        if [[ -L "$suricata_symlink" ]]  || [[ -f "$suricata_symlink" ]] ; then
            info_message "Removing Suricata symlink: $suricata_symlink"
            if maybe_sudo rm -f "$suricata_symlink"; then
                success_message "Removed Suricata symlink"
                removed=1
            else
                warn_message "Failed to remove Suricata symlink"
            fi
        fi
    done
    
    # Remove library configuration
    if [[ -f "/etc/ld.so.conf.d/suricata.conf" ]] ; then
        info_message "Removing library configuration: /etc/ld.so.conf.d/suricata.conf"
        if maybe_sudo rm -f "/etc/ld.so.conf.d/suricata.conf"; then
            maybe_sudo ldconfig
            success_message "Removed library configuration"
            removed=1
        else
            warn_message "Failed to remove library configuration"
        fi
    fi
    
    
    # Remove PATH configuration
    if [[ -f "/etc/profile.d/suricata.sh" ]] ; then
        info_message "Removing PATH configuration: /etc/profile.d/suricata.sh"
        if maybe_sudo rm -f "/etc/profile.d/suricata.sh"; then
            success_message "Removed PATH configuration"
            removed=1
        else
            warn_message "Failed to remove PATH configuration"
        fi
    fi
    
    
    if [[ $removed -eq 0 ]] ; then
        info_message "No custom Suricata installation found"
    fi
    return 0
}

# Remove Suricata configuration and data directories
remove_suricata_directories() {
    info_message "Removing Suricata configuration and data directories..."
    local removed_count=0
    
    local dirs_to_remove=(
        "$CONFIG_DIR"
        "$LOG_DIR"
        "$RULES_DIR"
        "/var/run/suricata"
        "/usr/lib/suricata"
        "/usr/local/lib/suricata"
    )
    
    for dir in "${dirs_to_remove[@]}"; do
        if [[ -d "$dir" ]] ; then
            info_message "Removing directory: $dir"
            if maybe_sudo rm -rf "$dir"; then
                removed_count=$((removed_count + 1))
            else
                warn_message "Failed to remove directory: $dir"
            fi
        fi
    done
    
    if [[ $removed_count -gt 0 ]] ; then
        success_message "Removed $removed_count directory(ies)"
    else
        info_message "No Suricata directories found"
    fi
    return 0
}

# Remove systemd service files
remove_systemd_service_files() {
    info_message "Removing systemd service files..."
    local removed_count=0
    
    local service_files=(
        "/etc/systemd/system/suricata.service"
        "/usr/lib/systemd/system/suricata.service"
        "/lib/systemd/system/suricata.service"
        # Custom wazuh-plugins suricata unit (runs suricata as the wazuh user)
        "/etc/systemd/system/suricata-wazuh.service"
        "/usr/lib/systemd/system/suricata-wazuh.service"
        "/lib/systemd/system/suricata-wazuh.service"
    )
    
    for service_file in "${service_files[@]}"; do
        if [[ -f "$service_file" ]] ; then
            info_message "Removing service file: $service_file"
            if maybe_sudo rm -f "$service_file"; then
                removed_count=$((removed_count + 1))
            fi
        fi
    done
    
    if [[ $removed_count -gt 0 ]] ; then
        maybe_sudo systemctl daemon-reload 2>/dev/null || true
        success_message "Removed systemd service files"
    else
        info_message "No systemd service files found"
    fi
    return 0
}

# Validate complete removal
validate_removal() {
    info_message "Validating Suricata removal..."
    local found_items=0
    
    # Check if Suricata command is still available
    if command_exists suricata; then
        local suricata_path
        suricata_path=$(command -v suricata)
        warn_message "Suricata command still available at: $suricata_path"
        found_items=$((found_items + 1))
    fi
    
    # Check custom installation path
    if [[ -d "$SURICATA_INSTALL_DIR" ]] ; then
        warn_message "Suricata installation directory still exists: $SURICATA_INSTALL_DIR"
        found_items=$((found_items + 1))
    fi
    
    # Check symlink
    if [[ -L "$SURICATA_BIN_PATH" ]]  || [[ -f "$SURICATA_BIN_PATH" ]] ; then
        warn_message "Suricata binary/symlink still exists: $SURICATA_BIN_PATH"
        found_items=$((found_items + 1))
    fi
    
    # Check configuration directory
    if [[ -d "$CONFIG_DIR" ]] ; then
        warn_message "Suricata configuration directory still exists: $CONFIG_DIR"
        found_items=$((found_items + 1))
    fi
    
    # Check rules directory
    if [[ -d "$RULES_DIR" ]] ; then
        warn_message "Suricata rules directory still exists: $RULES_DIR"
        found_items=$((found_items + 1))
    fi
    
    # Check log directory
    if [[ -d "$LOG_DIR" ]] ; then
        warn_message "Suricata log directory still exists: $LOG_DIR"
        found_items=$((found_items + 1))
    fi
    
    if [[ $found_items -eq 0 ]] ; then
        success_message "Suricata has been completely removed from the system"
        return 0
    else
        warn_message "Found $found_items Suricata component(s) still present"
        warn_message "Manual cleanup may be required for complete removal"
        return 0
    fi
    return 0
}

# Main uninstallation function
main() {
    info_message "Starting Suricata uninstallation..."
    info_message "Detected OS: ${OS}"
    
    info_message "Detected Linux distribution: ${DISTRO}"
    
    
    # Detect existing Suricata installations
    local detection_result
    detection_result=$(detect_suricata_installation)
    
    # Parse the detection result
    IFS=',' read -r has_legacy has_modern has_softlink <<<"$detection_result"
    
    # Display detection results
    if [[ "$has_legacy" -eq 1 ]]  || [[ "$has_modern" -eq 1 ]]  || [[ "$has_softlink" -eq 1 ]] ; then
        echo ""
        warn_message "Existing Suricata installation(s) detected!"
        
        # Check for legacy installation in /opt/suricata
        if [[ -d "$LEGACY_SURICATA_DIR" ]] ; then
            info_message "Found Suricata in path: $LEGACY_SURICATA_DIR"
        fi
        
        # Check for modern installation in /opt/wazuh/suricata
        if [[ -d "$SURICATA_INSTALL_DIR" ]] ; then
            info_message "Found Suricata in path: $SURICATA_INSTALL_DIR"
        fi
        
        # Check for softlink in /usr/local/bin/suricata
        if [[ -L "$SURICATA_BIN_PATH" ]]  || [[ -f "$SURICATA_BIN_PATH" ]] ; then
            info_message "Found Suricata in path: $SURICATA_BIN_PATH"
        fi
        echo ""
    else
        info_message "No Suricata installation detected"
        success_message "Nothing to uninstall"
        exit 0
    fi
    
    # Handle uninstallation based on what was detected
    # Case 1: Both legacy and modern installations exist
    if [[ "$has_legacy" -eq 1 ]]  && [[ "$has_modern" -eq 1 ]] ; then
        info_message "Removing Suricata found in path: $SURICATA_INSTALL_DIR"
        stop_suricata_services
        remove_custom_suricata_installation
        
        info_message "Removing Suricata found in path: $LEGACY_SURICATA_DIR"
        if ! run_legacy_cleanup_script; then
            error_message "Failed to remove legacy Suricata installation"
            exit 1
        fi
    # Case 2: Only modern installation exists
    elif [[ "$has_modern" -eq 1 ]] ; then
        info_message "Removing Suricata found in path: $SURICATA_INSTALL_DIR"
        stop_suricata_services
        remove_custom_suricata_installation
    # Case 3: Only legacy installation exists
    elif [[ "$has_legacy" -eq 1 ]] ; then
        info_message "Removing Suricata found in path: $LEGACY_SURICATA_DIR"
        if ! run_legacy_cleanup_script; then
            error_message "Failed to remove legacy Suricata installation"
            exit 1
        fi
    fi
    
    # Clean up any remaining softlinks in /usr/local/bin/suricata
    if [[ -L "$SURICATA_BIN_PATH" ]]  || [[ -f "$SURICATA_BIN_PATH" ]] ; then
        info_message "Cleaning up softlink: $SURICATA_BIN_PATH"
        maybe_sudo rm -f "$SURICATA_BIN_PATH" || warn_message "Failed to remove softlink"
    fi
    
    # Remove package manager installations
    remove_suricata_packages
    
    #Remove configuration and data directories
    remove_suricata_directories
    
    # Remove systemd service files
    remove_systemd_service_files
    
    # Validate removal
    validate_removal
    
    
    echo ""
    success_message "Suricata uninstallation process completed!"
    return 0
}

# Execute main function
main "$@"
