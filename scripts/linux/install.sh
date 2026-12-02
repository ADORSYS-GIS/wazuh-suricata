#!/usr/bin/env bash

#=============================================================================
# Enhanced Suricata Installation Script with Pre-Installation Detection
# Detects existing Suricata installations and performs automatic cleanup
#=============================================================================

## Set shell options based on shell type
if [[ -n "${BASH_VERSION:-}" ]]; then
    set -euo pipefail
else
    set -eu
fi

# OS guard early in the script
if [[ "$(uname -s)" != "Linux" ]]; then
    printf "%s\n" "[ERROR] This installation script is intended for Linux systems. Please use the appropriate script for your operating system." >&2
    exit 1
fi

# Variables
SURICATA_VERSION=${SURICATA_VERSION:-"8.0.2"}
MODE="ids"
INTERFACE=""
WAZUH_SURICATA_REPO_REF=${WAZUH_SURICATA_REPO_REF:-"v0.2.2"}
WAZUH_SURICATA_REPO_URL="https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-suricata/${WAZUH_SURICATA_REPO_REF}"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --mode)
            MODE="$2"
            shift 2
            ;;
        --version)
            SURICATA_VERSION="$2"
            shift 2
            ;;
        *)
            # Backward compatibility: if first argument is not a flag, treat as version
            if [[ "$1" != -* ]] && [[ -z "$INTERFACE" ]]; then
                 SURICATA_VERSION="$1"
                 shift
            else
                 echo "[ERROR] Unknown argument: $1" >&2
                 exit 1
            fi
            ;;
    esac
done

# GitHub Release configuration for packages
GITHUB_RELEASE_BASE_URL="https://github.com/ADORSYS-GIS/wazuh-plugins/releases/download"
RELEASE_TAG="suricata-v0.5.3"

# Remote script URLs
UNINSTALL_MODERN_URL="${WAZUH_SURICATA_REPO_URL}/scripts/linux/uninstall.sh"
FALLBACK_CONFIG_URL="https://raw.githubusercontent.com/OISF/suricata/suricata-8.0.2/suricata.yaml.in"
TMP_DIR=$(mktemp -d)

# Source shared utilities
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/scripts/shared/utils.sh" -o "$TMP_DIR/utils.sh"; then
    echo "Failed to download utils.sh" >&2
    exit 1
fi

# Constant used to extract the first whitespace-separated field (used in checksums)
readonly AWK_FIRST_FIELD='{print $1}'

# Function to calculate SHA256 (cross-platform bootstrap)
calculate_sha256_bootstrap() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk "$AWK_FIRST_FIELD"
    else
        shasum -a 256 "$file" | awk "$AWK_FIRST_FIELD"
    fi
    return 0
}

# Download checksums and verify utils.sh integrity BEFORE sourcing it
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/checksums.sha256" -o "$TMP_DIR/checksums.sha256"; then
    echo "Failed to download checksums.sha256" >&2
    exit 1
fi

EXPECTED_HASH=$(grep "scripts/shared/utils.sh" "$TMP_DIR/checksums.sha256" | awk "$AWK_FIRST_FIELD")
ACTUAL_HASH=$(calculate_sha256_bootstrap "$TMP_DIR/utils.sh")

if [[ -z "$EXPECTED_HASH" ]] || [[ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]]; then
    echo "Error: Checksum verification failed for utils.sh" >&2
    echo "Expected hash: $EXPECTED_HASH" >&2
    echo "Actual hash: $ACTUAL_HASH" >&2
    exit 1
fi

# shellcheck disable=SC1091
. "$TMP_DIR/utils.sh"

# Register cleanup to run on exit
trap cleanup EXIT

# Set up global checksums file for download_and_verify_file
export CHECKSUMS_FILE="$TMP_DIR/checksums.sha256"

# OS and Distribution Detection
OS="linux"
CONFIG_DIR="/opt/wazuh/suricata/etc/suricata"
CONFIG_FILE="$CONFIG_DIR/suricata.yaml"
RULES_DIR="/opt/wazuh/suricata/var/lib/suricata/rules"
LOG_DIR="/opt/wazuh/suricata/var/log/suricata"
OSSEC_CONF_PATH=${OSSEC_CONF_PATH:-"/var/ossec/etc/ossec.conf"}
WAZUH_CONTROL_BIN_PATH=${WAZUH_CONTROL_BIN_PATH:-"/var/ossec/bin/wazuh-control"}

# Detect distribution and architecture are now handled by utils.sh
DISTRO=$(detect_distro)
# Linux sed_inplace function
sed_inplace() {
    maybe_sudo sed -i "$@" 2>/dev/null || true
    return 0
}

#=============================================================================
# PRE-INSTALLATION CHECKS
#=============================================================================

# Check if Suricata is already installed with the correct version
check_installed_version() {
    local installed_bin="/opt/wazuh/suricata/bin/suricata"
    
    if [[ ! -x "$installed_bin" ]] ; then
        return 1
    fi
    
    info_message "Checking installed Suricata version..."
    
    # Get installed version
    local output
    output=$("$installed_bin" -V 2>&1 | head -n1)
    
    if [[ "$output" != *"$SURICATA_VERSION"* ]]; then
        info_message "Installed version ($output) does not match target version ($SURICATA_VERSION)"
        return 1
    else
        success_message "Suricata $SURICATA_VERSION is already installed ($output)"
        return 0
    fi
    return 0
}

# Download and execute uninstall script
run_uninstall_script() {
    local uninstall_args="${1:-}"
    local download_path="$TMP_DIR/uninstall.sh"
    
    info_message "Downloading uninstall script from $UNINSTALL_MODERN_URL..."
    download_and_verify_file "$UNINSTALL_MODERN_URL" "$download_path" "scripts/linux/uninstall.sh" "suricata uninstall script" "$WAZUH_SURICATA_REPO_URL/checksums.sha256"

    
    chmod +x "$download_path"
    
    info_message "Running uninstall script with args: ${uninstall_args:-(none)}..."
    if bash "$download_path" $uninstall_args; then
        success_message "Uninstallation/Cleanup completed successfully"
        return 0
    else
        error_message "Uninstall script failed"
        return 1
    fi
    return 0
}

# Pre-installation check and automatic cleanup
pre_installation_check() {
    info_message "Performing pre-installation checks..."
    
    # Check if we should skip installation
    if check_installed_version; then
        # If installed correctly, verify and skip
        info_message "Target version matches. Verified existing installation."
        
        # Set a flag to skip package installation and dependency setup
        export SKIP_INSTALL=1
        
        echo ""
        success_message "Existing modern installation verified."
        echo ""
    else
        # If not installed or wrong version, run full cleanup
        info_message "Target version not found. Running full cleanup..."
        if ! run_uninstall_script; then
            error_message "Failed to run uninstall script"
            exit 1
        fi
        
        export SKIP_INSTALL=0
        
        echo ""
        success_message "System cleaned and ready for fresh Suricata installation"
        echo ""
    fi
    
    # Brief pause to let user see the messages
    sleep 2
    return 0
}

#=============================================================================
# INSTALLATION FUNCTIONS
#=============================================================================

# Install mikefarah/yq (Go binary) if missing.
install_yq() {
    if command_exists yq; then
        return 0
    fi

    info_message "yq not found. Installing yq..."

    local arch
    arch="$(detect_architecture)"

    local yq_url=""
    case "$arch" in
        amd64)
            yq_url="https://github.com/mikefarah/yq/releases/latest/download/yq_linux_amd64"
            ;;
        arm64)
            yq_url="https://github.com/mikefarah/yq/releases/latest/download/yq_linux_arm64"
            ;;
        *)
            warn_message "Unsupported architecture for yq install: $arch"
            return 1
            ;;
    esac

    local dest="/usr/local/bin/yq"
    download_file "$yq_url" "$dest" "yq"
    maybe_sudo chmod 755 "$dest" || true

    # Verify installation
    if maybe_sudo "$dest" --version >/dev/null 2>&1; then
        success_message "yq installed successfully at $dest"
        return 0
    fi

    warn_message "yq installation completed but verification failed"
    return 1
}

# Install dependencies based on distro
install_dependencies() {
    info_message "Installing dependencies..."
    
    case "$DISTRO" in
        centos|rhel|redhat|rocky|almalinux|fedora)
            print_step 1 "Installing dependencies on RPM-based system"
            local pkg_manager=""
            if command_exists dnf; then
                pkg_manager="dnf"
            elif command_exists yum; then
                pkg_manager="yum"
            else
                warn_message "Neither dnf nor yum found, skipping dependency installation"
                return 0
            fi
            
            maybe_sudo "$pkg_manager" install -y curl wget jq 2>/dev/null || \
            warn_message "Could not install some dependencies"
            ;;
        ubuntu|debian)
            print_step 1 "Installing dependencies on DEB-based system"
            maybe_sudo apt-get update -qq
            maybe_sudo apt-get install -y curl wget jq
            ;;
        *)
            error_message "Unsupported Linux distribution: $DISTRO"
            exit 1
            ;;
    esac

    # Ensure we have a working `yq eval` (mikefarah/yq v4) for config normalization + tests
    install_yq || warn_message "yq could not be installed automatically"
    
    success_message "Dependencies installation attempted successfully"
    return 0
}

# Download Suricata package based on distro and architecture
download_suricata_package() {
    local distro="$1"
    local arch="$2"
    local url="" output=""
    
    case "$distro" in
        centos|rhel|redhat|rocky|almalinux|fedora)
            print_step 1 "Downloading Suricata RPM package for $arch"
            url="${GITHUB_RELEASE_BASE_URL}/${RELEASE_TAG}/suricata-${SURICATA_VERSION}-linux-${arch}.rpm"
            output="$TMP_DIR/suricata.rpm"
            ;;
        ubuntu|debian)
            print_step 1 "Downloading Suricata DEB package for $arch"
            url="${GITHUB_RELEASE_BASE_URL}/${RELEASE_TAG}/suricata-${SURICATA_VERSION}-linux-${arch}.deb"
            output="$TMP_DIR/suricata.deb"
            ;;
        *)
            error_message "Unsupported Linux distribution: $distro"
            exit 1
            ;;
    esac
    
    download_file "$url" "$output" "Suricata package" || exit 1
    return 0
}


# Install Suricata package based on distro
install_suricata_package() {
    local distro="$1"
    info_message "Installing Suricata package for $distro..."
    
    case "$distro" in
        centos|rhel|redhat|rocky|almalinux|fedora)
            print_step 1 "Installing Suricata RPM package"
            if command_exists dnf; then
                maybe_sudo dnf install -y "$TMP_DIR/suricata.rpm"
            else
                maybe_sudo yum install -y "$TMP_DIR/suricata.rpm"
            fi
            ;;
        ubuntu|debian)
            print_step 1 "Installing Suricata DEB package"
            maybe_sudo apt-get install -y "$TMP_DIR/suricata.deb"
            ;;
        *)
            error_message "Unsupported Linux distribution: $distro"
            exit 1
            ;;
    esac
    
    
    # Remove service integration if installed (Wazuh manages Suricata execution)
    # Note: On some distros/systemd versions, `systemctl list-unit-files suricata.service`
    # can show a "generated" unit if `/etc/init.d/suricata` exists (SysV generator).
    local unit_candidates=(
        "/etc/systemd/system/suricata.service"
        "/lib/systemd/system/suricata.service"
        "/usr/lib/systemd/system/suricata.service"
    )
    local removed_any_unit=0
    for unit_file in "${unit_candidates[@]}"; do
        if [[ -f "$unit_file" ]] ; then
            removed_any_unit=1
        fi
    done

    if [[ "$removed_any_unit" -eq 1 ]]  || [[ -f "/etc/init.d/suricata" ]] ; then
        info_message "Removing Suricata service integration (managed by Wazuh)"
        maybe_sudo systemctl disable suricata.service --now 2>/dev/null || true
        maybe_sudo systemctl stop suricata.service 2>/dev/null || true

        # Remove unit files if present
        for unit_file in "${unit_candidates[@]}"; do
            maybe_sudo rm -f "$unit_file" 2>/dev/null || true
        done

        # Remove SysV init script if present (prevents systemd "generated" unit)
        if [[ -f "/etc/init.d/suricata" ]] ; then
            if command_exists update-rc.d; then
                maybe_sudo update-rc.d -f suricata remove >/dev/null 2>&1 || true
            elif command_exists chkconfig; then
                maybe_sudo chkconfig --del suricata >/dev/null 2>&1 || true
            fi
            maybe_sudo rm -f "/etc/init.d/suricata" 2>/dev/null || true
        fi

        maybe_sudo systemctl daemon-reload 2>/dev/null || true
        maybe_sudo systemctl reset-failed 2>/dev/null || true
    fi

    # Remove any old symlinks that may cause issues
    maybe_sudo rm -f /usr/local/bin/suricata /usr/bin/suricata 2>/dev/null || true

    
    
    print_step 3 "Configuring system library path"
    # Binaries with Linux capabilities (cap_net_admin, cap_net_raw) ignore LD_LIBRARY_PATH
    # for security. We must add the library path to the system configuration.
    if [[ "$OS" = "linux" ]] ; then
        info_message "Adding Suricata libraries to system library path"
        echo "/opt/wazuh/suricata/lib" | maybe_sudo tee /etc/ld.so.conf.d/suricata.conf > /dev/null
        maybe_sudo ldconfig
        success_message "Library path configured successfully"
    fi
    
    print_step 4 "Setting proper permissions"
    # Set permissions so all users can read and execute
    maybe_sudo chmod -R o+rx /opt/wazuh/suricata/ 2>/dev/null || warn_message "Could not set permissions on /opt/wazuh/suricata"
    info_message "Permissions updated for all users"
    
    success_message "Suricata package installed successfully"

    return 0
}

# Try to locate the Suricata binary under the managed prefix
find_suricata_binary() {
    local base="/opt/wazuh/suricata"
    # Search several common locations and a deeper scan as fallback
    local candidates=(
        "$base/bin/suricata"
        "$base/sbin/suricata"
        "$base/libexec/suricata/suricata"
        "$base/suricata"
    )
    for candidate in "${candidates[@]}"; do
        if [[ -f "$candidate" ]]  && [[ -x "$candidate" ]] ; then
            echo "$candidate"; return 0
        fi
    done
    # Deep search up to depth 6 for any file named 'suricata' or starting with 'suricata'
    local found
    found=$(find "$base" -maxdepth 6 -type f \( -name 'suricata' -o -name 'suricata*' \) 2>/dev/null | sort | head -n1)
    if [[ -n "$found" ]]  && [[ -x "$found" ]] ; then
        echo "$found"; return 0
    fi
    return 1
}

ensure_symlinks() {
    # Ensure suricata and suricata-update are available on PATH
    info_message "Ensuring Suricata symlinks exist"
    maybe_sudo mkdir -p /usr/local/bin

    local bin_path
    if bin_path=$(find_suricata_binary); then
        # Ensure it's executable
        maybe_sudo chmod +x "$bin_path" 2>/dev/null || true
        
        # Verify the binary is executable
        if [[ -x "$bin_path" ]] ; then
            info_message "Binary is executable: $bin_path"
        else
            warn_message "Binary exists but is not executable: $bin_path"
        fi
        
        # Test execution
        if "$bin_path" --version >/dev/null 2>&1; then
            info_message "Binary execution test: SUCCESS"
        else
            warn_message "Binary execution test: FAILED"
            # Try to capture error details
            local error_output
            error_output=$("$bin_path" --version 2>&1 | head -n3 || echo "No error output" >&2)
            warn_message "Error output: $error_output"
        fi
        
        info_message "Suricata binary resolved at: $bin_path"
    else
        warn_message "Could not locate Suricata binary under /opt/wazuh/suricata"
    fi
    return 0
}



# Create symlinks for global access
create_symlinks() {
    print_step 2 "Creating symlinks for global access"
    
    # Remove old symlinks
    maybe_sudo rm -f /usr/local/bin/suricata /usr/bin/suricata 2>/dev/null || true
    
    local target_binary="/opt/wazuh/suricata/bin/suricata.real"
    
    # Check if we should use the wrapper or real binary
    # Since we configured ld.so.conf, we can use suricata.real directly
    if [[ ! -f "$target_binary" ]] ; then
        target_binary="/opt/wazuh/suricata/bin/suricata"
    fi
    
    # Create /usr/local/bin symlink (standard user PATH)
    if maybe_sudo ln -sf "$target_binary" /usr/local/bin/suricata; then
        info_message "Created symlink: /usr/local/bin/suricata -> $target_binary"
    else
        warn_message "Failed to create /usr/local/bin/suricata symlink"
    fi
    
    # Create /usr/bin symlink (standard system PATH) - useful for sudo/root
    if [[ -d /usr/bin ]]  && [[ ! -f /usr/bin/suricata ]] && maybe_sudo ln -sf "$target_binary" /usr/bin/suricata; then
        info_message "Created symlink: /usr/bin/suricata -> $target_binary"
    fi
    
    # Verify installation
    if command -v suricata >/dev/null 2>&1; then
        success_message "Suricata is now available in your PATH"
    else
        warn_message "Suricata symlinks created but not found in PATH"
    fi
    return 0
}

# Set Linux capabilities to allow non-root usage where possible
set_linux_capabilities() {
    if [[ "$(uname -s)" != "Linux" ]] ; then
        return 0
    fi
    if ! command -v setcap >/dev/null 2>&1; then
        return 0
    fi
    local bin_path
    if bin_path=$(find_suricata_binary); then
        # Some builds use a wrapper that execs suricata.real; set caps on both if present
        local real_path="${bin_path}.real"
        maybe_sudo setcap cap_net_admin,cap_net_raw+eip "$bin_path" 2>/dev/null || true
        if [[ -f "$real_path" ]] ; then
            maybe_sudo setcap cap_net_admin,cap_net_raw+eip "$real_path" 2>/dev/null || true
        fi
    fi
    return 0
}


# Detect Network Interface
detect_wifi_interface() {
    if command_exists ip; then
        INTERFACE=$(ip -o link show | awk -F': ' '/state UP/ {print $2}' | head -n1) || INTERFACE=""
    elif command_exists ifconfig; then
        INTERFACE=$(ifconfig | awk -F': ' '{print $1}' | grep -E '^(en|eth|wl)' | head -n1) || INTERFACE=""
    else
        INTERFACE=""
    fi
    
    if [[ -z "$INTERFACE" ]] ; then
        INTERFACE="eth0"
        warn_message "No active interface detected. Defaulting to: $INTERFACE"
    fi
    info_message "Detected interface: $INTERFACE"
    return 0
}

# Download and Extract Rules
download_rules() {
    local rules_version="$SURICATA_VERSION"
    local rules_url="https://rules.emergingthreats.net/open/suricata-${rules_version}/emerging-all.rules.tar.gz"
    local temp_dir="/tmp/suricata-rules-$$"
    local rules_archive="$temp_dir/emerging-all.rules.tar.gz"

    # Create temporary directory for downloading and extracting rules
    info_message "Creating temporary directory: $temp_dir"
    mkdir -p "$temp_dir" || {
        error_message "Failed to create temporary directory: $temp_dir"
        exit 1
    }

    # Download the rules tarball
    info_message "Downloading Suricata ${rules_version} rules from: $rules_url"
    download_file "$rules_url" "$rules_archive" "Suricata rules"


    # Extract the rules archive
    info_message "Extracting rules archive"
    tar -xzf "$rules_archive" -C "$temp_dir" || {
        rm -rf "$temp_dir"
        error_message "Failed to extract rules archive"
        exit 1
    }

    # Ensure the rules directory exists
    info_message "Creating rules directory: $RULES_DIR"
    maybe_sudo mkdir -p "$RULES_DIR" || {
        rm -rf "$temp_dir"
        error_message "Failed to create rules directory: $RULES_DIR"
        exit 1
    }

    # Initialize suricata.rules
    local rules_file="$RULES_DIR/suricata.rules"
    info_message "Initializing $rules_file"
    maybe_sudo touch "$rules_file" || {
        rm -rf "$temp_dir"
        error_message "Failed to create $rules_file"
        exit 1
    }
    maybe_sudo chmod 644 "$rules_file" || {
        rm -rf "$temp_dir"
        error_message "Failed to set permissions on $rules_file"
        exit 1
    }

    # Combine all .rules files into suricata.rules
    info_message "Combining .rules files into $rules_file"
    local rules_files
    rules_files=$(find "$temp_dir" -type f -name "*.rules")
    if [[ -n "$rules_files" ]] ; then
        maybe_sudo bash -c "cat $rules_files > \"$rules_file\"" || {
            rm -rf "$temp_dir"
            error_message "Failed to combine rules into $rules_file"
            exit 1
        }
        success_message "Rules combined into $rules_file successfully"
    else
        warn_message "No .rules files found in $temp_dir"
    fi

    # Clean up temporary directory
    info_message "Cleaning up temporary files"
    rm -rf "$temp_dir"
    success_message "Rules download and installation completed successfully"
    return 0
}

# Create and Update Suricata Configuration
setup_suricata_config() {
    info_message "Setting up Suricata configuration..."
    
    detect_wifi_interface
    
    # Create config directory if it doesn't exist
    maybe_sudo mkdir -p "$CONFIG_DIR"
    maybe_sudo mkdir -p "$LOG_DIR"
    
    # If config file doesn't exist, create a basic one or copy from package
    if ! maybe_sudo test -f "$CONFIG_FILE"; then
        # Try to find a default config from the installation
        local default_config=""
        if [[ -f "/opt/wazuh/suricata/etc/suricata/suricata.yaml" ]] ; then
            default_config="/opt/wazuh/suricata/etc/suricata/suricata.yaml"
        elif [[ -f "/usr/share/suricata/suricata.yaml" ]] ; then
            default_config="/usr/share/suricata/suricata.yaml"
        fi
        
        if [[ -n "$default_config" ]] ; then
            info_message "Copying default configuration from $default_config"
            maybe_sudo cp "$default_config" "$CONFIG_FILE"
        else
            info_message "No default configuration in package, using fallback configuration."
            info_message "Downloading configuration from fallback URL..."
            
            # Download configuration from fallback URL
            if download_file "$FALLBACK_CONFIG_URL" "$CONFIG_FILE" "Suricata configuration"; then
                success_message "Configuration downloaded successfully from fallback URL"
                
                # Replace autoconf placeholders in the downloaded template
                info_message "Processing fallback configuration template..."
                
                # Define paths based on our installation
                local install_prefix="/opt/wazuh/suricata"
                local log_dir="$install_prefix/var/log/suricata"
                local sysconf_dir="$install_prefix/etc/suricata"
                local run_dir="$install_prefix/var/run/suricata"
                
                # Ensure these directories exist
                maybe_sudo mkdir -p "$log_dir" "$sysconf_dir" "$run_dir"
                
                # Replace placeholders
                sed_inplace "s|@e_logdir@|$log_dir|g" "$CONFIG_FILE"
                sed_inplace "s|@e_sysconfdir@|$sysconf_dir/|g" "$CONFIG_FILE"
                sed_inplace "s|@e_rundir@|$run_dir/|g" "$CONFIG_FILE"
                sed_inplace "s|@e_defaultruledir@|$RULES_DIR|g" "$CONFIG_FILE"
                sed_inplace "s|@MAJOR_MINOR@|8.0|g" "$CONFIG_FILE"
                sed_inplace "s|@e_enable_evelog@|yes|g" "$CONFIG_FILE"
                sed_inplace "s|@prefix@|$install_prefix|g" "$CONFIG_FILE"
                sed_inplace "s|@PACKAGE_NAME@|suricata|g" "$CONFIG_FILE"
                
                # Comment out optional features that might not be present (pfring, etc.)
                sed_inplace "s|@pfring_comment@|#|g" "$CONFIG_FILE"
                sed_inplace "s|@napatech_comment@|#|g" "$CONFIG_FILE"
                sed_inplace "s|@ndpi_comment@|#|g" "$CONFIG_FILE"
                sed_inplace "s|@e_magic_file_comment@|#|g" "$CONFIG_FILE"
                sed_inplace "s|@e_magic_file@|/usr/share/file/magic|g" "$CONFIG_FILE"
                sed_inplace "s|@e_sghcachedir@|$install_prefix/var/lib/suricata|g" "$CONFIG_FILE"
                
            else
                error_message "Failed to download configuration from $FALLBACK_CONFIG_URL"
                exit 1
            fi
        fi
    fi
    
    # Update configuration if file exists
    if maybe_sudo test -f "$CONFIG_FILE"; then
        info_message "Updating Suricata configuration..."
        
        # Update interface
        sed_inplace "s|interface: eth0|interface: $INTERFACE|" "$CONFIG_FILE"
        sed_inplace "s|interface: en0|interface: $INTERFACE|" "$CONFIG_FILE"
        
        # Enable community-id
        sed_inplace "s|community-id: false|community-id: true|" "$CONFIG_FILE"

        # Update stream memcap (target the stream block specifically)
        sed_inplace "/^stream:/,/memcap:/ s|memcap: 64 MiB|memcap: 512 MiB|" "$CONFIG_FILE"

        # Ensure default-rule-path and rule-files are set to our managed rules location
        if grep -q "^\s*default-rule-path:" "$CONFIG_FILE"; then
            sed_inplace "s|^\s*default-rule-path:.*|default-rule-path: $RULES_DIR|" "$CONFIG_FILE"
        else
            maybe_sudo bash -c "echo 'default-rule-path: $RULES_DIR' >> '$CONFIG_FILE'"
        fi
        if ! grep -q "^\s*rule-files:" "$CONFIG_FILE"; then
            maybe_sudo bash -c "printf '\nrule-files:\n  - suricata.rules\n' >> '$CONFIG_FILE'"
        else
            # Ensure suricata.rules is listed
            if ! grep -q "^\s*-\s*suricata\.rules\b" "$CONFIG_FILE"; then
                maybe_sudo bash -c "awk '1; /rule-files:/ && !x{print \"  - suricata.rules\"; x=1}' '$CONFIG_FILE' > '$CONFIG_FILE.tmp' && mv '$CONFIG_FILE.tmp' '$CONFIG_FILE'"
            fi
        fi

        # Ensure eve-log types include 'alert' (tests expect this)
        local yq_bin=""
        if command_exists yq; then
            yq_bin="$(command -v yq)"
        elif [[ -x "/usr/local/bin/yq" ]] ; then
            yq_bin="/usr/local/bin/yq"
        fi

        if [[ -n "$yq_bin" ]]  && [[ -x "$yq_bin" ]] ; then
            if maybe_sudo "$yq_bin" eval '.outputs[] | select(has("eve-log"))' "$CONFIG_FILE" >/dev/null 2>&1; then
                maybe_sudo "$yq_bin" eval -i '(.outputs[] | select(has("eve-log")) | .["eve-log"].types) |= ((. // []) + ["alert"] | unique)' "$CONFIG_FILE" >/dev/null 2>&1 || \
                    warn_message "Could not update eve-log types via yq"
            else
                maybe_sudo "$yq_bin" eval -i '.outputs += [{"eve-log":{"enabled":"yes","filetype":"regular","filename":"eve.json","types":["alert"]}}]' "$CONFIG_FILE" >/dev/null 2>&1 || \
                    warn_message "Could not append eve-log output via yq"
            fi
        else
            warn_message "yq not found; could not ensure eve-log includes 'alert' in configuration"
        fi
        
        success_message "Suricata configuration updated successfully"
    fi
    return 0
}

# Validate installation
validate_installation() {
    info_message "Validating Suricata installation..."
    local validation_failed=0
    
    # Force hash table refresh to clear command cache
    hash -r 2>/dev/null || true
    
    # Try multiple methods to find and validate Suricata
    local suricata_found=0
    local actual_version=""
    local bin_path=""
    
    # Method 1: Try direct execution from /usr/local/bin (user PATH)
    if [[ -x /usr/local/bin/suricata ]] ; then
        actual_version=$(/usr/local/bin/suricata --version 2>/dev/null | head -n1 || echo "")
        if [[ -n "$actual_version" ]] ; then
            suricata_found=1
            bin_path="/usr/local/bin/suricata"
        fi
    fi
    
    # Method 2: Try /usr/bin symlink (sudo secure_path)
    if [[ $suricata_found -eq 0 ]]  && [[ -x /usr/bin/suricata ]] ; then
        actual_version=$(/usr/bin/suricata --version 2>/dev/null | head -n1 || echo "")
        if [[ -n "$actual_version" ]] ; then
            suricata_found=1
            bin_path="/usr/bin/suricata"
        fi
    fi
    
    # Method 3: Find and execute directly from installation path
    # Verify the found binary is executable
    if [[ $suricata_found -eq 0 ]] && bin_path=$(find_suricata_binary) && [[ -x "$bin_path" ]] ; then
        actual_version=$("$bin_path" --version 2>/dev/null | head -n1 || echo "")
        if [[ -n "$actual_version" ]] ; then
            suricata_found=1
        fi
    fi
    
    # Report results
    if [[ $suricata_found -eq 1 ]]  && [[ -n "$actual_version" ]] ; then
        success_message "Suricata version installed: $actual_version"
        info_message "Suricata binary location: $bin_path"
    else
        # Explicit check for binaries at known locations as a last resort
        # This handles cases where 'find_suricata_binary' might fail or behave unexpectedly
        local known_bins=(
            "/usr/local/bin/suricata"
            "/usr/bin/suricata"
            "/opt/wazuh/suricata/bin/suricata"
        )
        
        warn_message "Standard validation failed. Attempting strict fallback validation..."
        
        for kbin in "${known_bins[@]}"; do
            if maybe_sudo test -x "$kbin"; then
                # Attempt version check, capturing output for debug
                local ver_output
                ver_output=$("$kbin" --version 2>&1 | head -n1 || echo "ERROR_EXEC")
                
                # If checking failed, try with sudo
                if [[ "$ver_output" = "ERROR_EXEC" ]]  || [[ -z "$ver_output" ]] ; then
                     ver_output=$(maybe_sudo "$kbin" --version 2>&1 | head -n1 || echo "ERROR_EXEC_SUDO")
                fi

                if [[ -n "$ver_output" ]]  && [[ "$ver_output" != "ERROR_EXEC" ]]  && [[ "$ver_output" != "ERROR_EXEC_SUDO" ]] ; then
                    actual_version="$ver_output"
                    suricata_found=1
                    bin_path="$kbin"
                    success_message "Suricata version found (fallback): $actual_version"
                    info_message "Suricata binary location: $bin_path"
                    break
                else
                     warn_message "Binary found at $kbin but version check failed. Output: $ver_output"
                fi
            fi
        done
    fi
    
    if [[ $suricata_found -eq 0 ]] ; then
        error_message "Suricata command is not available. Please check the installation."
        # Add debugging information
        warn_message "Debug: Checking for binary at expected locations:"
        if maybe_sudo test -f /usr/local/bin/suricata; then
            warn_message "  - /usr/local/bin/suricata exists"
        else
            warn_message "  - /usr/local/bin/suricata NOT found"
        fi
        if maybe_sudo test -f /usr/bin/suricata; then
            warn_message "  - /usr/bin/suricata exists"
        else
            warn_message "  - /usr/bin/suricata NOT found"
        fi
        if maybe_sudo test -f /opt/wazuh/suricata/bin/suricata; then
            warn_message "  - /opt/wazuh/suricata/bin/suricata exists"
        else
            warn_message "  - /opt/wazuh/suricata/bin/suricata NOT found"
        fi
        validation_failed=1
    fi
    
    if ! maybe_sudo test -f "$RULES_DIR/suricata.rules"; then
        warn_message "Suricata rules file not present at $RULES_DIR/suricata.rules"
        validation_failed=1
    else
        success_message "Suricata rules file exists at $RULES_DIR/suricata.rules"
    fi
    
    if [[ $validation_failed -eq 0 ]] ; then
        success_message "Suricata installation and configuration validation completed successfully."
    else
        error_message "Suricata installation and configuration validation failed."
        exit 1
    fi
    return 0
}

# Configure IPS mode settings
configure_ips_mode() {
    if [[ "$MODE" != "ips" ]] ; then
        return 0
    fi

    info_message "Configuring Suricata for IPS mode..."

    # 1. Create drop.conf
    info_message "Creating $CONFIG_DIR/drop.conf"
    maybe_sudo bash -c "cat > '$CONFIG_DIR/drop.conf'" <<EOF
%YAML 1.1
---
locals:
  - interface: $INTERFACE
    
rules:
  # Block emerging-attack_response rules
  - group:emerging-attack_response
EOF

    # 2. Configure /etc/default/suricata for NFQUEUE
    if [[ -f "/etc/default/suricata" ]] ; then
        info_message "Configuring /etc/default/suricata for NFQUEUE"
        if grep -q "^LISTENMODE=" "/etc/default/suricata"; then
            sed_inplace 's/^LISTENMODE=.*/LISTENMODE=nfqueue/' "/etc/default/suricata"
        else
            maybe_sudo bash -c "echo 'LISTENMODE=nfqueue' >> /etc/default/suricata"
        fi
    fi

    # 3. Configure UFW if present
    if command_exists ufw && [[ -f "/etc/default/ufw" ]] ; then
        info_message "Configuring UFW for IPS mode"
        
        # Set default input policy to ACCEPT (as per tests/requirements for IPS)
        sed_inplace 's/^DEFAULT_INPUT_POLICY=.*/DEFAULT_INPUT_POLICY="ACCEPT"/' "/etc/default/ufw"
        
        # Add NFQUEUE rules to before.rules
        local ufw_before="/etc/ufw/before.rules"
        if [[ -f "$ufw_before" ]] && ! grep -q "NFQUEUE" "$ufw_before"; then
            info_message "Adding NFQUEUE rules to $ufw_before"
            # Insert after header comments
            maybe_sudo sed_inplace -i '/# End required lines/a -I INPUT -j NFQUEUE\n-I OUTPUT -j NFQUEUE' "$ufw_before"
        fi
        
        # Reload UFW if active
        if maybe_sudo ufw status | grep -q "Status: active"; then
            maybe_sudo ufw reload || warn_message "Failed to reload UFW"
        fi
    fi

    # 4. Add custom drop test rule
    local drop_rule='drop tcp any any -> any any (msg:"Test drop rule"; sid:992002087; rev:1;)'
    if [[ -f "$RULES_DIR/suricata.rules" ]] ; then
        info_message "Adding test drop rule to suricata.rules"
        if ! grep -q "sid:992002087" "$RULES_DIR/suricata.rules"; then
            maybe_sudo bash -c "echo '$drop_rule' >> '$RULES_DIR/suricata.rules'"
        fi
    fi
    
    success_message "IPS mode configuration completed"
    return 0
}

# Check disk space
check_disk_space() {
    local required_space=204800  # 200MB
    local available_space
    available_space=$(df /tmp | awk 'NR==2 {print $4}')
    
    if [[ "$available_space" -lt "$required_space" ]] ; then
        error_message "Insufficient disk space. At least 200MB required in /tmp"
        error_message "Available: $((available_space / 1024)) MB"
        exit 1
    fi
    
    info_message "Sufficient disk space available: $((available_space / 1024)) MB"
    return 0
}

# Main Suricata installation for Linux
suricata_installation() {
    info_message "Starting Suricata installation for Linux..."
    
    check_disk_space
    
    local arch
    arch=$(detect_architecture)
    info_message "Detected Linux distribution: $DISTRO"
    info_message "Detected system architecture: $arch"
    
    case "$DISTRO" in
        centos|rhel|redhat|rocky|almalinux|fedora|ubuntu|debian)
            info_message "Distribution $DISTRO is supported"
            ;;
        *)
            error_message "Unsupported Linux distribution: $DISTRO"
            exit 1
            ;;
    esac
    
    install_dependencies
    
    # If SKIP_INSTALL is set, skip download and installation
    if [[ "${SKIP_INSTALL:-0}" -eq 1 ]] ; then
        info_message "Suricata is already installed (checked in pre-checks)."
        info_message "Skipping package download and installation..."
    else
        download_suricata_package "$DISTRO" "$arch"
        install_suricata_package "$DISTRO"
    fi

    create_symlinks
    set_linux_capabilities
    download_rules
    setup_suricata_config
    configure_ips_mode
    validate_installation
    
    success_message "Suricata installation completed successfully!"
    echo ""
    info_message "========================================="
    info_message "   How to Use Suricata"
    info_message "========================================="
    echo ""
    info_message "If 'suricata' command is not found in your current shell:"
    echo ""
    info_message "  Option 1 - Restart your shell (recommended):"
    info_message "    exec bash"
    echo ""
    info_message "  Option 2 - Use absolute path:"
    info_message "    /usr/bin/suricata -V"
    echo ""
    info_message "  Option 3 - Add to current session:"
    info_message "    export PATH=/opt/wazuh/suricata/bin:\$PATH"
    echo ""
    info_message "To verify installation:"
    info_message "    suricata -V"
    echo ""
    info_message "========================================="
    echo ""

    return 0
}

# Main function
# Writes scripts/shared/rotate-logs.sh to the given path. The script is embedded
# so the rotation does not depend on a download; tests/test-rotate-logs.bats
# checks that this copy matches the shared file.
write_rotate_script() {
    local dest="$1"
    local tmp="$TMP_DIR/rotate-logs.sh"
    cat > "$tmp" <<'ROTATE_LOGS_EOF'
#!/bin/bash
# =============================================================================
# Suricata log rotation (copy and truncate)
#
# Suricata appends to eve.json, fast.log, stats.log and suricata.log for as
# long as it runs. Nothing else limits them, so on a laptop they grow until
# the disk is full. This script is run every hour by launchd (macOS) or a
# systemd timer or cron (Linux), installed by install.sh.
#
# For each log that is larger than the limit it keeps one compressed copy of
# the content (<name>.1.gz) and then empties the file in place. Suricata keeps
# its file handle and goes on appending, so it does not need a restart or a
# signal, and the Wazuh agent sees a truncated file and reads on from the
# start.
#
# A log that has already grown far past the limit is emptied without a copy:
# compressing tens of gigabytes on a disk that is nearly full would make
# things worse.
#
# Environment:
#   SURICATA_LOG_DIR             log directory
#                                (default /opt/wazuh/suricata/var/log/suricata)
#   SURICATA_LOG_MAX_BYTES       rotate a log at this size (default 100 MiB)
#   SURICATA_LOG_COPY_MAX_BYTES  largest log that still gets a compressed copy
#                                (default 4 x SURICATA_LOG_MAX_BYTES)
# =============================================================================

set -u

LOG_DIR="${SURICATA_LOG_DIR:-/opt/wazuh/suricata/var/log/suricata}"
MAX_BYTES="${SURICATA_LOG_MAX_BYTES:-104857600}"
COPY_MAX_BYTES="${SURICATA_LOG_COPY_MAX_BYTES:-$((MAX_BYTES * 4))}"
LOG_NAMES=("eve.json" "fast.log" "stats.log" "suricata.log")

# Prints the size of a file in bytes, or 0 when it cannot be read.
file_size() {
    local file="$1"
    local size=""
    # BSD stat (macOS) first, GNU stat (Linux) second.
    size=$(stat -f %z "$file" 2>/dev/null) || size=$(stat -c %s "$file" 2>/dev/null) || size="0"
    if [[ ! "$size" =~ ^[0-9]+$ ]]; then
        size="0"
    fi
    echo "$size"
    return 0
}

# Keeps one compressed copy of a log that is over the limit, then empties it.
rotate_one() {
    local file="$1"
    local copy="${file}.1.gz"
    local copy_tmp="${file}.1.gz.tmp"
    local size=""

    # Regular files only: a symlink could point anywhere.
    if [[ ! -f "$file" || -L "$file" ]]; then
        return 0
    fi

    size=$(file_size "$file")
    if [[ "$size" -lt "$MAX_BYTES" ]]; then
        return 0
    fi

    if [[ "$size" -gt "$COPY_MAX_BYTES" ]]; then
        rm -f "$copy" "$copy_tmp"
    elif gzip -c "$file" > "$copy_tmp" 2>/dev/null; then
        mv -f "$copy_tmp" "$copy"
    else
        rm -f "$copy_tmp"
    fi

    : > "$file"
    echo "rotated $file ($size bytes)"
    return 0
}

main() {
    local name=""
    if [[ ! -d "$LOG_DIR" ]]; then
        return 0
    fi
    for name in "${LOG_NAMES[@]}"; do
        rotate_one "${LOG_DIR}/${name}"
    done
    return 0
}

main
exit 0
ROTATE_LOGS_EOF
    maybe_sudo install -m 755 "$tmp" "$dest"
    return 0
}

# Install the hourly log rotation (scripts/shared/rotate-logs.sh).
# The packages install under /opt/wazuh/suricata and bring no logrotate
# configuration, so nothing else limits the logs.
setup_log_rotation() {
    local rotate_script="/opt/wazuh/suricata/bin/rotate-logs.sh"
    local unit_dir="/etc/systemd/system"
    local unit_name="wazuh-suricata-logrotate"

    info_message "Installing Suricata log rotation..."
    maybe_sudo mkdir -p "/opt/wazuh/suricata/bin"
    write_rotate_script "$rotate_script"
    maybe_sudo chmod 755 "$rotate_script"

    if command_exists systemctl && [[ -d "$unit_dir" ]] ; then
        create_file "$unit_dir/$unit_name.service" "[Unit]
Description=Rotate Suricata logs (copy and truncate)

[Service]
Type=oneshot
ExecStart=/bin/bash $rotate_script"
        create_file "$unit_dir/$unit_name.timer" "[Unit]
Description=Rotate Suricata logs every hour

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target"
        maybe_sudo systemctl daemon-reload 2>/dev/null || true
        maybe_sudo systemctl enable --now "$unit_name.timer" 2>/dev/null \
            || warn_message "Could not enable $unit_name.timer"
        maybe_sudo systemctl start "$unit_name.service" 2>/dev/null || true
        success_message "Suricata log rotation installed (systemd timer, hourly)"
    elif [[ -d "/etc/cron.hourly" ]] ; then
        create_file "/etc/cron.hourly/$unit_name" "#!/bin/sh
exec /bin/bash $rotate_script"
        maybe_sudo chmod 755 "/etc/cron.hourly/$unit_name"
        success_message "Suricata log rotation installed (cron.hourly)"
    else
        warn_message "Neither systemd nor /etc/cron.hourly found; Suricata logs are not rotated"
    fi
    return 0
}

main() {
    info_message "Starting Suricata installation script v${SURICATA_VERSION}"
    info_message "Detected OS: ${OS}"
    
    # Check if Wazuh agent is installed (do this early for all platforms)
    if [[ ! -d "/var/ossec" ]] ; then
        error_message "Wazuh agent not installed at /var/ossec"
        error_message "Please install the Wazuh agent before running this script"
        exit 1
    fi
    
    # Run pre-installation checks and automatic cleanup
    info_message "Performing pre-installation checks..."

    pre_installation_check
    
    # If existing installation was verified, still download rules but skip binary installation
    if [[ "${SKIP_INSTALL:-0}" -eq 1 ]] ; then
        info_message "Suricata $SURICATA_VERSION is already installed. Refreshing rules..."
        # Existing installations get the log rotation too.
        setup_log_rotation
        download_rules
        success_message "Suricata $SURICATA_VERSION is already installed and rules updated. Exiting."
        exit 0
    fi
    
    # Proceed with installation
    case "$OS" in
        linux)
            suricata_installation
            setup_log_rotation
            ;;
        *)
            error_message "Unsupported operating system: $OS"
            exit 1
            ;;
    esac
    return 0
}

# Execute main function
main "$@"
