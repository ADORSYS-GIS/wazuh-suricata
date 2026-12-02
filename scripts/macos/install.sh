#!/usr/bin/env bash

#=============================================================================
# Enhanced Suricata Installation Script for macOS
# Detects existing Suricata installations and performs automatic cleanup
#=============================================================================

# Set shell options based on shell type
if [[ -n "${BASH_VERSION:-}" ]]; then
    set -euo pipefail
else
    set -eu
fi

# OS guard early in the script
if [[ "$(uname -s)" != "Darwin" ]]; then
    printf "%s\n" "[ERROR] This installation script is intended for macOS systems. Please use the appropriate script for your operating system." >&2
    exit 1
fi

# Default Configuration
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
                 error_message "Unknown argument: $1"
                 exit 1
            fi
            ;;
    esac
done

# GitHub Release configuration for packages
GITHUB_RELEASE_BASE_URL="https://github.com/ADORSYS-GIS/wazuh-plugins/releases/download"
RELEASE_TAG="suricata-v0.5.3"

# Remote script URLs
UNINSTALL_MODERN_URL="${WAZUH_SURICATA_REPO_URL}/scripts/macos/uninstall.sh"
REMOTE_MAC_AMD64_INSTALL_URL="https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-suricata/v0.1.5/scripts/install.sh"
FALLBACK_CONFIG_URL="https://raw.githubusercontent.com/OISF/suricata/suricata-8.0.2/suricata.yaml.in"
TMP_DIR=$(mktemp -d)

# Source shared utilities
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/scripts/shared/utils.sh" -o "$TMP_DIR/utils.sh"; then
    echo "Failed to download utils.sh" >&2
    exit 1
fi

# Constant used to extract the first whitespace-separated field (used in checksums)
readonly AWK_FIRST_FIELD='{print $1}'

# Function to calculate SHA256 (bootstrap)
calculate_sha256_bootstrap() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk "$AWK_FIRST_FIELD"
    else
        shasum -a 256 "$file" | awk "$AWK_FIRST_FIELD"
    fi
    return 0
}

# Download checksums and verify utils.sh
if ! curl -fsSL "${WAZUH_SURICATA_REPO_URL}/checksums.sha256" -o "$TMP_DIR/checksums.sha256"; then
    echo "Failed to download checksums.sha256" >&2
    exit 1
fi

EXPECTED_HASH=$(grep "scripts/shared/utils.sh" "$TMP_DIR/checksums.sha256" | awk "$AWK_FIRST_FIELD")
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

# OS Detection for macOS
OS="darwin"
CONFIG_DIR="/opt/wazuh/suricata/etc/suricata"
CONFIG_FILE="$CONFIG_DIR/suricata.yaml"
RULES_DIR="/opt/wazuh/suricata/var/lib/suricata/rules"
LOG_DIR="/opt/wazuh/suricata/var/log/suricata"
readonly SURICATA_BIN="/opt/wazuh/suricata/bin/suricata"
OSSEC_CONF_PATH="/Library/Ossec/etc/ossec.conf"
WAZUH_CONTROL_BIN_PATH="/Library/Ossec/bin/wazuh-control"

# Get logged in user for Homebrew operations
LOGGED_IN_USER="${SUDO_USER:-}"
if [[ -z "$LOGGED_IN_USER" ]]  || [[ "$LOGGED_IN_USER" = "root" ]] ; then
    LOGGED_IN_USER=$(scutil <<< "show State:/Users/ConsoleUser" | awk '/Name :/ && ! /loginwindow/ {print $3}')
fi

# macOS sed function
sed_inplace() {
    maybe_sudo sed -i '' "$@" 2>/dev/null || true
    return 0
}

# Replace a literal string in a file (portable).
# Used to replace @placeholders@ in the fallback Suricata template reliably.
replace_literal_in_file() {
    local file="$1"
    local from="$2"
    local to="$3"

    if command_exists perl; then
        maybe_sudo perl -0777 -i -pe 'BEGIN{$from=$ARGV[1]; $to=$ARGV[2];} s/\Q$from\E/$to/g' "$file" "$from" "$to" >/dev/null 2>&1
        return $?
    fi

    # Fallback to sed (best-effort)
    sed_inplace "s|$from|$to|g" "$file"
    return 0
}

# Replace a literal string in a file (portable).
# Used to replace @placeholders@ in the fallback Suricata template reliably.
replace_literal_in_file() {
    local file="$1"
    local from="$2"
    local to="$3"

    if command_exists perl; then
        maybe_sudo perl -0777 -i -pe 'BEGIN{$from=$ARGV[1]; $to=$ARGV[2];} s/\Q$from\E/$to/g' "$file" "$from" "$to" >/dev/null 2>&1
        return $?
    fi

    # Fallback to sed (best-effort)
    sed_inplace "s|$from|$to|g" "$file"
    return 0
}

replace_required_in_file() {
    local file="$1"
    local from="$2"
    local to="$3"

    if ! replace_literal_in_file "$file" "$from" "$to"; then
        error_message "Failed to replace placeholder $from in $file"
        exit 1
    fi
    return 0
}

# Create macOS Launchd plist
create_launchd_plist_file() {
    local filepath="$1"
    local suricata_bin="$2"
    
    # Ensure binary path is absolute
    if [[ "$suricata_bin" != /* ]]; then
        suricata_bin="/usr/local/bin/$suricata_bin"
    fi

    info_message "Creating plist file for Suricata..."
    create_file "$filepath" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>com.suricata.suricata</string>
    <key>ProgramArguments</key>
    <array>
        <string>$suricata_bin</string>
        <string>-c</string>
        <string>$CONFIG_FILE</string>
        <string>-i</string>
        <string>$INTERFACE</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>"

    info_message "Unloading previous plist file (if any)..."
    maybe_sudo launchctl unload "$filepath" 2>/dev/null || true

    info_message "Loading new daemon plist file..."
    maybe_sudo launchctl load -w "$filepath" 2>/dev/null || warn_message "Loading plist failed: $filepath"
    info_message "macOS Launchd plist file created and loaded: $filepath"
    return 0
}

#=============================================================================
# PRE-INSTALLATION CHECKS
#=============================================================================

# Check if Suricata is already installed with the correct version
check_installed_version() {
    local installed_bin="$SURICATA_BIN"
    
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
    download_and_verify_file "$UNINSTALL_MODERN_URL" "$download_path" "scripts/macos/uninstall.sh" "suricata uninstall script" "$WAZUH_SURICATA_REPO_URL/checksums.sha256"
    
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

# Install dependencies for macOS
install_dependencies() {
    info_message "Installing dependencies..."
    
    print_step 1 "Installing dependencies on macOS"
    if command_exists brew; then
        local brew_cmd=(brew install jq yq libpcap lz4 pcre2 jansson libyaml libmagic)
        if [[ "$(id -u)" -eq 0 ]]  && [[ -n "$LOGGED_IN_USER" ]]  && [[ "$LOGGED_IN_USER" != "loginwindow" ]]  && [[ "$LOGGED_IN_USER" != "root" ]] ; then
            local brew_out=""
            brew_out=$(sudo -H -u "$LOGGED_IN_USER" "${brew_cmd[@]}" 2>&1) || {
                warn_message "Could not install dependencies via Homebrew"
                warn_message "Homebrew output: $brew_out"
            }
        elif [[ "$(id -u)" -ne 0 ]] ; then
            local brew_out=""
            brew_out=$("${brew_cmd[@]}" 2>&1) || {
                warn_message "Could not install dependencies via Homebrew"
                warn_message "Homebrew output: $brew_out"
            }
        else
            warn_message "Cannot install dependencies (jq, yq, libpcap, lz4, libmagic, etc.) via Homebrew as root without a logged in user"
        fi
        
    else
        warn_message "Homebrew not found. Please install jq/yq manually."
    fi
    
    # Fix for libpcap linkage on Apple Silicon where binary expects specific path
    if [[ "$(uname -m)" = "arm64" ]] ; then
        local expected_lib="/opt/homebrew/opt/libpcap/lib/libpcap.A.dylib"
        if [[ ! -f "$expected_lib" ]] ; then
             local actual_lib=""
             
             # Try to find libpcap in common locations
             if command_exists brew; then
                 actual_lib=$(brew --prefix libpcap 2>/dev/null)/lib/libpcap.dylib
             fi
             
             if [[ -z "$actual_lib" ]]  || [[ ! -f "$actual_lib" ]] ; then
                 if [[ -f "/opt/homebrew/lib/libpcap.dylib" ]] ; then
                     actual_lib="/opt/homebrew/lib/libpcap.dylib"
                 elif [[ -f "/opt/homebrew/opt/libpcap/lib/libpcap.dylib" ]] ; then
                     actual_lib="/opt/homebrew/opt/libpcap/lib/libpcap.dylib"
                 elif [[ -f "/usr/local/lib/libpcap.dylib" ]] ; then
                     actual_lib="/usr/local/lib/libpcap.dylib"
                 fi
             fi

             if [[ -n "$actual_lib" ]]  && [[ -f "$actual_lib" ]] ; then
                 info_message "Fixing libpcap linkage... Linking $actual_lib to $expected_lib"
                 maybe_sudo mkdir -p "$(dirname "$expected_lib")"
                 maybe_sudo ln -sf "$actual_lib" "$expected_lib"
             else
                 warn_message "Could not locate libpcap.dylib. Suricata binary might fail to run."
                 warn_message "If errors persist, please install libpcap: brew install libpcap"
             fi
        fi
    fi
    
    success_message "Dependencies installation attempted successfully"
    return 0
}

# Download Suricata DMG for macOS based on architecture
download_suricata_macos_dmg() {
    local arch="$1"
    local url="${GITHUB_RELEASE_BASE_URL}/${RELEASE_TAG}/suricata-${SURICATA_VERSION}-macos-${arch}.dmg"
    
    print_step 1 "Downloading Suricata DMG for macOS $arch"
    download_file "$url" "$TMP_DIR/suricata.dmg" "Suricata DMG" || exit 1
    return 0
}

# Install Suricata from DMG on macOS
install_suricata_macos_dmg() {
    local arch="$1"
    info_message "Installing Suricata from DMG on macOS ($arch)..."
    
    local mount_point="/Volumes/Suricata_Installer"
    
    print_step 1 "Mounting Suricata DMG"
    if ! maybe_sudo hdiutil attach "$TMP_DIR/suricata.dmg" -mountpoint "$mount_point" -quiet; then
        error_message "Failed to mount Suricata DMG"
        exit 1
    fi
    
    print_step 2 "Installing Suricata binary"
    maybe_sudo mkdir -p "/opt/wazuh/suricata/bin/"
    
    local suricata_binary=""
    if [[ -f "$mount_point/suricata" ]] ; then
        suricata_binary="$mount_point/suricata"
    else
        suricata_binary=$(find "$mount_point" -name "suricata" -type f -perm +111 2>/dev/null | head -n 1)
    fi
    
    if [[ -z "$suricata_binary" ]]  || [[ ! -f "$suricata_binary" ]] ; then
        maybe_sudo hdiutil detach "$mount_point" -quiet
        error_message "Could not find Suricata binary in DMG"
        exit 1
    fi
    
    maybe_sudo cp "$suricata_binary" "/opt/wazuh/suricata/bin/"
    
    # Copy configuration file if present
    if [[ -f "$mount_point/suricata.yaml" ]] ; then
        maybe_sudo mkdir -p "/opt/wazuh/suricata/etc/suricata/"
        maybe_sudo cp "$mount_point/suricata.yaml" "/opt/wazuh/suricata/etc/suricata/"
    fi
    
    maybe_sudo hdiutil detach "$mount_point" -quiet
    
    print_step 3 "Setting permissions"
    # Set executable permissions for all users to ensure it can be run without sudo
    maybe_sudo chmod 755 "$SURICATA_BIN"
    maybe_sudo chown root:wheel "$SURICATA_BIN" 2>/dev/null || \
    maybe_sudo chown root:staff "$SURICATA_BIN" 2>/dev/null || \
    maybe_sudo chown root:root "$SURICATA_BIN"
    
    # Ensure /usr/local/bin exists and create symlink
    maybe_sudo mkdir -p /usr/local/bin
    maybe_sudo ln -sf "$SURICATA_BIN" /usr/local/bin/suricata
    # Also ensure the symlink has proper permissions
    maybe_sudo chmod 755 /usr/local/bin/suricata
    
    success_message "Suricata installed successfully from DMG on macOS"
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

# Create symlinks for global access
create_symlinks() {
    print_step 2 "Creating symlinks for global access"
    
    # Remove old symlinks
    maybe_sudo rm -f /usr/local/bin/suricata /usr/bin/suricata 2>/dev/null || true
    
    local target_binary="$SURICATA_BIN"
    
    # Create /usr/local/bin symlink (standard user PATH)
    if maybe_sudo ln -sf "$target_binary" /usr/local/bin/suricata; then
        info_message "Created symlink: /usr/local/bin/suricata -> $target_binary"
    else
        warn_message "Failed to create /usr/local/bin/suricata symlink"
    fi
    
    # Verify installation
    if command -v suricata >/dev/null 2>&1; then
        success_message "Suricata is now available in your PATH"
    else
        warn_message "Suricata symlinks created but not found in PATH"
    fi
    return 0
}

# Detect Network Interface for macOS
detect_wifi_interface() {
    if command_exists networksetup; then
        INTERFACE=$(networksetup -listallhardwareports | awk '/Device/ {print $2}' | while read dev; do
            if ifconfig "$dev" 2>/dev/null | grep -q "status: active"; then
                echo "$dev"
            fi
        done | head -n1) || INTERFACE=""
    else
        warn_message "networksetup command not found on macOS - setting default interface to en0"
        INTERFACE="en0"
    fi
    
    if [[ -z "$INTERFACE" ]] ; then
        INTERFACE="en0"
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
    download_file "$rules_url" "$rules_archive" || {
        rm -rf "$temp_dir"
        error_message "Failed to download rules from $rules_url"
        exit 1
    }
    success_message "Rules downloaded successfully"

    # On macOS, remove quarantine attributes from the downloaded file
    info_message "Removing macOS quarantine attribute from downloaded file"
    xattr -d com.apple.quarantine "$rules_archive" 2>/dev/null || warn_message "Quarantine attribute not present"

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
            if download_file "$FALLBACK_CONFIG_URL" "$CONFIG_FILE"; then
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
                
                # Replace placeholders (literal replacements; fail fast on errors)
                replace_required_in_file "$CONFIG_FILE" "@e_logdir@" "$log_dir"
                replace_required_in_file "$CONFIG_FILE" "@e_sysconfdir@" "$sysconf_dir/"
                replace_required_in_file "$CONFIG_FILE" "@e_rundir@" "$run_dir/"
                replace_required_in_file "$CONFIG_FILE" "@e_defaultruledir@" "$RULES_DIR"
                replace_required_in_file "$CONFIG_FILE" "@MAJOR_MINOR@" "8.0"
                replace_required_in_file "$CONFIG_FILE" "@e_enable_evelog@" "yes"
                replace_required_in_file "$CONFIG_FILE" "@prefix@" "$install_prefix"
                replace_required_in_file "$CONFIG_FILE" "@PACKAGE_NAME@" "suricata"
                
                # Comment out optional features that might not be present (pfring, etc.)
                replace_literal_in_file "$CONFIG_FILE" "@pfring_comment@" "#" || true
                replace_literal_in_file "$CONFIG_FILE" "@napatech_comment@" "#" || true
                replace_literal_in_file "$CONFIG_FILE" "@ndpi_comment@" "#" || true
                replace_literal_in_file "$CONFIG_FILE" "@e_magic_file_comment@" "#" || true
                replace_literal_in_file "$CONFIG_FILE" "@e_magic_file@" "/usr/share/file/magic" || true
                replace_literal_in_file "$CONFIG_FILE" "@e_sghcachedir@" "$install_prefix/var/lib/suricata" || true

                # Fail fast if critical placeholders remain, as they break YAML parsing
                local required_placeholders=(
                    "@e_logdir@"
                    "@MAJOR_MINOR@"
                    "@e_sysconfdir@"
                    "@e_rundir@"
                )
                for ph in "${required_placeholders[@]}"; do
                    if maybe_sudo grep -Fq "$ph" "$CONFIG_FILE"; then
                        error_message "Fallback configuration template still contains unreplaced placeholder: $ph"
                        exit 1
                    fi
                done
                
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
        
        # Enable community-id (robust replacement; preserve indentation)
        if command_exists perl; then
            maybe_sudo perl -i -pe 's/^(\s*community-id:\s*)false\s*$/\1true/m' "$CONFIG_FILE" >/dev/null 2>&1 || true
        else
            sed_inplace "s|community-id: false|community-id: true|" "$CONFIG_FILE"
        fi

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

# Create macOS LaunchDaemon for automatic startup
create_launchd_service() {
    info_message "Creating macOS LaunchDaemon for Suricata..."
    
    local plist_file="/Library/LaunchDaemons/com.suricata.suricata.plist"
    local suricata_bin="$SURICATA_BIN"
    
    create_launchd_plist_file "$plist_file" "$suricata_bin"
    
    success_message "LaunchDaemon created successfully"
    return 0
}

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
# Suricata appends to its logs for as long as it runs, and nothing else on
# macOS limits them. Runs once at load, so logs that are already too large are
# emptied right away.
setup_log_rotation() {
    local rotate_script="/opt/wazuh/suricata/bin/rotate-logs.sh"
    local plist_file="/Library/LaunchDaemons/com.adorsys.suricata-logrotate.plist"

    info_message "Installing Suricata log rotation..."
    maybe_sudo mkdir -p "/opt/wazuh/suricata/bin"
    write_rotate_script "$rotate_script"
    maybe_sudo chown root:wheel "$rotate_script"
    maybe_sudo chmod 755 "$rotate_script"

    create_file "$plist_file" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>com.adorsys.suricata-logrotate</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>$rotate_script</string>
    </array>
    <key>StartInterval</key>
    <integer>3600</integer>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>"
    maybe_sudo chown root:wheel "$plist_file"
    maybe_sudo chmod 644 "$plist_file"

    maybe_sudo launchctl unload "$plist_file" 2>/dev/null || true
    maybe_sudo launchctl load -w "$plist_file" 2>/dev/null || warn_message "Loading plist failed: $plist_file"
    success_message "Suricata log rotation installed (hourly)"
    return 0
}

#=============================================================================
# MAIN INSTALLATION LOGIC
#=============================================================================

# Main installation function
main() {
    info_message "Starting Suricata installation for macOS..."
    info_message "Target version: $SURICATA_VERSION"
    
    # Check if Wazuh agent is installed (required dependency)
    if [[ ! -d "/Library/Ossec" ]] ; then
        error_message "Wazuh agent not installed at /Library/Ossec"
        error_message "Please install the Wazuh agent before running this script"
        exit 1
    fi

    # Pre-installation checks and cleanup
    pre_installation_check
    
    # Skip installation if already installed correctly
    if [[ "${SKIP_INSTALL:-0}" -eq 1 ]] ; then
        info_message "Suricata $SURICATA_VERSION is already installed. Refreshing rules..."
        # Existing installations get the log rotation too.
        setup_log_rotation
        download_rules
        success_message "Suricata $SURICATA_VERSION is already installed and rules updated. Exiting."
        exit 0
    fi

    # Special case: macOS Intel (amd64) - no package available, delegate to v0.1.5 installer
    if [[ "$OS" = "darwin" ]]  && [[ "$(detect_architecture)" = "amd64" ]] ; then
        info_message "macOS Intel detected. No amd64 package available - delegating to v0.1.5 installer."
        local remote_installer="$TMP_DIR/remote-install.sh"
        if ! download_file "$REMOTE_MAC_AMD64_INSTALL_URL" "$remote_installer" "macOS intel installer"; then
            error_message "Failed to download remote installer from $REMOTE_MAC_AMD64_INSTALL_URL"
            exit 1
        fi
        maybe_sudo chmod +x "$remote_installer"
        if ! maybe_sudo bash "$remote_installer" "$@"; then
            error_message "Remote installer failed"
            exit 1
        fi
        setup_log_rotation
        exit 0
    fi
    
    # Install dependencies
    install_dependencies
    
    # Detect architecture
    local arch
    arch=$(detect_architecture)
    info_message "Detected architecture: $arch"
    
    # Download Suricata DMG
    download_suricata_macos_dmg "$arch"
    
    # Install Suricata from DMG
    install_suricata_macos_dmg "$arch"
    
    # Create symlinks
    create_symlinks
    
    # Download and setup rules
    download_rules
    
    # Setup configuration
    setup_suricata_config
    
    # Create LaunchDaemon for automatic startup
    create_launchd_service

    # Keep the logs from filling the disk
    setup_log_rotation
    
    echo ""
    success_message "Suricata installation completed successfully!"
    info_message "Binary location: $SURICATA_BIN"
    info_message "Configuration file: $CONFIG_FILE"
    info_message "Rules directory: $RULES_DIR"
    info_message "Log directory: $LOG_DIR"
    echo ""
    success_message "Suricata is now installed and ready to use with Wazuh!"
    return 0
}

# Execute main function
main "$@"
