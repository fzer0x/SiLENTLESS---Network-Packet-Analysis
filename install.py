#!/usr/bin/env python3
# mitmforge_installer.py

import os
import sys
import platform
import subprocess
import shutil
import urllib.request
import zipfile
import ctypes
from pathlib import Path

# Constants
GEOIP_DB_URL = "https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.CSV.ZIP"
REQUIREMENTS = [
    "scapy",
    "customtkinter",
    "python-nmap",
    "requests",
    "dnspython",
    "python-whois",
    "pyperclip",
    "cryptography",
    "netifaces"
]

def print_header():
    print(r"""
SiLENTLESS INSTALLER
    """)
    print("SiLENTLESS - Installation Script\n")
    print("Advanced Man-in-the-Middle Attack Framework")
    print("=" * 50)

def elevate_windows():
    if platform.system().lower() != "windows":
        return
    if ctypes.windll.shell32.IsUserAnAdmin():
        return

    print("[*] Requesting administrator privileges...")
    script = os.path.abspath(sys.argv[0])
    params = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
    try:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f'"{script}" {params}', None, 1)
        sys.exit(0)
    except Exception as e:
        print(f"[!] Elevation failed: {e}")
        print("[!] Please run as Administrator manually")
        sys.exit(1)

def check_admin():
    try:
        if platform.system().lower() == "windows":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.getuid() == 0
    except:
        return False

def detect_os():
    system = platform.system().lower()
    if system == "linux":
        return "linux"
    elif system == "windows":
        return "windows"
    elif system == "darwin":
        return "macos"
    else:
        print(f"[!] Unsupported OS: {system}")
        sys.exit(1)

def install_packages(os_type):
    print("\n[+] Installing system dependencies...")
    
    if os_type == "linux":
        # Detect package manager
        if shutil.which("apt"):
            print("[+] Using apt package manager (Debian/Ubuntu)")
            subprocess.run(["sudo", "apt", "update"], check=True)
            subprocess.run(["sudo", "apt", "install", "-y", 
                          "python3-pip", "python3-tk", "git", 
                          "nmap", "libpcap-dev", "build-essential"], check=True)
        elif shutil.which("pacman"):
            print("[+] Using pacman package manager (Arch)")
            subprocess.run(["sudo", "pacman", "-Syu", "--noconfirm", 
                          "python-pip", "python-tkinter", "git", 
                          "nmap", "libpcap", "base-devel"], check=True)
        elif shutil.which("dnf"):
            print("[+] Using dnf package manager (Fedora/RHEL)")
            subprocess.run(["sudo", "dnf", "install", "-y", 
                          "python3-pip", "python3-tkinter", "git", 
                          "nmap", "libpcap-devel", "gcc"], check=True)
        else:
            print("[!] Could not detect package manager")
            return False
            
    elif os_type == "macos":
        print("[+] Installing macOS dependencies...")
        if not shutil.which("brew"):
            print("[+] Installing Homebrew...")
            subprocess.run('/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"', 
                          shell=True, check=True)
        subprocess.run(["brew", "install", "python-tk", "git", "nmap", "libpcap"], check=True)
        
    elif os_type == "windows":
        print("[+] Installing Windows dependencies...")
        # Check if Chocolatey is installed
        if not shutil.which("choco"):
            print("[+] Installing Chocolatey package manager...")
            try:
                subprocess.run('powershell -Command "Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; iex ((New-Object System.Net.WebClient).DownloadString(\'https://community.chocolatey.org/install.ps1\'))"', 
                             shell=True, check=True)
            except subprocess.CalledProcessError:
                print("[!] Failed to install Chocolatey")
                return False
        
        # Install required packages
        try:
            subprocess.run(["choco", "install", "-y", "python", "git", "nmap", "npcap"], shell=True, check=True)
        except subprocess.CalledProcessError:
            print("[!] Failed to install packages via Chocolatey")
            return False
            
    return True

def install_python_deps():
    print("\n[+] Installing Python dependencies...")
    try:
        # Upgrade pip first
        subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"], check=True)
        
        # Install requirements
        for package in REQUIREMENTS:
            print(f"[+] Installing {package}...")
            subprocess.run([sys.executable, "-m", "pip", "install", package], check=True)
            
        print("[+] Python dependencies installed successfully")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"[!] Failed to install Python dependencies: {e}")
        return False

def download_geoip_db():
    print("\n[+] Downloading GeoIP database (IP2Location LITE)...")
    try:
        geoip_dir = Path("GeoLite2")
        geoip_dir.mkdir(exist_ok=True)

        temp_file = "IP2LOCATION-LITE.zip"
        
        # Download the file
        print("[+] Downloading database...")
        urllib.request.urlretrieve(GEOIP_DB_URL, temp_file)

        # Extract
        print("[+] Extracting database...")
        with zipfile.ZipFile(temp_file, 'r') as zip_ref:
            zip_ref.extractall(geoip_dir)

        # Clean up
        os.remove(temp_file)
        print("[+] GeoIP database installed successfully")
        return True
        
    except Exception as e:
        print(f"[!] Error downloading GeoIP database: {e}")
        return False

def create_directories():
    print("\n[+] Creating necessary directories...")
    try:
        directories = ["logs", "captured_packets", "saved_sessions"]
        for dir_name in directories:
            Path(dir_name).mkdir(exist_ok=True)
            print(f"[+] Created directory: {dir_name}")
        return True
    except Exception as e:
        print(f"[!] Error creating directories: {e}")
        return False

def create_windows_shortcut():
    if platform.system().lower() != "windows":
        return True
        
    print("\n[+] Creating Windows shortcut...")
    try:
        import winshell
        from win32com.client import Dispatch
        
        desktop = winshell.desktop()
        shortcut_path = os.path.join(desktop, "SiLENTLESS.lnk")
        
        target = sys.executable
        wDir = os.getcwd()
        script_path = os.path.join(wDir, "main.py")
        
        shell = Dispatch('WScript.Shell')
        shortcut = shell.CreateShortCut(shortcut_path)
        shortcut.Targetpath = target
        shortcut.Arguments = f'"{script_path}"'
        shortcut.WorkingDirectory = wDir
        shortcut.Description = "SiLENTLESS - Advanced Man-in-the-Middle Attack Framework"
        shortcut.save()
        
        print("[+] Desktop shortcut created successfully")
        return True
        
    except ImportError:
        print("[!] Could not create shortcut (missing dependencies)")
        return True
    except Exception as e:
        print(f"[!] Error creating shortcut: {e}")
        return False

def create_config_file():
    print("\n[+] Creating default configuration...")
    try:
        config = {
            'interface': '',
            'theme': 'dark',
            'log_encrypt': False,
            'auto_save_packets': True,
            'packet_capture_limit': 1000
        }
        
        import json
        with open('config.json', 'w') as f:
            json.dump(config, f, indent=4)
            
        print("[+] Configuration file created")
        return True
    except Exception as e:
        print(f"[!] Error creating config file: {e}")
        return False

def check_npcap_windows():
    if platform.system().lower() != "windows":
        return True
        
    print("\n[+] Checking for Npcap on Windows...")
    npcap_paths = [
        r"C:\Program Files\Npcap",
        r"C:\Program Files (x86)\Npcap"
    ]
    
    npcap_installed = any(os.path.exists(path) for path in npcap_paths)
    
    if not npcap_installed:
        print("[!] Npcap not found. WinPcap compatibility mode will be used.")
        print("[!] For best performance, install Npcap from: https://npcap.com/")
        return False
    else:
        print("[+] Npcap found")
        return True

def install_complete():
    print("\n" + "="*50)
    print("[+] Installation complete!")
    print("="*50)
    
    print("\nNext steps:")
    print("1. Navigate to the MITM_0x directory")
    print("2. Run the tool with: python mitmforge_ultimate.py")
    
    if platform.system().lower() == "windows":
        print("\nOn Windows, you may need to:")
        print("- Run as Administrator for full functionality")
        print("- Install Npcap for best packet capture performance")
    
    print("\nFeatures:")
    print("- Advanced packet capture and analysis")
    print("- Interactive packet inspection")
    print("- Network scanning and device discovery")
    print("- ARP spoofing and DNS manipulation")
    print("- Real-time traffic interception")
    
    print("\nLegal Notice:")
    print("This tool is for educational and authorized testing purposes only.")
    print("Always obtain proper authorization before testing any network.")

def main():
    try:
        print_header()
        
        # Check OS
        os_type = detect_os()
        print(f"[+] Detected OS: {os_type}")
        
        # Elevate privileges if needed
        if not check_admin():
            print("[!] Administrator/root privileges required")
            if os_type == "windows":
                elevate_windows()
            else:
                print("[!] Please run with sudo")
                sys.exit(1)
        
        # Installation steps
        success = True
        
        # Step 1: Install system packages
        if not install_packages(os_type):
            success = False
            print("[!] System package installation failed")
        
        # Step 2: Install Python dependencies
        if not install_python_deps():
            success = False
            print("[!] Python dependency installation failed")
        
        # Step 3: Download GeoIP database
        if not download_geoip_db():
            success = False
            print("[!] GeoIP database download failed")
        
        # Step 4: Create directories
        if not create_directories():
            success = False
            print("[!] Directory creation failed")
        
        # Step 5: Create config file
        if not create_config_file():
            success = False
            print("[!] Config file creation failed")
        
        # Step 6: Windows-specific checks
        if os_type == "windows":
            check_npcap_windows()
            create_windows_shortcut()
        
        if success:
            install_complete()
        else:
            print("\n[!] Installation completed with errors")
            print("[!] Some features may not work correctly")
            
    except KeyboardInterrupt:
        print("\n[!] Installation cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Installation failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()