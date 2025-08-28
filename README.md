<p align="center">
  <img src="assets/main-interface-preview.png" alt="SiLENTLESS Logo" width="200">
  <img src="assets/packet-analysis-view.png" alt="SiLENTLESS Logo" width="200">
  <img src="assets/network-scan-results.png" alt="SiLENTLESS Logo" width="200">
</p>

# SiLENTLESS - Network Packet Analysis

[![Version](https://img.shields.io/badge/SiLENTLESS-v1.0-blue)]()
[![Python](https://img.shields.io/badge/Python-3.8%2B-green)]()
[![License](https://img.shields.io/badge/License-MIT-yellow)]()
[![Platform](https://img.shields.io/badge/Platform-Windows%2C%20Linux%2C%20macOS-lightgrey)]()

---

## 📖 Overview

**SiLENTLESS** is an advanced, feature-rich network packet analysis toolkit designed for network security professionals, penetration testers, and educational purposes. It provides a comprehensive suite for real-time packet capture, manipulation, and analysis with an intuitive graphical interface.

⚠️ **Disclaimer:** Use only on networks you own or have explicit permission to test. Unauthorized use is illegal. This tool is for educational and security research purposes only.

---

## ✨ Features

### 🎯 Core Capabilities
- **ARP Spoofing** – Intercept traffic between devices on a local network  
- **Real-time Packet Capture** – Advanced packet sniffing with detailed analysis  
- **DNS Spoofing** – Redirect DNS queries to controlled servers  
- **HTTP Injection** – Modify HTTP traffic in real-time  
- **SSL Stripping** – Downgrade HTTPS connections to HTTP (when combined with other tools)  

### 🔍 Network Analysis
- **Interactive Packet Inspection** – Clickable packets with full analysis  
- **Protocol Analysis** – Deep inspection of TCP, UDP, ICMP, DNS, HTTP protocols  
- **GeoIP Integration** – Geolocation tracking of IP addresses  
- **Network Scanning** – Discover devices on the local network  
- **MAC Address Spoofing** – Change your network interface MAC address  

### 🛠️ Additional Tools
- **Port Scanning** – Comprehensive port scanning  
- **WHOIS Lookup** – Domain information retrieval  
- **DNS Lookup** – Query various DNS records  
- **Packet Crafting** – Custom packet creation and sending  
- **PCAP Export** – Save captured packets for later analysis  

---

## 🚀 Installation

### Prerequisites
- Python 3.13.5 (recommended) (3.8+)
- Administrative/root privileges (for raw socket operations)  
- Supported OS: Windows, Linux, macOS  

### Installation Steps
```bash
git clone https://github.com/fzer0x/SiLENTLESS---Network-Packet-Analysis.git
cd SiLENTLESS---Network-Packet-Analysis
pip install -r requirements.txt
python main.py
