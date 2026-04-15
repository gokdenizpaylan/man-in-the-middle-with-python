# 🛡️ Professional MitM & Network Analysis Framework

A modular, Python-based **Man-in-the-Middle (MitM)** framework developed using the Scapy library. This tool is designed for educational purposes, security auditing, and penetration testing.

## 🚀 Features

- **Double-Sided ARP Spoofing:** Simultaneously manipulates the ARP tables of both the target and the gateway to intercept traffic.
- **Real-time Packet Sniffing:** Captures HTTP URLs and extracts sensitive credentials (usernames, passwords) on the fly.
- **Automated Network Restoration:** Includes a fail-safe mechanism to restore original ARP tables upon termination (Ctrl+C).
- **Multithreaded Execution:** Utilizes threading to maintain stable spoofing while sniffing data without interruption.
- **Modular Architecture:** Cleanly separated components (Spoofer, Sniffer, Main) for scalability and readability.

## 🛠️ Installation

This project requires Python 3.x. Install the necessary dependencies using pip:

```bash
pip install scapy