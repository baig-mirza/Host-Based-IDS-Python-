# Host-Based Intrusion Detection System (Python & Scapy)

A lightweight, host-based Intrusion Detection System (IDS) built with Python and the Scapy library. It performs real-time packet inspection on live network traffic to detect suspicious activity, generating alerts and logs when potential threats are identified.

## Overview

This project sniffs and analyzes live network traffic at the packet level to detect abnormal or malicious behavior — moving beyond black-box commercial IDS tools by implementing detection logic from the ground up.

## Features

- Live network packet sniffing using Scapy
- Detection of suspicious traffic patterns, including:
  - SYN flood attempts
  - Abnormal ARP replies (potential ARP spoofing)
- Real-time alert generation for flagged activity
- Logging of detected events to `alerts.log` for later review

## Tech Stack

- **Language:** Python
- **Core library:** Scapy
- **Environment:** Kali Linux

## How It Works

1. The script captures live packets from the network interface.
2. Each packet is inspected against defined detection rules (e.g. abnormal SYN patterns, unexpected ARP replies).
3. When a packet matches a suspicious pattern, an alert is generated and logged to `alerts.log` with relevant details.

## Files

| File | Description |
|---|---|
| `packet_sniffer.py` | Main script — captures and analyzes live traffic, applies detection rules, generates alerts |
| `alerts.log` | Log output of detected suspicious activity |

## Running the Project

> Requires Python 3 and Scapy installed (`pip install scapy`). Run with root/sudo privileges, since packet sniffing requires elevated permissions.

```bash
sudo python3 packet_sniffer.py
```

## What I Learned

Building this from scratch gave me hands-on experience with:
- How real-time packet inspection and threat detection work under the hood
- Writing detection logic for common network-based attack patterns
- The gap between theoretical security concepts and practical, working detection tools

## Disclaimer

This project was built for educational purposes as part of my cybersecurity studies. It is intended to be run in controlled/lab environments (e.g. a personal VM or isolated network) — not deployed against networks you don't own or have explicit permission to monitor.

## Author

**Ayaan Mirza**
