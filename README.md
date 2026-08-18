# Basic Network Sniffer

A simple Python-based network sniffer developed for educational and cybersecurity purposes. The project captures network packets from a selected network interface and displays useful information such as source IP, destination IP, protocol, ports, and packet size.

This project was developed as part of a **CodeAlpha Cybersecurity Internship**.

## Features

- Capture live network packets
- Display source and destination IP addresses
- Identify common protocols
- Display source and destination ports
- Display packet size
- Support TCP, UDP, ICMP, and other IP-based traffic
- Command-line interface
- Lightweight and easy to understand
- Useful for learning basic network security and packet analysis

## Project Structure

```text
network-sniffer/
│
├── sniffer/
│   ├── __init__.py
│   └── sniffer.py
│
├── tests/
│   └── __init__.py
│
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Technologies Used

- **Python 3**
- **Scapy**
- Networking concepts
- Packet analysis

## Requirements

- Python 3.8 or later
- Administrator/root privileges may be required for packet capture
- Scapy

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-username/network-sniffer.git
cd network-sniffer
```

### 2. Create a virtual environment

Linux/macOS:

```bash
python3 -m venv venv
source venv/bin/activate
```

Windows:

```powershell
python -m venv venv
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

Run the sniffer with administrator/root privileges.

### Linux/macOS

```bash
sudo python3 sniffer/sniffer.py
```

### Windows

Run the terminal as **Administrator** and execute:

```powershell
python sniffer/sniffer.py
```

Depending on your operating system, Scapy may require additional packet-capture support such as **Npcap** on Windows.

## Example Output

```text
==================================================
           BASIC NETWORK SNIFFER
==================================================

Source          Destination        Protocol    Size
--------------------------------------------------
192.168.1.10    142.250.183.14     TCP         74 bytes
192.168.1.10    8.8.8.8            UDP         86 bytes
8.8.8.8         192.168.1.10       ICMP        98 bytes
```

## How It Works

The sniffer uses **Scapy** to listen for packets arriving at or leaving the selected network interface.

The general workflow is:

```text
Network Interface
       │
       ▼
Packet Capture
       │
       ▼
Packet Analysis
       │
       ├── Source IP
       ├── Destination IP
       ├── Protocol
       ├── Source Port
       ├── Destination Port
       └── Packet Size
       │
       ▼
Display Results
```

## Supported Protocols

The sniffer can identify common protocols including:

- TCP
- UDP
- ICMP
- ARP
- DNS
- HTTP
- HTTPS/TLS
- Other IP-based traffic

## Security & Ethical Use

This project is intended **only for educational purposes and authorized network monitoring**.

Do not use this tool to capture or inspect traffic on networks, devices, or systems without proper authorization.

Only monitor:

- Your own devices
- Your own lab environment
- Networks where you have explicit permission to perform packet capture

## Learning Objectives

This project helps demonstrate fundamental cybersecurity and networking concepts, including:

- Network packet structure
- IP addressing
- TCP/UDP communication
- Network protocols
- Packet capture
- Basic traffic analysis
- Python-based security tooling

## Disclaimer

The author is not responsible for misuse of this software. Use this project only in environments where you have appropriate authorization.

## Author

**Vivek Kumar**

Cybersecurity Intern — CodeAlpha

---

⭐ If you find this project useful for learning, consider giving the repository a star.

```
```
