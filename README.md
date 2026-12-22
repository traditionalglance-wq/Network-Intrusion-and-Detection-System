# Network Intrusion Detection System (IDS)

## About the Project
A Python-based Network Intrusion Detection System designed to monitor network traffic, identify suspicious activities, and record security alerts.

## Features
- Real-time IP packet monitoring using Scapy.
- TCP and UDP packet analysis.
- Signature-based intrusion detection.
- Anomaly-based traffic monitoring.
- Security alert logging.
- Modular Python architecture.

## Technologies Used
- Python
- Scapy
- TCP/IP
- Network Security

## Project Structure
- `sniffer.py`: Captures and processes network packets.
- `signature_engine.py`: Detects known suspicious patterns.
- `anomaly_engine.py`: Monitors unusual traffic behavior.
- `mitigation.py`: Records security alerts.
- `main.py`: Integrates all modules.

## Installation

Install Python and the required dependency:

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
python main.py
```

Packet capture may require administrator/root privileges and a supported packet capture driver.
