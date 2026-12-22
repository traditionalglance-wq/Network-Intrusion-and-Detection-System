
from scapy.all import sniff, IP, TCP, UDP


def process_packet(packet):

    if IP not in packet:
        return

    packet_data = {
        "src_ip": packet[IP].src,
        "dst_ip": packet[IP].dst,
        "protocol": "OTHER",
        "flags": "",
        "dport": None
    }

    if TCP in packet:
        packet_data["protocol"] = "TCP"
        packet_data["flags"] = str(packet[TCP].flags)
        packet_data["dport"] = packet[TCP].dport

    elif UDP in packet:
        packet_data["protocol"] = "UDP"
        packet_data["dport"] = packet[UDP].dport

    return packet_data


def start_sniffer(callback):

    print("[*] Network Sniffer Started")

    sniff(
        filter="ip",
        prn=lambda packet: callback(process_packet(packet))
        if IP in packet else None,
        store=False
    )


if __name__ == "__main__":
    start_sniffer(print)
