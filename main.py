
from sniffer import start_sniffer
from signature_engine import check_signatures
from anomaly_engine import check_anomalies
from mitigation import mitigate_threat


def analyze_packet(packet_data):

    if not packet_data:
        return

    print("\n[Captured]", packet_data)

    signature_alert = check_signatures(packet_data)

    anomaly_alert = check_anomalies(packet_data)

    alert = signature_alert or anomaly_alert

    if alert and alert.get("is_malicious"):

        print("\n[!] Suspicious Activity Detected")

        mitigate_threat(alert)


if __name__ == "__main__":

    print("Network Intrusion Detection System")
    print("----------------------------------")

    try:
        start_sniffer(analyze_packet)

    except KeyboardInterrupt:
        print("\n[*] Monitoring Stopped")
