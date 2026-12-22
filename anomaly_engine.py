
import time

connection_tracker = {}

def check_anomalies(packet_data):

    if not packet_data:
        return None

    src_ip = packet_data.get("src_ip")

    if not src_ip:
        return None

    current_time = time.time()

    if src_ip not in connection_tracker:
        connection_tracker[src_ip] = []

    connection_tracker[src_ip].append(current_time)

    window_duration = 2.0

    connection_tracker[src_ip] = [
        t for t in connection_tracker[src_ip]
        if current_time - t <= window_duration
    ]

    packet_count = len(connection_tracker[src_ip])
    packets_per_sec = packet_count / window_duration

    if packets_per_sec > 80:

        return {
            "is_malicious": True,
            "attack_type": "Unusual Traffic Volume",
            "source_ip": src_ip
        }

    return None
