
def check_signatures(packet_data):

    if not packet_data:
        return None

    src_ip = packet_data.get("src_ip")
    flags = packet_data.get("flags", "")
    protocol = packet_data.get("protocol")

    if protocol != "TCP":
        return None

    if flags == "":
        return {
            "is_malicious": True,
            "attack_type": "Null Scan Detected",
            "source_ip": src_ip
        }

    if all(flag in flags for flag in ["F", "P", "U"]):
        return {
            "is_malicious": True,
            "attack_type": "X-Mas Scan Detected",
            "source_ip": src_ip
        }

    return None


if __name__ == "__main__":

    normal_packet = {
        "src_ip": "10.0.0.5",
        "protocol": "TCP",
        "flags": "S"
    }

    print(check_signatures(normal_packet))
