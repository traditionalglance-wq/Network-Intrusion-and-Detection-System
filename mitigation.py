
from ipaddress import ip_address


def mitigate_threat(alert_data):

    if not alert_data or not alert_data.get("is_malicious"):
        return False

    source_ip = alert_data.get("source_ip")
    attack_type = alert_data.get("attack_type")

    if not source_ip:
        return False

    try:
        ip_address(source_ip)

        log_entry = (
            f"[ALERT] Attack: {attack_type} | "
            f"Source IP: {source_ip}\n"
        )

        with open("security_alerts.log", "a") as log_file:
            log_file.write(log_entry)

        print("[!] Security Alert Recorded")
        print(f"Attack Type: {attack_type}")
        print(f"Source IP: {source_ip}")

        return True

    except ValueError:
        print("Invalid IP address")
        return False

    except OSError as error:
        print(f"Logging error: {error}")
        return False
