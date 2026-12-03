import re
from collections import defaultdict
from pathlib import Path

LOG_FILE = Path(__file__).with_name("sample_auth.log")
THRESHOLD = 3


def analyze_logs():
    failed_attempts = defaultdict(int)
    alerts = []

    pattern = re.compile(
        r"(Failed|Accepted) (password|publickey) "
        r"for (\S+) from (\S+)"
    )

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            match = pattern.search(line)

            if not match:
                continue

            status, method, username, ip = match.groups()

            if status == "Failed":
                failed_attempts[ip] += 1

                if failed_attempts[ip] == THRESHOLD:
                    alerts.append(
                        f"MEDIUM: Repeated failed logins from {ip}"
                    )

            elif status == "Accepted":
                if failed_attempts[ip] >= THRESHOLD:
                    alerts.append(
                        f"HIGH: Successful login after repeated "
                        f"failures from {ip} (user: {username})"
                    )

                failed_attempts[ip] = 0

    return alerts


def main():
    alerts = analyze_logs()

    print("SSH SECURITY MONITORING REPORT")
    print("=" * 50)

    if alerts:
        for alert in alerts:
            print(alert)
    else:
        print("No suspicious activity detected by configured rules.")

    print("=" * 50)
    print(f"Total alerts: {len(alerts)}")


if __name__ == "__main__":
    main()
