"""Write a synthetic datasets/raw_event_logs.csv for demos and tests.

The lines are filled-in templates, not real traffic. Replace the file with real
labelled logs before drawing conclusions about detection quality.

Usage: python -m ml.generate_dataset
"""

import csv
import random

from . import config

ROWS_PER_TEMPLATE = 25

TEMPLATES = {
    "Benign": [
        "Accepted password for {user} from {ip} port {port} ssh2",
        "Accepted publickey for {user} from {ip} port {port} ssh2",
        "User {user} logged in successfully from {ip}",
        "User {user} logged out, session closed after {n} minutes",
        "session opened for user {user} by (uid=0)",
        "session closed for user {user}",
        "GET /index.html HTTP/1.1 200 {n} from {ip}",
        "GET /static/style.css HTTP/1.1 200 {n} from {ip}",
        "POST /api/orders HTTP/1.1 201 created successfully for {user}",
        "GET /health HTTP/1.1 200 OK response time {n} ms",
        "Scheduled backup of {host} completed successfully in {n} seconds",
        "Backup job started on {host} by scheduled task",
        "Service nginx started successfully on {host}",
        "Service {svc} restarted by scheduled maintenance on {host}",
        "Software update installed successfully on {host}, version {n}",
        "Antivirus definitions updated successfully on {host}",
        "Antivirus scan completed on {host}, no threats found",
        "DHCP lease renewed for {ip} on {host}",
        "DNS query for intranet.example.com from {ip} resolved in {n} ms",
        "Certificate for {host} renewed successfully, valid for {n} days",
        "User {user} changed password successfully",
        "Password reset completed for {user} through self service portal",
        "Email delivered to {user} from newsletter, status sent",
        "File report_{n}.pdf opened by {user} on {host}",
        "Print job {n} completed for {user}",
        "VPN session established for {user} from {ip} during business hours",
        "CPU usage normal at {pct} percent on {host}",
        "Disk check completed on {host}, status healthy",
        "Firewall allowed outbound connection from {ip} port 443",
        "GET /products/{n} HTTP/1.1 200 from {ip}",
        "GET /dashboard/ HTTP/1.1 200 from {ip}",
        "GET /login/ HTTP/1.1 200 from {ip}",
        "POST /login/ HTTP/1.1 302 from {ip}",
        "GET /about/ HTTP/1.1 200 from {ip}",
        "GET /admin/ HTTP/1.1 302 from {ip}",
        "GET /admin/login/ HTTP/1.1 200 from {ip}",
        "GET /favicon.ico HTTP/1.1 404 from {ip}",
        "GET /robots.txt HTTP/1.1 200 from {ip}",
        "NTP time synchronized on {host} with server {ip}",
    ],
    "Anomaly": [
        "Login for {user} from new country at unusual hour, source {ip}",
        "User {user} logged in from two different locations within {n} minutes",
        "Unusual login time for {user} on {host}, outside business hours",
        "VPN session for {user} from unknown device {ip}, first time seen",
        "User {user} accessed {n} files in one minute, above normal baseline",
        "Unusual volume of file downloads by {user} on {host}",
        "Outbound traffic from {host} is {pct} percent above baseline",
        "Unexpected traffic spike on {host}, {n} connections per second",
        "Unusual outbound connection from {host} to {ip} on uncommon port {port}",
        "CPU usage unusually high at {pct} percent on {host} outside business hours",
        "Memory usage on {host} deviates from normal baseline by {pct} percent",
        "Unexpected restart of service {svc} on {host}",
        "Unknown process running on {host} with unusual memory usage",
        "New unknown device {ip} connected to network segment {n}",
        "Unexpected configuration change on {host} by {user}",
        "New scheduled task created on {host} at unusual hour by {user}",
        "User {user} added to admin group outside change window",
        "DNS queries from {ip} above normal baseline, {n} per minute",
        "Unusual number of 404 responses for {ip}, {n} in one minute",
        "API usage by {user} deviates from baseline, {n} requests per minute",
        "Account {user} inactive for {n} days suddenly logged in from {ip}",
        "Unusual database query volume from {user} on {host}",
        "Large email attachment sent by {user} to unknown external address",
        "Service account {svc} logged in interactively, unusual behaviour",
        "Clock drift of {n} seconds detected on {host}, unexpected deviation",
        "USB storage device connected to {host} for the first time by {user}",
        "Unusual user agent seen from {ip} on {host}",
        "Backup size for {host} deviates {pct} percent from normal",
        "Rare parent process started shell on {host}, unusual behaviour",
        "GET /unlisted-page HTTP/1.1 404 from {ip}",
        "HEAD /old/unlisted-page HTTP/1.1 404 from {ip}",
        "POST /unlisted-page HTTP/1.1 405 from {ip}",
        "OPTIONS / HTTP/1.1 405 unusual method from {ip}",
        "GET /unlisted-page?id={n} HTTP/1.1 400 from {ip}",
        "Unexpected increase in failed logins for {user}, {n} above baseline",
    ],
    "Attack": [
        "Failed password for root from {ip} port {port} ssh2, attempt {n}",
        "Failed password for invalid user {user} from {ip} port {port} ssh2",
        "Brute force attack detected, {n} failed password attempts from {ip}",
        "Multiple failed login attempts for admin from {ip}, account locked",
        "SQL injection attempt blocked from {ip}: ' OR 1=1 -- in login form",
        "SQL injection detected: UNION SELECT password FROM users, source {ip}",
        "GET /search?q=<script>alert({n})</script> XSS attempt from {ip}",
        "XSS attack payload <script> blocked in comment form from {ip}",
        "GET /../../etc/passwd directory traversal attempt from {ip}",
        "Directory traversal attack detected on {host}, path ../../etc/shadow",
        "Ransomware activity detected on {host}, {n} files encrypted",
        "Malware detected on {host}, trojan payload quarantined",
        "Trojan malware beacon to command and control server {ip} from {host}",
        "Command and control traffic detected from {host} to {ip}",
        "DDoS attack detected on {host}, SYN flood from {ip}",
        "SYN flood detected, {n} packets per second from {ip}",
        "Port scan detected from {ip}, {n} ports probed on {host}",
        "Nmap port scan detected from {ip} against {host}",
        "Privilege escalation exploit detected on {host} by {user}",
        "Exploit attempt CVE-2021-44228 jndi ldap payload from {ip}",
        "Remote code execution exploit attempt blocked on {host} from {ip}",
        "Reverse shell payload detected on {host} connecting to {ip} port {port}",
        "Unauthorized access attempt blocked for {user} from {ip}",
        "Unauthorized login attempt detected on {host} from {ip}",
        "Phishing email with malicious attachment detected for {user}",
        "Malicious powershell encoded payload executed on {host}",
        "Credential dumping with mimikatz detected on {host}",
        "Data exfiltration detected from {host} to malicious address {ip}",
        "Web shell upload attempt detected on {host}, malicious file blocked",
        "GET /search?q=<script>alert({n})</script> HTTP/1.1 404 from {ip}",
        "GET /?id={n} UNION SELECT password FROM users HTTP/1.1 200 from {ip}",
        "GET /.env HTTP/1.1 404 from {ip}",
        "GET /../../etc/passwd HTTP/1.1 404 from {ip}",
        "GET /api/.env HTTP/1.1 403 from {ip}",
        "GET /wp-login.php HTTP/1.1 404 from {ip}",
        "GET /.git/config HTTP/1.1 404 from {ip}",
        "GET /phpmyadmin/index.php HTTP/1.1 404 from {ip}",
        "GET /cgi-bin/../../../../bin/sh HTTP/1.1 400 from {ip}",
        "Command injection payload ; cat /etc/passwd blocked from {ip}",
    ],
}

USERS = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi")
HOSTS = ("web-01", "web-02", "db-01", "mail-01", "file-01", "hr-laptop", "dc-01")
SERVICES = ("nginx", "mysqld", "sshd", "backup", "postfix")


def fill(template, rng):
    values = {
        "user": rng.choice(USERS),
        "host": rng.choice(HOSTS),
        "svc": rng.choice(SERVICES),
        # Documentation ranges (RFC 5737), so no line points at a real machine.
        "ip": f"{rng.choice(('192.0.2', '198.51.100', '203.0.113'))}.{rng.randint(1, 254)}",
        "port": rng.randint(1024, 65535),
        "n": rng.randint(2, 990),
    }
    return template.format(**values, pct=values["n"] % 97 + 2)


def run(path=config.RAW_LOGS_CSV):
    rng = random.Random(config.SEED)
    rows = [
        (fill(template, rng), label, f"{label.lower()}-{number:02}")
        for label, templates in TEMPLATES.items()
        for number, template in enumerate(templates, start=1)
        for _ in range(ROWS_PER_TEMPLATE)
    ]
    rng.shuffle(rows)
    path.parent.mkdir(exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(("log_content", "threat_label", "template_id"))
        writer.writerows(rows)
    return len(rows)


if __name__ == "__main__":
    print(f"Wrote {run()} synthetic rows to {config.RAW_LOGS_CSV}")
