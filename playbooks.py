PLAYBOOKS = [
    {
        "id": "PB-001",
        "name": "Block Malicious IP (Windows Firewall)",
        "trigger": "Brute Force (4625) / C2 Network (Sysmon 3)",
        "command_template": 'netsh advfirewall firewall add rule name="SOC_Block_{ip}" dir=in action=block remoteip={ip}',
        "rollback_template": 'netsh advfirewall firewall delete rule name="SOC_Block_{ip}"',
        "safety_note": "Requires explicit analyst approval. Never block localhost or gateway IPs.",
    },
    {
        "id": "PB-002",
        "name": "Disable Compromised Local Test Account",
        "trigger": "New Local User (4720) / Admin Group Add (4732)",
        "command_template": 'Disable-LocalUser -Name "{username}"',
        "rollback_template": 'Enable-LocalUser -Name "{username}"',
        "safety_note": "Requires explicit analyst approval. Only run on isolated lab test accounts.",
    },
    {
        "id": "PB-003",
        "name": "Verify Windows Defender Remediation",
        "trigger": "Defender Malware Alert (1116/1117)",
        "command_template": "Get-MpThreatDetection | Select-Object -First 5 ThreatID, InitialDetectionTime, ActionSuccess",
        "rollback_template": "N/A (Read-only verification command)",
        "safety_note": "Safe read-only PowerShell verification.",
    },
]