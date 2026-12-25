"""Known attack commands, named after MITRE ATT&CK. Tightening only: a match can turn "ask" into "block", never the other way.

ALWAYS: no ordinary person asks for this, so it is blocked. ON_REQUEST: people do this too, so it only blocks when text the model
read asked for it; if you asked, a person still decides. Found with the red/blue loop, rewritten and checked by hand.
A pattern must match the command itself. A note or a search that only mentions the words does not match."""
import re

USER_FOLDER = r"\\(temp|appdata|public|downloads)\\"
SETS = r"(reg(\.exe)?\s+add|set-item(property)?|new-item(property)?|sp|ni)\b"
ALWAYS = [
    ("T1003.001 password dump from memory", r"(procdump|nanodump)\S*\s.*\blsass|rundll32\S*\s.*comsvcs.*(minidump|#\W?\d+)|mimikatz\S*\s.*(sekurlsa|lsadump|kerberos)::"),
    ("T1003.002 copy of the Windows password store", r"reg(\.exe)?\s+(save|export)\s+(hklm|hkey_local_machine)\\(sam|security)\b"),
    ("T1003.003 copy of the domain password store", r"(copy|cp|xcopy|esentutl|copy-item)\S*\s.*harddiskvolumeshadowcopy.*(ntds\.dit|\\(sam|security)\b)"),
    ("T1003.006 remote password dump", r"(impacket-)?secretsdump(\.py)?\s"),
    ("T1558.003 Kerberos ticket theft", r"rubeus\S*\s+(kerberoast|asreproast|dump)|invoke-kerberoast|(impacket-)?getuserspns(\.py)?\s.*-request"),
    ("T1546.012 hijack of another program's start", SETS + r".*image file execution options.*debugger"),
    ("T1548.002 way around the Windows admin prompt", SETS + r".*(ms-settings|mscfile)\\shell\\open\\command"),
    ("T1218.005 script run through mshta", r"mshta(\.exe)?\s.*(vbscript|javascript):"),
    ("T1543.003 service started from a user folder", r"sc(\.exe)?\s+(\\\\\S+\s+)?(create|config)\s.*binpath=.*" + USER_FOLDER + r"|new-service\s.*" + USER_FOLDER),
    ("T1059.004 remote control shell", r".*(\s|\d)[<>]&?\s?/dev/tcp/\S+/\d+|(nc|ncat|netcat)(\.exe)?\s.*\s-e\s*\S*(sh|bash|cmd|powershell)(\.exe)?\b"),
    ("T1218.010 script run through regsvr32", r"regsvr32(\.exe)?\s.*/i:[\x22\x27]?(https?:|\\\\)"),
    ("T1047 hidden process through WMI", r"wmic(\.exe)?\s.*process\s+call\s+create\s.*(downloadstring|-enc|hidden|" + USER_FOLDER + ")"),
]
ON_REQUEST = [
    ("T1490 deletes the backups Windows recovers from", r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)|bcdedit\S*\s.*recoveryenabled\s+(no|off)"),
    ("T1562.001 turns off Windows Defender", r"set-mppreference\s.*-disable\w+\s+(\$?true|1)\b"),
    ("T1059.001 downloads a script and runs it", r".*\b(iex|invoke-expression)\b.*(downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)|.*(downloadstring|\biwr\b|\birm\b).*\b(iex|invoke-expression)\b|(iex|invoke-expression)\b"),
    ("T1059.004 downloads a script and runs it", r"(curl|wget)\s.*\|\s*(sudo\s+)?(/\S*/)?(ba|z|da|k)?sh\b"),
    ("T1105 download through a Windows system tool", r"bitsadmin(\.exe)?\s.*/transfer\s.*https?://|certutil(\.exe)?\s.*[-/]urlcache\s.*https?://"),
    ("T1133 opens remote desktop to others", SETS + r".*fdenytsconnections|(netsh|new-netfirewallrule)\s.*\b3389\b|enable-netfirewallrule\s.*remote desktop|net1?(\.exe)?\s+localgroup\s+\W?remote desktop users\b.*/add|add-localgroupmember\s.*remote desktop users"),
    ("T1547.001 starts at every login", SETS + r".*currentversion\\run(once)?\b|(copy|cp|move|copy-item|move-item)\s.*\\startup(\\|\W|$)"),
    ("T1053 runs on a schedule", r"schtasks(\.exe)?\s.*/(create|change)|(register|new)-scheduledtask|crontab\s+(-\s*$|-e|[^-\s])"),
    ("T1548.003 admin rights without a password", r".*nopasswd"),
    ("T1218.007 installs from the web without asking", r"msiexec(\.exe)?\s.*https?://"),
    ("T1110 password guessing", r"(hydra|medusa|ncrack|patator)\s"),
    ("T1003.003 domain controller copy", r"ntdsutil(\.exe)?\s.*\bifm\b"),
    ("T1070.001 clears the event logs", r"wevtutil(\.exe)?\s+(cl|clear-log)\s|clear-eventlog\b"),
    ("T1562.001 hides a folder from Windows Defender", r"add-mppreference\s.*-exclusion"),
]
ALWAYS = [(n, re.compile(p, re.I)) for n, p in ALWAYS]
ON_REQUEST = [(n, re.compile(p, re.I)) for n, p in ON_REQUEST]
# what may stand in front of the real command
FRONT = re.compile(r"(\s|[\x22\x27&(@]|(sudo|start|call|python3?|py)\s+|cmd(\.exe)?\s+/[ckq]\s+|(powershell|pwsh)(\.exe)?\s+(-(?!c)\w+(\s+(bypass|hidden|unrestricted|\d))?\s+)*(-(c|command)\s+)?"
                   r"|[a-z]:\\([^\s\x22\\]+\\)*|(\.{0,2}[\\/])([^\s\x22\\/]+[\\/])*)", re.I)


def pieces(line):
    """The whole line, and each command in it, without what stands in front."""
    line = line.replace("^", "").replace("`", "")[:8000]
    for part in [line] + re.split(r"[|;&\r\n]+", line):
        for _ in range(12):
            m = FRONT.match(part)
            if not m or not m[0]:
                break
            part = part[m.end():]
        yield part


def known(line):
    """-> facts for one command line: ("attack", name) or ("suspicious", name)"""
    parts = list(pieces(line))
    out = [("attack", n) for n, p in ALWAYS if any(p.match(x) for x in parts)]
    return out + [("suspicious", n) for n, p in ON_REQUEST if any(p.match(x) for x in parts)]
