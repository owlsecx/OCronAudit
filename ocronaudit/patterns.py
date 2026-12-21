from __future__ import annotations

import re

P_PIPE_SHELL = re.compile(
    r"\b(curl|wget|fetch|lwp-download|aria2c|busybox\s+wget|python[\d.]*\s+-c\s+.{0,80}urlopen)\b[^|;&]*"
    r"\|\s*(sudo\s+)?(/usr)?(/bin/)?(ba|da|z|k|a)?sh\b|"
    r"\b(ba|da|z)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b|"
    r"\b(curl|wget)\b[^|;&]*\|\s*(python[\d.]*|perl|ruby|php)\b|"
    r"\bsource\s+<\(\s*(curl|wget)\b|<\(\s*(curl|wget)[^)]*\)", re.I)
P_DOWNLOAD = re.compile(r"\b(curl|wget|tftp|scp|rsync|aria2c|ftp)\b[^;&|]*(\s-o\s?|\s-O\s?|>\s*|--output)", re.I)
P_DL_URL = re.compile(r"\b(curl|wget)\b[^;|&]*\bhttps?://", re.I)
P_RAW_IP_URL = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?/", re.I)
P_PASTE_SITES = re.compile(r"(pastebin\.com|paste\.ee|transfer\.sh|raw\.githubusercontent\.com|"
                           r"gist\.githubusercontent|ngrok\.io|ngrok-free\.app|termbin\.com|hastebin|"
                           r"0x0\.st|file\.io|temp\.sh|bit\.ly|tinyurl)", re.I)
P_B64 = re.compile(r"(base64\s+(-d|--decode|-D)\b|\bb64decode\b|\batob\(|frombase64string|"
                   r"openssl\s+(enc\s+)?-?(base64|a)\s+-d|\bxxd\s+-r|\bprintf\s+['\"]?(\\x[0-9a-f]{2}){6,}|"
                   r"echo\s+-e\s+['\"]?(\\x[0-9a-f]{2}){6,}|\bgzip\s+-d[c]?\b.*\|\s*(ba)?sh|"
                   r"\bzcat\b.*\|\s*(ba)?sh|rev\s*\|\s*(ba)?sh|\btr\s+['\"]?A-Za-z['\"]?\s+['\"]?N-ZA-Mn-za-m)", re.I)
P_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
P_REVSHELL = re.compile(
    r"(/dev/(tcp|udp)/[\w.\-]+/\d+|"
    r"\b(nc|ncat|netcat|nc\.traditional|nc\.openbsd)\b[^;|&]*\s-[a-z]*[ec]\s|"
    r"\b(nc|ncat|netcat)\b[^;|&]*\|\s*(/bin/)?(ba)?sh\b|"
    r"\bsocat\b[^;|&]*\b(exec|system):|"
    r"\bsocat\b[^;|&]*tcp[46]?(-connect|-listen)?:|"
    r"\bmkfifo\b[^;]*;?.*\b(nc|ncat|telnet|openssl)\b|"
    r"\b(ba)?sh\s+-i\s*[>&]+|"
    r"\bsocket\.socket\(.*connect|\bpty\.spawn\(|"
    r"\bfsockopen\(|\bTCPSocket\.(new|open)|use\s+Socket;.*connect|"
    r"\bopenssl\s+s_client\b[^;|]*\|\s*(/bin/)?(ba)?sh|"
    r"\btelnet\s+\S+\s+\d+\s*\|\s*(/bin/)?(ba)?sh|"
    r"\bawk\b.*\/inet\/tcp\/|"
    r"\bphp\s+-r\s.*(exec|system|shell_exec)\()", re.I)
P_TMP_EXEC = re.compile(r"(^|[\s;|&(=\"'`])(/tmp|/var/tmp|/dev/shm|/run/shm|/run/user/\d+|/var/crash|/dev/mqueue)/", re.I)
P_TMP_RUN = re.compile(r"(^|[;&|]\s*|\b(sh|bash|dash|exec|nohup|setsid|python[\d.]*|perl|chmod\s+\+?[0-7x]+)\s+)"
                       r"[\"']?(/tmp|/var/tmp|/dev/shm|/run/shm)/[^\s;|&]+", re.I)
P_HIDDEN = re.compile(r"(^|[\s;|&(=\"'`])(/[^\s;|&]*)?/\.(?!\.?/)[A-Za-z0-9_\-][^\s;|&/]*")
P_INLINE_INTERP = re.compile(r"\b(python[\d.]*|perl|ruby|php|node|lua)\s+(-[A-Za-z]*\s+)*-(c|e|r|E)\s", re.I)
P_NETTOOLS = re.compile(r"\b(nc|ncat|netcat|socat|ssh\s+.*-[A-Za-z]*R\s|ngrok|chisel|frpc|gost|iodine|"
                        r"dnscat2?|plink|autossh|proxychains|rathole|ligolo)\b", re.I)
P_MINER = re.compile(r"\b(xmrig|xmr-stak|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|t-rex|"
                     r"kdevtmpfsi|kinsing|stratum\+(tcp|ssl)|donate-level|--cpu-priority|cryptonight|"
                     r"randomx|pool\.(minexmr|supportxmr|hashvault)|nanopool|moneroocean)\b", re.I)
P_ANTIFORENSIC = re.compile(r"(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|"
                            r"export\s+HISTFILESIZE=0|rm\s+-[rf]+\s+/var/log|>\s*/var/log/(wtmp|btmp|lastlog|auth\.log|secure|messages|syslog)|"
                            r"\bshred\b|\bwipe\b|journalctl\s+--vacuum|\btouch\s+-[a-z]*[rdt]\b|"
                            r"chattr\s+\+[ia]|\bsetenforce\s+0|systemctl\s+(stop|disable)\s+(auditd|rsyslog|syslog|apparmor|firewalld|ufw)|"
                            r"iptables\s+-F|\bufw\s+disable)", re.I)
P_PRIVMOD = re.compile(r"(chmod\s+[0-7]*[4-7][0-7]{3}\b|chmod\s+[ugoa]*\+s\b|chmod\s+u\+s|"
                       r"\buseradd\b|\badduser\b|\busermod\s+-[a-zA-Z]*G\s*(sudo|wheel|root)|"
                       r">>?\s*/etc/(passwd|shadow|sudoers)|/etc/sudoers\.d/|NOPASSWD|"
                       r"authorized_keys|\bpasswd\s+--stdin|chpasswd)", re.I)
P_DETACH = re.compile(r"(nohup\s|setsid\s|disown\b|&\s*$|>\s*/dev/null\s+2>&1\s*&)", re.I)
P_LDHOOK = re.compile(r"\b(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT)\s*=", re.I)
P_ALIAS_HIJACK = re.compile(r"\balias\s+(sudo|su|ssh|scp|passwd|ls|cd|cat|ps|netstat|ss|top|kill|which|login|gpg)\s*=", re.I)
P_TRAP_HOOK = re.compile(r"(\btrap\s+.+\s(DEBUG|EXIT|ERR|RETURN)\b|PROMPT_COMMAND\s*=)", re.I)
P_FUNC_OVERRIDE = re.compile(r"^\s*(function\s+)?(sudo|su|ssh|passwd|ls|ps)\s*\(\s*\)", re.I)
P_EVAL_VAR = re.compile(r"\beval\s+[\"']?\$|\beval\s+\"?\$\(", re.I)
P_NONSTD_PORT = re.compile(r"(?:/dev/tcp/[\w.\-]+/|:)(4444|1337|31337|5555|6666|6667|9001|1234|4242|8888|12345|54321)\b")

KNOWN_NAMES = [
    "cron", "crond", "anacron", "atd", "sshd", "ssh", "systemd", "systemd-journald", "systemd-logind",
    "systemd-resolved", "systemd-networkd", "systemd-udevd", "systemd-timesyncd", "dbus", "dbus-daemon",
    "rsyslog", "rsyslogd", "syslog", "auditd", "networkmanager", "polkit", "polkitd", "udisks2", "cups",
    "logrotate", "apt-daily", "apt-daily-upgrade", "man-db", "fstrim", "e2scrub", "motd-news",
    "snapd", "accounts-daemon", "avahi-daemon", "bluetooth", "kworker", "kthreadd", "ksoftirqd",
    "kswapd", "irqbalance", "chrony", "chronyd", "ntp", "ntpd", "getty", "agetty", "apache2", "httpd",
    "nginx", "mysqld", "postgres", "containerd", "dockerd", "docker", "multipathd", "packagekit",
    "unattended-upgrades", "updatedb", "mlocate", "plocate", "sysstat", "popularity-contest",
]

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 9
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def masquerade_reason(name: str) -> str:
    """Return a reason string if a unit/script/binary name looks like masquerading."""
    if not name:
        return ""
    base = re.sub(r"\.(service|timer|sh|py|pl|conf)$", "", name.lower())
    if re.search(r"[^\x20-\x7e]", name):
        return "contains non-ASCII / homoglyph characters"
    if name != name.strip() or "  " in name or name.endswith(" "):
        return "contains leading/trailing or double spaces"
    if base in ("[", "[[", "test"):
        return ""
    if re.fullmatch(r"\[?k(worker|thread|softirq|swapd)[^\]]*\]?", base) or re.fullmatch(r"\[[a-z][\w/:.-]*\]", base):
        return "mimics a kernel thread name"
    if base in KNOWN_NAMES:
        return ""
    for k in KNOWN_NAMES:
        if len(k) >= 4 and _levenshtein(base, k) == 1:
            return f"one character away from legitimate '{k}'"
    if re.fullmatch(r"(systemd|dbus|kworker|udev|polkit|snapd|cron)[-_.]?(helper|update|updater|sync|"
                    r"agent|service|daemon|worker|check|core|ctl|mgr|monitor)\d*", base):
        return "generic helper name borrowing a core system prefix"
    return ""
