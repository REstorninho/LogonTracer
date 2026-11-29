#!/usr/bin/env python3
"""
Rule-based detections for LogonTracer.

Every detection works on one event at a time: ``DetectionEngine.process``
receives the EventID, the event time and a flat ``{field_name: value}`` dict
built from <EventData>. This keeps the logic independent of the log source
(EVTX/XML or Elasticsearch/winlogbeat) and unit-testable without Neo4j.

Results are kept as:
  * ``user_flags``: {"user@": {label: first_seen_str}}
  * ``host_flags``: {"ip_or_host": {label: first_seen_str}}

Window-based detections (Kerberoasting, password spraying, brute force,
explicit credentials) assume events arrive roughly in chronological order,
which is how EVTX files and the ES scan are read. Out-of-order input can only
make them miss a burst, never invent one.
"""

import re
import bisect
from collections import defaultdict

# --- Reference values ---------------------------------------------------------

# Extended rights used by DRSUAPI replication (DCSync).
# https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes
DCSYNC_GUIDS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
    "89e95b76-444d-4c62-991a-0facbeda640c",  # DS-Replication-Get-Changes-In-Filtered-Set
)
# Control Access right
DCSYNC_ACCESS_MASK = 0x100

# SPN prefix registered by a rogue DC (DCShadow): DRS RPC interface GUID / Global Catalog
DCSHADOW_SPN_MARKERS = ("e3514235-4b06-11d1-ab04-00c04fc2dcd2", "gc/")
DCSHADOW_OBJECT_CLASSES = ("ntdsdsa", "server")

# Ticket encryption types considered weak (RC4)
WEAK_KERBEROS_ETYPES = ("0x17", "0x18", "23", "24")

# 4625 Status/SubStatus and 4771 Status (Failure Code) values that mean "wrong password"
# or "unknown user" (spraying/brute force), not lockouts or disabled accounts.
BAD_CREDENTIAL_CODES = ("0xc000006a", "0xc0000064", "0x18", "0x6")
# Subset meaning "the account does not exist": many distinct ones from one source = enumeration
UNKNOWN_USER_CODES = ("0xc0000064", "0x6")

# Privileged groups (T1098.007): well-known RIDs of the domain and builtin SIDs, plus groups
# whose RID is not fixed (matched by name). https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers
PRIVILEGED_DOMAIN_RIDS = ("512", "518", "519", "526", "527")  # Domain/Schema/Enterprise Admins, (Enterprise) Key Admins
PRIVILEGED_BUILTIN_SIDS = ("s-1-5-32-544", "s-1-5-32-548", "s-1-5-32-549", "s-1-5-32-550", "s-1-5-32-551")
PRIVILEGED_GROUP_NAMES = ("dnsadmins", "domain admins", "enterprise admins", "schema admins", "administrators",
                          "account operators", "server operators", "backup operators", "print operators")

# 4738 OldUacValue/NewUacValue carry SAM USER_ACCOUNT codes (MS-SAMR 2.2.1.12), not the AD
# userAccountControl bits. https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/b10cfda1-f24f-441b-8f43-80cb93e786ec
SAM_UAC_FLAGS = {
    0x00010000: "DontReqPreauth",           # T1558.004 - makes the account AS-REP roastable
    0x00000004: "PasswdNotReqd",            # T1098
    0x00002000: "UnconstrainedDelegation",  # T1134 / T1558
    0x00040000: "TrustedToAuthDelegation",  # T1134 - protocol transition (S4U2Self)
    0x00008000: "DESOnly",                  # weak Kerberos keys
}

# 5136 attributes whose modification is a known persistence / privilege path
SENSITIVE_LDAP_ATTRIBUTES = {
    "msds-keycredentiallink": "ShadowCredentials",
    "msds-allowedtoactonbehalfofotheridentity": "RBCD",
    "msds-allowedtodelegateto": "ConstrainedDelegation",
    "serviceprincipalname": "SPNChange",
    "gpcfilesyspath": "GPOChange",
    "scriptpath": "LogonScript",
    "sidhistory": "SIDHistory",
}
ADMINSDHOLDER_MARKER = "cn=adminsdholder,cn=system"

# Service image paths that are typical of remote execution tools
SUSPICIOUS_SERVICE_PATTERN = re.compile(
    r"(%comspec%|cmd(\.exe)?\s*/[ckr]|powershell|pwsh|\\\\127\.0\.0\.1\\|\\admin\$\\|"
    r"\\c\$\\|rundll32|regsvr32|mshta|-enc(odedcommand)?\s)",
    re.IGNORECASE,
)

DEFAULT_CONFIG = {
    # Accounts allowed to replicate besides DC machine accounts (regex, case-insensitive),
    # e.g. Entra Connect "MSOL_*" sync accounts.
    "dcsync_allowlist": r"\A(msol_[0-9a-f]+|aad_[0-9a-f]+|sync_.*)\Z",
    "kerberoast_threshold": 3,      # distinct RC4 service tickets per account ...
    "kerberoast_window": 300,       # ... within N seconds
    "spray_threshold": 10,          # distinct target accounts per source ...
    "spray_window": 600,            # ... within N seconds
    "bruteforce_threshold": 20,     # failures for one account ...
    "bruteforce_window": 600,       # ... within N seconds
    "explicit_creds_threshold": 3,  # distinct remote targets with 4648 ...
    "explicit_creds_window": 3600,  # ... within N seconds
    "reset_after_create_grace": 300,  # 4724 right after 4720 is the normal account creation flow
    "user_enum_threshold": 10,      # distinct unknown accounts (0x6 / 0xc0000064) per source ...
    "user_enum_window": 600,        # ... within N seconds
    # RC4 TGTs (4768 0x17/0x18) for user accounts: overpass-the-hash (T1550.002). Off by default:
    # domains that still allow RC4 produce many legitimate ones.
    "rc4_tgt": False,
}

# Labels that lower the PageRank damping factor (more suspicious = rank higher)
HIGH_SEVERITY_LABELS = (
    "DCSync", "DCShadow", "Kerberoasting", "ASREPRoast", "PassTheHash",
    "PasswordSpray", "BruteForce", "ShadowCredentials", "RBCD",
    "ConstrainedDelegation", "AdminSDHolder", "SIDHistory", "SuspiciousService",
    "PrivilegedGroupAdd", "LogCleared", "AuditPolicyChange", "DontReqPreauth",
    "UnconstrainedDelegation", "TrustedToAuthDelegation",
)


def _lower(value):
    return str(value).strip().lower() if value is not None else ""


def _parse_int(value):
    """Parse '0x100', '256' or '%%7688'-free numeric strings. Returns None on failure."""
    text = _lower(value)
    if not text:
        return None
    try:
        return int(text, 16) if text.startswith("0x") else int(text)
    except ValueError:
        return None


class _TimeWindow:
    """
    Time-ordered events of one key (user or source) for sliding-window rules.

    Events are kept sorted by timestamp, so the result does not depend on the order in which
    they arrive. The previous deque assumed chronological input: an older event arriving after
    newer ones (several EVTX files out of order, --add with an older log) was compared against
    the wrong window, which caused false positives and missed expiry.
    """
    __slots__ = ("times", "items", "newest")

    def __init__(self):
        self.times = []
        self.items = []
        self.newest = None

    def add(self, ts, item, window):
        """Insert an event; returns True when it is older than the newest event by more than `window`."""
        late = self.newest is not None and ts < self.newest - window
        pos = bisect.bisect_right(self.times, ts)
        self.times.insert(pos, ts)
        self.items.insert(pos, item)
        if self.newest is None or ts > self.newest:
            self.newest = ts
        # Keep two windows of history so late events still find their neighbours; older entries
        # can no longer be in the same window as any future in-order event.
        cut = bisect.bisect_left(self.times, self.newest - 2 * window)
        if cut:
            del self.times[:cut]
            del self.items[:cut]
        return late

    def _count(self, lo, hi, distinct):
        i = bisect.bisect_left(self.times, lo)
        j = bisect.bisect_right(self.times, hi)
        if distinct:
            return len(set(self.items[i:j]))
        return j - i

    def peak(self, ts, window, distinct=True):
        """
        Highest number of (distinct) items in any window [t - window, t] that contains `ts`,
        where t is `ts` or a later event within `window`. For chronological input this is exactly
        the window ending at `ts` (same result as the previous deque).
        """
        best = self._count(ts - window, ts, distinct)
        start = bisect.bisect_right(self.times, ts)
        end = bisect.bisect_right(self.times, ts + window)
        for k in range(start, end):
            best = max(best, self._count(self.times[k] - window, self.times[k], distinct))
        return best


class DetectionEngine:
    def __init__(self, normalize_user, config=None, logger=None):
        """
        normalize_user: callable(raw_name) -> "user@" | "-" (same rules as the graph,
                        so flags match Username nodes).
        """
        self.normalize_user = normalize_user
        self.logger = logger
        self.config = dict(DEFAULT_CONFIG)
        if config:
            self.config.update({k: v for k, v in config.items() if v is not None})
        self._dcsync_allow = re.compile(self.config["dcsync_allowlist"], re.IGNORECASE)

        self.user_flags = defaultdict(dict)
        self.host_flags = defaultdict(dict)

        # sliding-window state
        self._kerb = defaultdict(_TimeWindow)      # user -> (ts, service)
        self._spray = defaultdict(_TimeWindow)     # source -> (ts, user)
        self._brute = defaultdict(_TimeWindow)     # user -> (ts, ts)
        self._explicit = defaultdict(_TimeWindow)  # user -> (ts, target)
        self._enum = defaultdict(_TimeWindow)      # source -> (ts, unknown user)
        self._created = {}                         # user -> creation timestamp (4720)
        # events that arrived older than the newest one already seen in their window
        # (several files out of order, --add with an older log); counted and reported by the caller
        self.late_events = 0

    # -- state helpers ---------------------------------------------------------

    def _flag_user(self, user, label, when):
        if user and user != "-" and label not in self.user_flags[user]:
            self.user_flags[user][label] = when

    def _flag_host(self, host, label, when):
        if host and host not in ("-", "::1", "127.0.0.1") and label not in self.host_flags[host]:
            self.host_flags[host][label] = when

    def _window_push(self, win, ts, item, window, distinct=True):
        if win.add(ts, item, window):
            self.late_events += 1
        return win.peak(ts, window, distinct)

    @staticmethod
    def _source(fields):
        ip = _lower(fields.get("IpAddress")).replace("::ffff:", "")
        if ip and ip != "-":
            return ip
        ws = _lower(fields.get("WorkstationName") or fields.get("Workstation")).replace("\\", "")
        return ws or "-"

    # -- state persistence (for --add) ----------------------------------------

    def export_state(self):
        return {"user_flags": dict(self.user_flags), "host_flags": dict(self.host_flags)}

    def import_state(self, state):
        if not state:
            return
        for user, labels in state.get("user_flags", {}).items():
            self.user_flags[user].update(labels)
        for host, labels in state.get("host_flags", {}).items():
            self.host_flags[host].update(labels)

    # -- output helpers --------------------------------------------------------

    def user_status(self, user):
        return "".join("{0}({1}) ".format(label, when) for label, when in self.user_flags.get(user, {}).items())

    def host_status(self, host):
        return "".join("{0}({1}) ".format(label, when) for label, when in self.host_flags.get(host, {}).items())

    def high_severity_users(self):
        return {u for u, labels in self.user_flags.items() if any(l in HIGH_SEVERITY_LABELS for l in labels)}

    def high_severity_hosts(self):
        return {h for h, labels in self.host_flags.items() if any(l in HIGH_SEVERITY_LABELS for l in labels)}

    # -- main entry point --------------------------------------------------------

    def process(self, eventid, etime, fields):
        """Evaluate every rule for one event. ``etime`` is a datetime."""
        handler = self._handlers.get(eventid)
        if handler is None:
            return
        try:
            handler(self, etime, fields)
        except Exception as e:  # one malformed event must not stop the parse
            if self.logger:
                self.logger.debug("[!] Detection error on EventID {0}: {1}".format(eventid, e))

    # -- rules -----------------------------------------------------------------

    def _r4662_dcsync(self, etime, f):
        # T1003.006 - OS Credential Dumping: DCSync
        mask = _parse_int(f.get("AccessMask"))
        if mask is None or not (mask & DCSYNC_ACCESS_MASK):
            return
        props = _lower(f.get("Properties"))
        if not any(guid in props for guid in DCSYNC_GUIDS):
            return
        raw = (f.get("SubjectUserName") or "").split("@")[0]
        if not raw or raw.endswith("$") or self._dcsync_allow.search(raw):
            return  # DC machine accounts and allow-listed sync accounts replicate legitimately
        self._flag_user(self.normalize_user(raw), "DCSync", etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r5137_dcshadow(self, etime, f):
        # T1207 - Rogue Domain Controller (object creation/removal under Sites)
        oclass = _lower(f.get("ObjectClass"))
        odn = _lower(f.get("ObjectDN"))
        if oclass in DCSHADOW_OBJECT_CLASSES and "cn=sites,cn=configuration" in odn:
            user = self.normalize_user(f.get("SubjectUserName") or "")
            when = etime.strftime("%Y-%m-%d %H:%M:%S")
            self._flag_user(user, "DCShadow", when)
            if user == "-" and self.logger:
                self.logger.warning("[!] DCShadow indicator by machine account {0} at {1} ({2}).".format(
                    f.get("SubjectUserName"), when, f.get("ObjectDN")))

    def _r4742_dcshadow_spn(self, etime, f):
        # T1207 - SPN of a DC (DRS / GC) added to a computer account
        spns = _lower(f.get("ServicePrincipalNames"))
        if spns and spns != "-" and any(m in spns for m in DCSHADOW_SPN_MARKERS):
            # Legit for real DCs; only flag when changed by a user account (not SYSTEM/DC$).
            user = self.normalize_user(f.get("SubjectUserName") or "")
            self._flag_user(user, "DCShadow", etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r4769_kerberoast(self, etime, f):
        # T1558.003 - Kerberoasting
        etype = _lower(f.get("TicketEncryptionType"))
        service = _lower(f.get("ServiceName"))
        status = _lower(f.get("Status")) or "0x0"
        if etype not in WEAK_KERBEROS_ETYPES or status != "0x0":
            return
        if not service or service.endswith("$") or service.startswith("krbtgt"):
            return
        user = self.normalize_user(f.get("TargetUserName") or "")
        if user == "-":
            return
        distinct = self._window_push(self._kerb[user], etime.timestamp(), service, self.config["kerberoast_window"])
        if distinct >= int(self.config["kerberoast_threshold"]):
            when = etime.strftime("%Y-%m-%d %H:%M:%S")
            self._flag_user(user, "Kerberoasting", when)
            self._flag_host(self._source(f), "Kerberoasting", when)

    def _r4768(self, etime, f):
        status = _lower(f.get("Status")) or "0x0"
        if status != "0x0":
            # Failed TGT request: 0x6 = unknown principal (enumeration), 0x18 = bad password when
            # 4771 is not audited. T1110 / T1087.002
            self._failed_logon(etime, f, (status,))
            return
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        user = self.normalize_user(f.get("TargetUserName") or "")
        # T1558.004 - AS-REP Roasting (TGT issued without pre-authentication)
        if _lower(f.get("PreAuthType")) == "0":
            self._flag_user(user, "ASREPRoast", when)
            self._flag_host(self._source(f), "ASREPRoast", when)
        # T1550.002 - overpass-the-hash requests an RC4 TGT with the NT hash
        if self.config.get("rc4_tgt") and _lower(f.get("TicketEncryptionType")) in WEAK_KERBEROS_ETYPES:
            self._flag_user(user, "RC4TGT", when)
            self._flag_host(self._source(f), "RC4TGT", when)

    def _r4776(self, etime, f):
        # T1110.001 / T1110.003 - NTLM password guessing / spraying validated by the DC.
        # Field "Status" (Error Code), source in "Workstation":
        # https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776
        status = _lower(f.get("Status")) or "0x0"
        if status != "0x0":
            self._failed_logon(etime, f, (status,))

    def _r_group_add(self, etime, f):
        # T1098.007 - account added to a privileged group (4728 global, 4732 local, 4756 universal)
        sid = _lower(f.get("TargetSid"))
        name = _lower(f.get("TargetUserName"))
        privileged = (sid in PRIVILEGED_BUILTIN_SIDS
                      or (sid.startswith("s-1-5-21-") and sid.rsplit("-", 1)[-1] in PRIVILEGED_DOMAIN_RIDS)
                      or name in PRIVILEGED_GROUP_NAMES)
        if not privileged:
            return
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        self._flag_user(self.normalize_user(f.get("SubjectUserName") or ""), "PrivilegedGroupAdd", when)
        match = re.search(r"\ACN=((?:\\.|[^,])+)", f.get("MemberName") or "", re.IGNORECASE)
        if match:
            self._flag_user(self.normalize_user(re.sub(r"\\(.)", r"\1", match.group(1))), "PrivilegedGroupAdd", when)

    def _r1102(self, etime, f):
        # T1070.001 - Security log cleared (fields from UserData/LogFileCleared, passed by the caller)
        self._flag_user(self.normalize_user(f.get("SubjectUserName") or ""), "LogCleared",
                        etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r4719(self, etime, f):
        # T1562.002 - audit policy changed by an account (GPO refreshes run as the DC machine
        # account, which normalize_user drops)
        self._flag_user(self.normalize_user(f.get("SubjectUserName") or ""), "AuditPolicyChange",
                        etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r4738(self, etime, f):
        # UAC flags newly set on an account (SAM codes in OldUacValue/NewUacValue)
        old, new = _parse_int(f.get("OldUacValue")), _parse_int(f.get("NewUacValue"))
        if old is None or new is None:
            return
        added = new & ~old
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        subject = self.normalize_user(f.get("SubjectUserName") or "")
        target = self.normalize_user(f.get("TargetUserName") or "")
        for bit, label in SAM_UAC_FLAGS.items():
            if added & bit:
                self._flag_user(target, label, when)
                if subject != target:
                    self._flag_user(subject, label, when)

    def _failed_logon(self, etime, f, codes):
        # T1110.003 Password Spraying / T1110.001 Password Guessing
        if not any(c in BAD_CREDENTIAL_CODES for c in codes):
            return
        user = self.normalize_user(f.get("TargetUserName") or "")
        if user == "-":
            return
        ts = etime.timestamp()
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        source = self._source(f)
        if source != "-":
            distinct = self._window_push(self._spray[source], ts, user, self.config["spray_window"])
            if distinct >= int(self.config["spray_threshold"]):
                self._flag_host(source, "PasswordSpray", when)
            if any(c in UNKNOWN_USER_CODES for c in codes):
                # T1087.002 / T1589.002 - account enumeration (e.g. Kerberos 0x6 = principal unknown)
                unknown = self._window_push(self._enum[source], ts, user, self.config["user_enum_window"])
                if unknown >= int(self.config["user_enum_threshold"]):
                    self._flag_host(source, "UserEnum", when)
        # Distinct seconds, not events: one attempt is logged twice when both the target (4625) and
        # the DC (4776 / 4771) logs are imported, which halved the effective threshold.
        attempts = self._window_push(self._brute[user], ts, int(ts), self.config["bruteforce_window"])
        if attempts >= int(self.config["bruteforce_threshold"]):
            self._flag_user(user, "BruteForce", when)
            self._flag_host(source, "BruteForce", when)

    def _r4625(self, etime, f):
        self._failed_logon(etime, f, (_lower(f.get("Status")), _lower(f.get("SubStatus"))))

    def _r4771(self, etime, f):
        # The 4771 XML field is "Status" (shown as "Failure Code" in Event Viewer); reading
        # "FailureCode" meant Kerberos pre-auth spraying was never detected on real logs.
        self._failed_logon(etime, f, (_lower(f.get("Status") or f.get("FailureCode")),))

    def _r4624(self, etime, f):
        user = self.normalize_user(f.get("TargetUserName") or "")
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        # T1550.002 - Pass the Hash (sekurlsa::pth / runas /netonly pattern)
        if (_lower(f.get("LogonType")) == "9" and _lower(f.get("LogonProcessName")) == "seclogo"
                and _lower(f.get("AuthenticationPackageName")) == "negotiate"):
            self._flag_user(user, "PassTheHash", when)
        # T1557.001 - downgrade / weak protocol
        if _lower(f.get("LmPackageName")) == "ntlm v1":
            self._flag_user(user, "NTLMv1", when)
            self._flag_host(self._source(f), "NTLMv1", when)

    def _r4648(self, etime, f):
        # T1021 / T1078 - explicit credentials towards several remote hosts
        target = _lower(f.get("TargetServerName"))
        if not target or target in ("-", "localhost", "127.0.0.1", "::1"):
            return
        user = self.normalize_user(f.get("SubjectUserName") or "")
        if user == "-":
            return
        distinct = self._window_push(self._explicit[user], etime.timestamp(), target,
                                     self.config["explicit_creds_window"])
        if distinct >= int(self.config["explicit_creds_threshold"]):
            self._flag_user(user, "ExplicitCredsMultiHost", etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r4697(self, etime, f):
        # T1543.003 / T1569.002 - service installed (PsExec-like lateral movement)
        user = self.normalize_user(f.get("SubjectUserName") or "")
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        image = f.get("ServiceFileName") or ""
        if SUSPICIOUS_SERVICE_PATTERN.search(image):
            self._flag_user(user, "SuspiciousService", when)
        else:
            self._flag_user(user, "ServiceInstall", when)

    def _r5136(self, etime, f):
        # T1098 / T1556 / T1484.001 - sensitive directory attribute modified
        if _lower(f.get("OperationType")) not in ("%%14674", "value added"):
            return
        user = self.normalize_user(f.get("SubjectUserName") or "")
        when = etime.strftime("%Y-%m-%d %H:%M:%S")
        attr = _lower(f.get("AttributeLDAPDisplayName"))
        if attr in SENSITIVE_LDAP_ATTRIBUTES:
            self._flag_user(user, SENSITIVE_LDAP_ATTRIBUTES[attr], when)
        if ADMINSDHOLDER_MARKER in _lower(f.get("ObjectDN")):
            self._flag_user(user, "AdminSDHolder", when)

    def _r4740(self, etime, f):
        # Context for T1110: account locked out
        self._flag_user(self.normalize_user(f.get("TargetUserName") or ""), "Lockout",
                        etime.strftime("%Y-%m-%d %H:%M:%S"))

    def _r4720(self, etime, f):
        # Not a detection: remembers creations so 4724 on a new account is not flagged
        target = self.normalize_user(f.get("TargetUserName") or "")
        if target != "-":
            self._created[target] = etime.timestamp()

    def _r4724(self, etime, f):
        # T1098 - password reset by another account
        subject = self.normalize_user(f.get("SubjectUserName") or "")
        target = self.normalize_user(f.get("TargetUserName") or "")
        created = self._created.get(target)
        if created is not None and 0 <= etime.timestamp() - created <= self.config["reset_after_create_grace"]:
            return
        if subject != "-" and subject != target:
            self._flag_user(subject, "PasswordReset", etime.strftime("%Y-%m-%d %H:%M:%S"))

    _handlers = {
        4624: _r4624,
        4625: _r4625,
        4648: _r4648,
        4662: _r4662_dcsync,
        4697: _r4697,
        4720: _r4720,
        4724: _r4724,
        4740: _r4740,
        4742: _r4742_dcshadow_spn,
        4768: _r4768,
        4776: _r4776,
        4728: _r_group_add,
        4732: _r_group_add,
        4756: _r_group_add,
        1102: _r1102,
        4719: _r4719,
        4738: _r4738,
        4769: _r4769_kerberoast,
        4771: _r4771,
        5136: _r5136,
        5137: _r5137_dcshadow,
        5141: _r5137_dcshadow,
    }


DETECTION_EVENT_IDS = sorted(DetectionEngine._handlers.keys())
