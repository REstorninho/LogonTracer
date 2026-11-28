"""Import pipeline regression tests (imports logontracer.py; no Neo4j needed, synthetic data only)."""
import datetime
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.argv = ["logontracer.py"]

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import pytest  # noqa: E402

lt = pytest.importorskip("logontracer")


# --- EventID pre-filter -----------------------------------------------------------

def test_raw_event_id():
    assert lt._raw_event_id('<System><EventID Qualifiers="0">4624</EventID></System>') == 4624
    assert lt._raw_event_id("<System><EventID>1102</EventID></System>") == 1102
    assert lt._raw_event_id("<System></System>") is None


# --- HMM sequences ----------------------------------------------------------------

def _ml_frame(rows):
    return pd.DataFrame(rows, columns=["date", "user", "host", "id"]).sort_values(by="date")


def test_hmm_sequences_continue_after_a_day_without_events():
    # Day 2 has no events: the previous day-by-day loop stopped there and never saw day 3.
    frame = _ml_frame([
        ["2026-01-01 10:00:00", "ana@", "192.0.2.1", 4624],
        ["2026-01-03 10:00:00", "rui@", "192.0.2.2", 4625],
        ["2026-01-03 10:00:01", "rui@", "192.0.2.2", 4625],
    ])
    seqs = lt._hmm_sequences(frame, ["ana@", "rui@"])
    assert [(user, list(ids)) for user, ids in seqs] == [("ana@", [4624]), ("rui@", [4625, 4625])]


def test_hmm_sequences_order_matches_previous_loop():
    # day ascending, then username_set order (not alphabetical), then host sorted; rows in time order
    frame = _ml_frame([
        ["2026-01-01 09:00:00", "zeca@", "192.0.2.9", 4768],
        ["2026-01-01 08:00:00", "ana@", "192.0.2.2", 4769],
        ["2026-01-01 07:00:00", "ana@", "192.0.2.1", 4624],
        ["2026-01-01 07:30:00", "ana@", "192.0.2.1", 4625],
    ])
    seqs = lt._hmm_sequences(frame, ["zeca@", "ana@"])
    assert [(user, list(ids)) for user, ids in seqs] == [
        ("zeca@", [4768]), ("ana@", [4624, 4625]), ("ana@", [4769])]


def test_decodehmm_runs_on_bundled_model():
    rows = [["2026-01-01 10:00:%02d" % i, "ana@", "192.0.2.1", eid]
            for i, eid in enumerate([4768, 4769, 4624, 4624, 4625, 4776])]
    detected = lt.decodehmm(_ml_frame(rows), ["ana@"], datetime.datetime(2026, 1, 1))
    assert set(detected) <= {"ana@"}


# --- ChangeFinder input -------------------------------------------------------------

def _reference_count_array(counts, users, starttime, tohours):
    """The previous iterrows implementation, kept as the reference."""
    arr = np.zeros((5, len(users), tohours + 1))
    layer = {4624: 0, 4625: 1, 4768: 2, 4769: 3, 4776: 4}
    for _, ev in counts.iterrows():
        col = int((datetime.datetime.strptime(ev["dates"], "%Y-%m-%d %H:%M:%S") - starttime).total_seconds() / 3600)
        if ev["eventid"] in layer:
            arr[layer[ev["eventid"]], users.index(ev["username"]), col] = ev["count"]
    return arr


def test_adetection_matches_previous_implementation():
    start = datetime.datetime(2026, 1, 1, 0)
    users = ["ana@", "rui@", "eva@"]
    rng = np.random.default_rng(1)
    rows = []
    for _ in range(400):
        hour = int(rng.integers(0, 48))
        rows.append([(start + datetime.timedelta(hours=hour)).strftime("%Y-%m-%d %H:%M:%S"),
                     int(rng.choice([4624, 4625, 4768, 4769, 4776])), str(rng.choice(users))])
    counts = pd.DataFrame(rows, columns=["dates", "eventid", "username"])
    counts["count"] = counts.groupby(["dates", "eventid", "username"])["dates"].transform("count")
    counts = counts.drop_duplicates()

    timelines, detects, cf = lt.adetection(counts, users, start, 47)
    ref = _reference_count_array(counts, users, start, 47)
    for u in range(len(users)):
        assert timelines[u * 6] == np.sum(ref, axis=0)[u].tolist()
        for layer in range(5):
            assert timelines[u * 6 + 1 + layer] == ref[layer, u].tolist()
    assert set(cf) == set(users)


# --- Graph writer -------------------------------------------------------------------

class _FakeResult:
    def consume(self):
        return None

    def single(self):
        return {"deleted": 0}


class _FakeSession:
    def __init__(self):
        self.calls = []

    def run(self, query, params=None):
        self.calls.append((query, params))
        return _FakeResult()

    def execute_write(self, fn, chunk):
        return fn(self, chunk)


def test_write_graph_writes_every_audit_log_clear():
    event_set = pd.DataFrame({"eventid": [4624], "ipaddress": ["192.0.2.1"], "username": ["ana@"], "logintype": [3],
                              "status": ["-"], "authname": ["NTLM"], "servicename": ["-"],
                              "ticketencryptiontype": ["-"], "substatus": ["-"], "subject": ["-"],
                              "count": [np.int64(2)]})
    by_date = event_set.assign(date=[np.int64(1767225600)])
    session = _FakeSession()
    deletelog = ["2026-01-01 10:00:00", "ana", "EXEMPLO", "2026-01-02 11:00:00", "-", "-"]
    lt.write_graph(session, event_set, by_date, ["ana@"], [], {}, {}, {}, {}, {}, {}, ["EXEMPLO"],
                   [["ana@", "EXEMPLO"]], [[0.0]] * 6, [[0.0]], {"ana@": 0.5, "192.0.2.1": 0.5},
                   lt.new_detection_engine(), datetime.datetime(2026, 1, 1), datetime.datetime(2026, 1, 2),
                   deletelog, [])
    deletes = [params for query, params in session.calls if query == lt.statement_del]
    assert [d["deletetime"] for d in deletes] == ["2026-01-01 10:00:00", "2026-01-02 11:00:00"]

    rel_rows = [params["rows"] for query, params in session.calls if query == lt.statement_r_batch][0]
    assert rel_rows[0]["count"] == 2 and type(rel_rows[0]["count"]) is int
    assert type(rel_rows[0]["date"]) is int


# --- Sigma rule loading --------------------------------------------------------------

RULE = """title: {title}
id: {uid}
status: test
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        TargetUserName: ana
    condition: selection
level: low
"""


def test_load_sigma_ignores_only_non_rule_folders(tmp_path):
    pytest.importorskip("sigma")
    base = tmp_path / "config_test_home" / "sigma"   # install path containing "config" and "test"
    (base / "rules" / "windows").mkdir(parents=True)
    (base / "tests").mkdir()
    (base / "rules" / "windows" / "win_bcdedit_testsigning.yml").write_text(
        RULE.format(title="Kept rule", uid="00000000-0000-4000-8000-000000000011"))
    (base / "tests" / "rule_in_tests_folder.yml").write_text(
        RULE.format(title="Ignored rule", uid="00000000-0000-4000-8000-000000000012"))
    rules, _ = lt.load_sigma(str(base))
    titles = {r[2] for r in rules}
    assert "Kept rule" in titles
    assert "Ignored rule" not in titles


# --- Threat-hunting event extraction --------------------------------------------------

def test_kerberos_failure_codes_are_kept():
    # Only 8-digit codes were accepted: 0x18 (bad password), 0x6 (unknown user), 0xf (MS14-068) became "-"
    for code in ("0x18", "0x6", "0xF", "0xc000006d"):
        r = lt.extract_logon(4768, {"TargetUserName": "ana", "IpAddress": "::ffff:192.0.2.10", "Status": code})
        assert r["status"] == code.lower()


def test_4625_substatus_separates_spray_from_enumeration():
    base = {"TargetUserName": "ana", "IpAddress": "192.0.2.10", "Status": "0xC000006D", "LogonType": "3"}
    assert lt.extract_logon(4625, dict(base, SubStatus="0xC000006A"))["substatus"] == "0xc000006a"
    assert lt.extract_logon(4625, dict(base, SubStatus="0xC0000064"))["substatus"] == "0xc0000064"
    assert lt.extract_logon(4624, dict(base, SubStatus="0x0"))["substatus"] == "-"


def test_null_sid_is_ignored():
    r = lt.extract_logon(4625, {"TargetUserName": "ana", "IpAddress": "192.0.2.10", "TargetUserSid": "S-1-0-0"})
    assert r["sid"] == "-"
    r = lt.extract_logon(4624, {"TargetUserName": "ana", "IpAddress": "192.0.2.10", "TargetUserSid": "S-1-5-21-1-2-3-1001"})
    assert r["sid"] == "S-1-5-21-1-2-3-1001"


def test_4771_and_4648_are_graph_events():
    r = lt.extract_logon(4771, {"TargetUserName": "ana", "IpAddress": "::ffff:192.0.2.20", "Status": "0x18"})
    assert (r["source"], r["username"], r["status"], r["authname"]) == ("192.0.2.20", "ana@", "0x18", "Kerberos")
    r = lt.extract_logon(4648, {"SubjectUserName": "rui", "TargetUserName": "adm_ana", "TargetServerName": "SRV01.exemplo.pt"},
                         computer="WS01.exemplo.pt")
    assert (r["source"], r["username"], r["servicename"], r["subject"]) == ("ws01", "adm_ana@", "srv01.exemplo.pt", "rui@")
    assert lt.extract_logon(4648, {"SubjectUserName": "rui", "TargetUserName": "ana", "TargetServerName": "localhost"},
                            computer="WS01") is None


def test_extract_logon_filters_like_before():
    assert lt.extract_logon(4624, {"TargetUserName": "ANONYMOUS LOGON", "IpAddress": "192.0.2.1"}) is None
    assert lt.extract_logon(4624, {"TargetUserName": "WS01$", "IpAddress": "192.0.2.1"}) is None
    assert lt.extract_logon(4624, {"TargetUserName": "ana", "IpAddress": "127.0.0.1"}) is None
    r = lt.extract_logon(4776, {"TargetUserName": "ana", "Workstation": "WS02", "Status": "0x0"})
    assert r["source"] == "ws02"
    r = lt.extract_logon(4624, {"TargetUserName": "Ana", "IpAddress": "-", "WorkstationName": "WS03",
                                "TargetDomainName": "exemplo"})
    assert (r["source"], r["username"], r["domain"]) == ("ws03", "ana@", "EXEMPLO")


def test_epoch_does_not_depend_on_server_time_zone():
    import time
    dt = datetime.datetime(2026, 3, 29, 1, 0, 0)   # DST change in Europe/Lisbon
    old_tz = os.environ.get("TZ")
    try:
        values = set()
        for tz in ("UTC", "Europe/Lisbon", "Asia/Tokyo"):
            os.environ["TZ"] = tz
            time.tzset()
            values.add(lt._epoch(dt))
        assert values == {1774746000}
    finally:
        if old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old_tz
        time.tzset()


# --- Host attribution ------------------------------------------------------------------

def test_reused_ip_is_not_merged():
    hosts = {"192.0.2.5": "ws02", "192.0.2.6": "ws03"}
    names = {"192.0.2.5": {"ws01", "ws02"}, "192.0.2.6": {"ws03"}}
    mapping, conflicts = lt.build_host_mapping(hosts, names)
    assert mapping == {"192.0.2.6": "ws03"}
    assert conflicts == {"192.0.2.5"}


def _write(session, engine, event_set, hosts, policylist=(), host_names=None, conflicts=None, admins=()):
    by_date = event_set.assign(date=[np.int64(1767225600)] * len(event_set))
    users = list(dict.fromkeys(event_set["username"]))
    ranks = {u: 0.5 for u in users}
    ranks.update({ip: 0.5 for ip in event_set["ipaddress"]})
    lt.write_graph(session, event_set, by_date, users, list(admins), {}, {}, {}, {}, {}, hosts, [], [],
                   [[0.0]] * (6 * len(users)), [[0.0]] * len(users), ranks, engine,
                   datetime.datetime(2026, 1, 1), datetime.datetime(2026, 1, 1, 2), [], list(policylist),
                   host_names=host_names, host_conflicts=conflicts, tohours=2)


def _events(rows):
    cols = ["eventid", "ipaddress", "username", "logintype", "status", "authname", "servicename",
            "ticketencryptiontype", "substatus", "subject"]
    df = pd.DataFrame(rows, columns=cols)
    df["count"] = 1
    return df


def test_host_flags_follow_the_ip_into_the_merged_host_node():
    engine = lt.new_detection_engine()
    engine._flag_host("192.0.2.10", "Kerberoasting", "2026-01-01 10:00:00")
    session = _FakeSession()
    _write(session, engine, _events([[4624, "ws01", "ana@", 3, "-", "NTLM", "-", "-", "-", "-"]]),
           {"192.0.2.10": "ws01", "192.0.2.11": "ws01"})
    rows = [p["rows"] for q, p in session.calls if q == lt.statement_ip_batch][0]
    assert rows[0]["IP"] == "ws01"
    assert rows[0]["status"].startswith("Kerberoasting(")
    assert rows[0]["hostname"] == "192.0.2.10,192.0.2.11"


def test_reused_ip_node_lists_every_name():
    session = _FakeSession()
    _write(session, lt.new_detection_engine(), _events([[4624, "192.0.2.5", "ana@", 3, "-", "NTLM", "-", "-", "-", "-"]]),
           {}, host_names={"192.0.2.5": {"ws01", "ws02"}}, conflicts={"192.0.2.5"})
    rows = [p["rows"] for q, p in session.calls if q == lt.statement_ip_batch][0]
    assert rows[0]["hostname"] == "ws01,ws02"


def test_policy_change_linked_without_logon():
    session = _FakeSession()
    policies = [["2026-01-01 10:00:00", "eva@", "%%8274", "{guid}", 1767261600, "eva"],
                ["2026-01-01 11:00:00", "-", "%%8274", "{guid}", 1767265200, "DC01$"]]
    _write(session, lt.new_detection_engine(), _events([[4624, "192.0.2.1", "ana@", 3, "-", "NTLM", "-", "-", "-", "-"]]),
           {}, policylist=policies)
    nodes = [p for q, p in session.calls if q == lt.statement_pl]
    assert [n["user"] for n in nodes] == ["eva", "DC01$"]
    links = [p for q, p in session.calls if q == lt.statement_pr_merge]
    assert [l["user"] for l in links] == ["eva"]
    assert links[0]["zeros"] == "0.0,0.0,0.0"


# --- Account and group changes ---------------------------------------------------------

def test_group_changes_are_all_kept_and_member_named():
    add, rem, names = {}, {}, {}
    t = datetime.datetime(2026, 1, 1, 10)
    base = {"MemberSid": "S-1-5-21-1-2-3-1100", "MemberName": "CN=Silva\\, Ana,OU=Users,DC=exemplo,DC=pt"}
    lt.record_group_change(4728, dict(base, TargetUserName="Backup Operators"), t, add, rem, names)
    lt.record_group_change(4728, dict(base, TargetUserName="Domain Admins"), t, add, rem, names)
    lt.record_group_change(4728, dict(base, TargetUserName="Domain Admins"), t, add, rem, names)  # same event twice
    assert add["S-1-5-21-1-2-3-1100"].count("AddGroup") == 2
    assert "Backup Operators" in add["S-1-5-21-1-2-3-1100"] and "Domain Admins" in add["S-1-5-21-1-2-3-1100"]
    assert "S-1-5-21-1-2-3-1100" not in names   # a comma is not a valid account character -> not named
    lt.record_group_change(4729, {"MemberSid": "S-1-5-21-1-2-3-1101", "MemberName": "CN=eva,OU=Users,DC=exemplo,DC=pt",
                                  "TargetUserName": "Domain Admins"}, t, add, rem, names)
    assert names["S-1-5-21-1-2-3-1101"] == "eva@"
    assert rem["S-1-5-21-1-2-3-1101"].startswith("RemoveGroup: Domain Admins(")


def test_accounts_without_logon_get_a_node():
    sids = {"ana@": "S-1-5-21-1-2-3-1001"}
    extra = lt.account_only_users(["ana@"], {"backdoor@": "2026-01-01 10:00:00", "-": "x"}, {"old@": "2026-01-02 10:00:00"},
                                  {"S-1-5-21-1-2-3-1001": "AddGroup: Domain Admins(...) ",
                                   "S-1-5-21-1-2-3-1200": "AddGroup: Domain Admins(...) "},
                                  {}, sids, {"S-1-5-21-1-2-3-1200": "svc_new@"})
    assert extra == ["backdoor@", "old@", "svc_new@"]
    assert sids["svc_new@"] == "S-1-5-21-1-2-3-1200"


def test_flagged_accounts_without_logon_get_a_node():
    # e.g. 4738 sets DONT_REQUIRE_PREAUTH on a service account that never logged on
    extra = lt.account_only_users(["ana@"], {}, {}, {}, {}, {}, {}, flagged_users={"svc_sql@": {}, "ana@": {}})
    assert extra == ["svc_sql@"]
