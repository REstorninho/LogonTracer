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
                              "ticketencryptiontype": ["-"], "count": [np.int64(2)]})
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
