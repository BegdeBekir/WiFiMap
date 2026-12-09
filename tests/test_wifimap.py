import json
import os

import pytest

from wifimap import cli

DATA = os.path.join(os.path.dirname(__file__), "data")


def aps():
    return {"a1": {"bssid": "a1", "ssid": "CORP", "channel": 6, "band": "2.4", "security": "WPA2-Enterprise", "signals": {"F1": -45, "F2": -78, "Park": -66}},
            "a2": {"bssid": "a2", "ssid": "CORP", "channel": 36, "band": "5", "security": "WPA2-Enterprise", "signals": {"F2": -72}},
            "a3": {"bssid": "a3", "ssid": "CORP", "channel": 1, "band": "2.4", "security": "Open", "signals": {"Park": -60}},
            "b1": {"bssid": "b1", "ssid": "OTHER", "channel": 11, "band": "2.4", "security": "WPA2-PSK", "signals": {"Park": -50}}}


def test_analyse():
    found = cli.analyse(aps(), ["F1", "F2", "Park"], {"Park"}, ["CORP", "MISSING"], -70, -80)
    c = {}
    for f in found:
        c.setdefault(f.check, []).append(f)
    leak = c["map-leak-outside"][0]
    assert leak.severity == "medium" and leak.evidence["aps"] == {"a3": -60, "a1": -66}
    weak = c["map-weak-coverage"]
    assert [(f.evidence["location"], f.evidence["best"]) for f in weak] == [("F2", -72)]
    assert [f.evidence["bssid"] for f in c["map-outside-only-ap"]] == ["a3"]
    assert c["map-not-heard"][0].host == "MISSING"
    assert not [f for f in found if "OTHER" in f.host]


def test_leak_threshold_and_low():
    a = aps()
    a["a1"]["signals"]["Park"] = -79
    del a["a3"]
    found = cli.analyse(a, ["F1", "F2", "Park"], {"Park"}, ["CORP"], -80, -80)
    leak = [f for f in found if f.check == "map-leak-outside"]
    assert leak[0].severity == "low"
    assert not [f for f in found if f.check == "map-weak-coverage"]


def test_rows():
    r = {x["bssid"]: x for x in cli.rows(aps(), ["F1", "F2", "Park"])}
    assert r["a1"]["best"] == "F1" and r["a1"]["signal"] == -45 and r["a1"]["heard"] == "F1 -45, F2 -78, Park -66"


def test_parse_survey():
    assert cli.parse_survey("Floor 1=a.pcap") == ("Floor 1", "a.pcap")
    assert cli.parse_survey("dir/lobby.pcap") == ("lobby", "dir/lobby.pcap")
    with pytest.raises(cli.core.TargetError):
        cli.parse_survey("=x.pcap")


def test_end_to_end(tmp_path):
    out = tmp_path / "m.json"
    assert cli.main(["--survey", "Office=" + os.path.join(DATA, "wifi_lab.pcap"), "--survey", "Car park=" + os.path.join(DATA, "attacks.pcap"),
                     "--outside", "Car park", "--ssid", "CORP-WIFI", "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    checks = {(f["check"], f["host"]) for f in r["findings"]}
    assert ("map-leak-outside", "CORP-WIFI") in checks and ("map-outside-only-ap", "CORP-WIFI (00:11:22:33:44:01)") in checks
    row = next(x for x in r["results"] if x["bssid"] == "02:00:00:00:8a:00")
    assert row["signals"] == {"Office": -30}


def test_errors():
    with pytest.raises(SystemExit):
        cli.main(["-q"])
    with pytest.raises(SystemExit):
        cli.main(["--survey", "A=" + os.path.join(DATA, "wifi_lab.pcap"), "--outside", "B", "-q"])
    with pytest.raises(SystemExit):
        cli.main(["--survey", "A=" + os.path.join(DATA, "wifi_lab.pcap"), "--survey", "A=" + os.path.join(DATA, "attacks.pcap"), "-q"])
    with pytest.raises(SystemExit):
        cli.main(["--survey", "A=nope.pcap", "-q"])
