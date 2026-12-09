"""WiFiMap — joins captures taken at several places into one map of who is heard where, and how strongly.

Walk the site with a monitor-mode adapter and save one capture per location (WiFiSurvey ``--write``, or any pcap):
``--survey "Floor 1=f1.pcap" --survey "Car park=park.pcap"``. WiFiMap puts every access point's best signal per
location side by side and reports:

* **leakage** — your networks (``--ssid``) heard at locations marked ``--outside`` (car park, street, neighbour's
  floor) strongly enough to connect: that is where an attacker can sit;
* **coverage gaps** — inside locations where your network is weak or absent (clients there roam badly and are easy
  to lure to a stronger impostor);
* **misplaced access points** — one of your SSIDs heard *only* outside, or from an access point never heard inside.

Reads files only (captures are made by the other tools)."""
from __future__ import annotations

import os

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("channel", "CH"), ("security", "SECURITY"), ("best", "STRONGEST AT"), ("signal", "dBm"),
           ("heard", "HEARD AT")]


def parse_survey(spec: str) -> tuple[str, str]:
    if "=" in spec:
        label, path = spec.split("=", 1)
    else:
        path = spec
        label = os.path.splitext(os.path.basename(spec))[0]
    if not label.strip() or not path.strip():
        raise core.TargetError("--survey LABEL=PCAP: %r" % spec)
    return label.strip(), path.strip()


def load(label: str, path: str) -> dict:
    try:
        frames = [f for f in (cap.decode(ts, lt, raw) for ts, lt, raw in cap.read_file(path)) if f]
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s (%s): %s" % (path, label, e))
    return wifi.bss_table(frames)


def build(surveys: list) -> dict:
    """[(label, bss table)] -> {bssid: {"ssid", "channel", "security", "signals": {label: dBm or None}}}."""
    aps = {}
    for label, bss in surveys:
        for b in bss.values():
            a = aps.setdefault(b["bssid"], {"bssid": b["bssid"], "ssid": b["ssid"], "channel": b["channel"], "band": b["band"],
                                            "security": b["security"]["label"], "signals": {}})
            if b["ssid"] and not a["ssid"]:
                a["ssid"] = b["ssid"]
            sig = b.get("signal")
            prev = a["signals"].get(label)
            a["signals"][label] = sig if prev is None else max(prev, sig) if sig is not None else prev
    return aps


def analyse(aps: dict, labels: list, outside: set, ours: list, min_signal: int, leak_signal: int) -> list:
    """-> [Finding]"""
    out = []
    inside = [lab for lab in labels if lab not in outside]
    ours_set = set(ours)
    for ssid in sorted(ours_set):
        mine = [a for a in aps.values() if a["ssid"] == ssid]
        if not mine:
            out.append(core.Finding(ssid, None, "map-not-heard", "'%s' was not heard at any location" % ssid, "info",
                                    "None of the %d captures contains it." % len(labels), {"ssid": ssid}, ""))
            continue
        for lab in sorted(outside):
            heard = [(a["signals"][lab], a["bssid"]) for a in mine if a["signals"].get(lab) is not None]
            strong = sorted([h for h in heard if h[0] >= leak_signal], reverse=True)
            if strong:
                best = strong[0]
                out.append(core.Finding(ssid, None, "map-leak-outside", "'%s' is usable at '%s' (%d dBm)" % (ssid, lab, best[0]),
                                        "medium" if best[0] >= -70 else "low",
                                        "At '%s' (marked outside) %d access point(s) of '%s' are heard at %s dBm — enough for an "
                                        "attacker there to attack it (offline guessing of captured handshakes, an impostor access "
                                        "point that clients roam to)." % (lab, len(strong), ssid, ", ".join(str(s) for s, _ in strong[:5])),
                                        {"ssid": ssid, "location": lab, "aps": {b: s for s, b in strong}},
                                        "Lower transmit power / re-position or re-orient the access points near that side, use "
                                        "directional antennas; strong authentication (802.1X / SAE) matters most here."))
        for lab in inside:
            sig = [a["signals"][lab] for a in mine if a["signals"].get(lab) is not None]
            best = max(sig) if sig else None
            if best is None or best < min_signal:
                out.append(core.Finding(ssid, None, "map-weak-coverage", "'%s' %s at '%s'" % (ssid, "not heard" if best is None else "weak (%d dBm)" % best, lab),
                                        "low", "The strongest access point of '%s' at '%s' is %s (threshold %d dBm). Clients there "
                                        "hold on to weak signals and roam to whatever is stronger — including an impostor." % (
                                            ssid, lab, "absent" if best is None else "%d dBm" % best, min_signal),
                                        {"ssid": ssid, "location": lab, "best": best}, "Add or move access points (coverage survey)."))
        if inside and outside:
            only_out = [a for a in mine if not any(a["signals"].get(lab) is not None for lab in inside)
                        and any(a["signals"].get(lab) is not None for lab in outside)]
            for a in only_out:
                where = ", ".join("%s %s dBm" % (lab, a["signals"][lab]) for lab in sorted(outside) if a["signals"].get(lab) is not None)
                out.append(core.Finding("%s (%s)" % (ssid, a["bssid"]), None, "map-outside-only-ap",
                                        "Access point %s of '%s' is heard only outside" % (a["bssid"], ssid), "medium",
                                        "It was never heard at any inside location but is heard at %s: an access point placed "
                                        "outside the premises — or an impostor near them." % where,
                                        {"ssid": ssid, "bssid": a["bssid"], "signals": a["signals"]},
                                        "Find it (RogueAPDetect, signal walk) and confirm it is yours."))
    return out


def rows(aps: dict, labels: list) -> list:
    out = []
    for a in sorted(aps.values(), key=lambda a: ((a["ssid"] or "~").lower(), a["bssid"])):
        heard = {lab: s for lab, s in a["signals"].items()}
        known = {lab: s for lab, s in heard.items() if s is not None}
        best = max(known.items(), key=lambda kv: kv[1]) if known else (next(iter(heard), ""), None)
        out.append({"ssid": a["ssid"] or "<hidden>", "bssid": a["bssid"], "channel": a["channel"], "security": a["security"],
                    "best": best[0], "signal": best[1] if best[1] is not None else "",
                    "heard": ", ".join("%s %s" % (lab, heard[lab] if heard[lab] is not None else "?") for lab in labels if lab in heard),
                    "signals": heard})
    return out


async def run(args) -> int:
    specs = [parse_survey(s) for s in args.survey or []]
    if not specs:
        raise core.TargetError("give at least one capture: --survey 'LABEL=FILE.pcap' (repeatable)")
    labels = [lab for lab, _ in specs]
    if len(set(labels)) != len(labels):
        raise core.TargetError("location labels must be unique")
    outside = set(args.outside or [])
    unknown = outside - set(labels)
    if unknown:
        raise core.TargetError("--outside %s is not one of the --survey labels (%s)" % (", ".join(sorted(unknown)), ", ".join(labels)))
    surveys = [(lab, load(lab, path)) for lab, path in specs]
    aps = build(surveys)
    report = core.Report("wifimap", __version__, targets=len(labels))
    report.results = rows(aps, labels)
    report.findings = analyse(aps, labels, outside, args.ssid or [], args.min_signal, args.leak_signal)
    if not args.ssid:
        core.info("wifimap: give --ssid for your own networks to get leakage and coverage findings", args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifimap", "Combines captures from several locations into a map of which access point is heard where and how "
                         "strongly: leakage of your networks outside the premises, coverage gaps, access points heard only outside. "
                         "Reads pcap files only.", __version__,
                         epilog="examples:\n  wifimap --survey 'Floor 1=f1.pcap' --survey 'Floor 2=f2.pcap' --survey 'Car park=park.pcap' \\\n"
                                "          --outside 'Car park' --ssid CORP --ssid CORP-GUEST -o map.md")
    g = p.add_argument_group("survey")
    g.add_argument("--survey", action="append", metavar="LABEL=PCAP", help="capture taken at one location; repeatable")
    g.add_argument("--outside", action="append", metavar="LABEL", help="a location outside the premises (repeatable)")
    g.add_argument("--ssid", action="append", default=[], metavar="NAME", help="your own network names (repeatable)")
    g.add_argument("--min-signal", type=int, default=-70, metavar="DBM", help="inside coverage threshold (default %(default)s)")
    g.add_argument("--leak-signal", type=int, default=-80, metavar="DBM", help="outside: usable from this level (default %(default)s)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
