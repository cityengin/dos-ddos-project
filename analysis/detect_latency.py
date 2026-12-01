#!/usr/bin/env python3
"""Do tre phat hien (ms) cho tung kich ban. Chi dung trong lab.

Do tre = ts_ms cua cua so DAU TIEN co canh bao (luat) - attack_start_ms (luc tien trinh
tan cong dau tien da khoi dong, ghi trong {name}.meta.json boi run_scenarios.py).
Can CSV co cot ts_ms (detector.py ghi epoch ms luc ra quyet dinh) - CSV cu khong co thi bo qua.

  python analysis/detect_latency.py detection            # moi *.meta.json trong thu muc
  python analysis/detect_latency.py detection --only A B
"""
import argparse, csv, glob, json, os


def latency(meta_path):
    meta = json.load(open(meta_path))
    t0 = meta.get("attack_start_ms")
    csv_path = os.path.join(os.path.dirname(meta_path), meta["name"] + ".csv")
    if t0 is None or not os.path.exists(csv_path):
        return meta, None, "thieu attack_start_ms hoac CSV"
    rows = list(csv.DictReader(open(csv_path)))
    if not rows or "ts_ms" not in rows[0]:
        return meta, None, "CSV khong co cot ts_ms"
    for r in rows:
        ts = int(r["ts_ms"])
        if ts >= t0 and r["alert"].strip():
            return meta, ts - t0, r["alert"].strip()
    return meta, None, "khong co canh bao"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?", default="detection")
    ap.add_argument("--only", nargs="*", default=None)
    args = ap.parse_args()
    print("%-6s %-7s %12s   %s" % ("kb", "truth", "detect(ms)", "canh bao dau tien"))
    for mp in sorted(glob.glob(os.path.join(args.dir, "*.meta.json"))):
        meta, ms, note = latency(mp)
        if args.only and meta["name"] not in args.only:
            continue
        print("%-6s %-7s %12s   %s" % (meta["name"], meta["truth"], "-" if ms is None else ms, note))


if __name__ == "__main__":
    main()
