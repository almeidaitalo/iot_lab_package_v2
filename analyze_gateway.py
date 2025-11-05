
import re
import sys
from datetime import datetime
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

ACCESS_RE = re.compile(
    r'.*\[(?P<ts>[^]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^"]+"\s+(?P<code>\d{3})\s+.*'
)
GATEWAY_EVENT_RE = re.compile(
    r'.*\[(?P<prefix>GATEWAY)\]\s+(?P<event>[A-Z]+)[^d]*dev=(?P<dev>[a-zA-Z0-9\-\_]+)'
)

def parse_timestamp(ts_text: str) -> datetime:
    # Flask default: 03/Nov/2025 16:22:40
    return datetime.strptime(ts_text, "%d/%b/%Y %H:%M:%S")

def main():
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("gateway.log")
    if not log_path.exists():
        print(f"[!] Log file not found: {log_path}")
        sys.exit(1)

    out_dir = log_path.parent
    raw_rows = []
    event_rows = []

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = ACCESS_RE.match(line)
            if m:
                ts_text = m.group("ts")
                code = int(m.group("code"))
                try:
                    ts = parse_timestamp(ts_text)
                except Exception:
                    # try a couple of alternatives if needed
                    parsed = None
                    for fmt in ("%d/%b/%Y:%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
                        try:
                            parsed = datetime.strptime(ts_text, fmt)
                            break
                        except Exception:
                            pass
                    if not parsed:
                        continue
                    ts = parsed
                raw_rows.append({"timestamp": ts, "status_code": code})
                continue

            if "[GATEWAY]" in line:
                ts = None
                lb = line.find('[')
                rb = line.find(']')
                if lb >= 0 and rb > lb + 1:
                    ts_text = line[lb+1:rb]
                    try:
                        ts = parse_timestamp(ts_text)
                    except Exception:
                        ts = None
                em = GATEWAY_EVENT_RE.match(line)
                event = em.group("event") if em else ""
                dev = em.group("dev") if em else ""
                event_rows.append({
                    "time": ts.isoformat(sep=' ') if ts else "",
                    "event": event,
                    "device_id": dev,
                    "raw_line": line.strip()
                })

    if not raw_rows and not event_rows:
        print("[!] No recognizable lines were found. Are you sure this is a Flask access log from gateway.py?")
        sys.exit(2)

    if raw_rows:
        df = pd.DataFrame(raw_rows)
        df["second"] = df["timestamp"].dt.floor("S")
        agg = df.groupby("second")["status_code"].value_counts().unstack(fill_value=0)
        agg = agg.rename(columns={200: "c200", 429: "c429", 403: "c403"})
        for col in ["c200", "c429", "c403"]:
            if col not in agg.columns:
                agg[col] = 0
        agg["total"] = agg.sum(axis=1)
        agg["others"] = agg["total"] - (agg["c200"] + agg["c429"] + agg["c403"])
        agg = agg.reset_index().rename(columns={"second": "time"}).sort_values("time")

        df_out = df[["timestamp", "status_code"]].copy().rename(columns={"timestamp": "time"})
        df_out.to_csv(out_dir / "raw_requests.csv", index=False)
        agg.to_csv(out_dir / "agg_per_second.csv", index=False)

        plt.figure()
        plt.plot(agg["time"], agg["total"])
        plt.title("Gateway RPS (requests per second)")
        plt.xlabel("time")
        plt.ylabel("requests/s")
        plt.xticks(rotation=45, ha="right")
        plt.tight_layout()
        plt.savefig(out_dir / "plot_rps.png")
        plt.close()

        plt.figure()
        plt.plot(agg["time"], agg["c200"], label="200")
        plt.plot(agg["time"], agg["c429"], label="429")
        plt.plot(agg["time"], agg["c403"], label="403")
        plt.title("HTTP codes per second (gateway)")
        plt.xlabel("time")
        plt.ylabel("count")
        plt.legend()
        plt.xticks(rotation=45, ha="right")
        plt.tight_layout()
        plt.savefig(out_dir / "plot_codes_per_sec.png")
        plt.close()

    if event_rows:
        pd.DataFrame(event_rows).to_csv(out_dir / "events_gateway.csv", index=False)

if __name__ == "__main__":
    main()
