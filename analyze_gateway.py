# analyze_gateway.py — lê access log (Flask) e gera CSVs + PNGs de RPS e códigos HTTP
# Uso: python analyze_gateway.py gateway.log
import re, sys
from datetime import datetime
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

ACCESS_RE = re.compile(r'.*\[(?P<ts>[^]]+)\]\s+"(?P<m>[A-Z]+)\s+(?P<p>\S+)\s+HTTP/[^\"]+\"\s+(?P<code>\d{3})\s+.*')


def parse_ts(ts_text: str) -> datetime:
	# Ex.: 03/Nov/2025 16:22:40
	return datetime.strptime(ts_text, "%d/%b/%Y %H:%M:%S")



def main():
	log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("gateway.log")
	if not log_path.exists():
		print(f"[!] Log file not found: {log_path}")
		sys.exit(1)


	rows = []
	with log_path.open("r", encoding="utf-8", errors="ignore") as f:
		for line in f:
			m = ACCESS_RE.match(line)
			if not m:
				continue
			ts = parse_ts(m.group("ts"))
			code = int(m.group("code"))
			rows.append({"timestamp": ts, "status_code": code})


	if not rows:
		print("[!] No access lines parsed.")
		sys.exit(2)


	df = pd.DataFrame(rows)
	df["second"] = df["timestamp"].dt.floor("S")
	agg = df.groupby("second")["status_code"].value_counts().unstack(fill_value=0)
	agg = agg.rename(columns={200: "c200", 429: "c429", 403: "c403"})
	for col in ("c200", "c429", "c403"):
		if col not in agg.columns:
			agg[col] = 0
	agg["total"] = agg.sum(axis=1)
	agg["others"] = agg["total"] - (agg["c200"] + agg["c429"] + agg["c403"])
	agg = agg.reset_index().rename(columns={"second": "time"}).sort_values("time")


	# CSVs
	df[["timestamp", "status_code"]].rename(columns={"timestamp": "time"}).to_csv(log_path.parent / "raw_requests.csv", index=False)
	agg.to_csv(log_path.parent / "agg_per_second.csv", index=False)


	# Gráficos
	plt.figure()
	plt.plot(agg["time"], agg["total"])
	plt.title("Gateway RPS")
	plt.xlabel("time")
	plt.ylabel("req/s")
	plt.xticks(rotation=45, ha="right")
	plt.tight_layout()
	plt.savefig(log_path.parent / "plot_rps.png")
	plt.close()

	plt.figure()
	plt.plot(agg["time"], agg["c200"], label="200")
	plt.plot(agg["time"], agg["c429"], label="429")
	plt.plot(agg["time"], agg["c403"], label="403")
	plt.title("HTTP codes per second")
	plt.xlabel("time")
	plt.ylabel("count")
	plt.legend()
	plt.xticks(rotation=45, ha="right")
	plt.tight_layout()
	plt.savefig(log_path.parent / "plot_codes_per_sec.png")
	plt.close()




if __name__ == '__main__':
	main()