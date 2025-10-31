#!/usr/bin/env python3
"""
Plot cryptographic benchmark results (10 MB file benchmarks).

Generates:
1. All runs (per scheme, scatter + line)
2. Average time with standard deviation bars
3. Distribution comparison (violin + boxplot overlay)
"""

import argparse
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
from pathlib import Path

parser = argparse.ArgumentParser(description="Plot cryptographic benchmark results (10 MB file benchmarks).")
parser.add_argument("input", help="Input CSV file with benchmark results")
parser.add_argument("-o", "--output", default="plots", help="Output directory for plots (default: plots)")
args = parser.parse_args()

OUTPUT_DIR = Path(args.output)
OUTPUT_DIR.mkdir(exist_ok=True)
sns.set_theme(style="whitegrid", context="talk")

# === LOAD DATA ===
df = pd.read_csv(args.input)

# Validate columns
required_cols = {"scheme", "run", "seconds", "file_bytes"}
if not required_cols.issubset(df.columns):
    raise ValueError(f"CSV must contain columns: {required_cols}")

# === PREPROCESS ===
df["scheme"] = df["scheme"].astype(str)
df["run"] = df["run"].astype(int)
df["seconds"] = df["seconds"].astype(float)

# Summary statistics
summary = (
    df.groupby("scheme")["seconds"]
    .agg(["mean", "std", "min", "max"])
    .reset_index()
    .sort_values("mean")
)
summary["std"] = summary["std"].fillna(0)
print("=== Summary statistics (seconds) ===")
print(summary.to_string(index=False))
print()

# === PLOT 1: All runs per scheme ===
plt.figure(figsize=(10, 6))
sns.lineplot(data=df, x="run", y="seconds", hue="scheme", marker="o", lw=2)
plt.title("Encryption time per run (file size: 10 MB)")
plt.xlabel("Run number")
plt.ylabel("Execution time (seconds)")
plt.legend(title="Scheme", loc="upper right")
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "plot_all_runs.png", dpi=300)
plt.close()

# === PLOT 2: Mean + Standard Deviation ===
plt.figure(figsize=(10, 6))

# Use seaborn's barplot with pre-aggregated data correctly
sns.barplot(
    data=summary,
    x="scheme",
    y="mean",
    hue="scheme",      # avoids the FutureWarning about palette
    errorbar=None,     # disable seaborn's internal errorbars
    ci=None,
    palette="muted",
    legend=False
)

# Manually add error bars
plt.errorbar(
    x=np.arange(len(summary)),
    y=summary["mean"],
    yerr=summary["std"],
    fmt='none',
    ecolor='black',
    capsize=5,
    elinewidth=1.2
)

plt.title("Mean encryption time ± standard deviation (10 MB file)")
plt.xlabel("Scheme")
plt.ylabel("Time (seconds)")
plt.xticks(np.arange(len(summary)), summary["scheme"], rotation=20)
for i, row in summary.iterrows():
    plt.text(i, row["mean"] + row["std"] + 0.0005, f"{row['mean']:.4f}s", ha="center", fontsize=10)
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "plot_mean_std.png", dpi=300)
plt.close()

# === PLOT 3: Distribution plot ===
plt.figure(figsize=(10, 6))
sns.violinplot(data=df, x="scheme", y="seconds", inner=None, palette="pastel", cut=0)
sns.boxplot(data=df, x="scheme", y="seconds", width=0.2, showcaps=True, boxprops={"zorder": 2}, showfliers=True)
plt.title("Execution time distribution (10 MB file)")
plt.xlabel("Scheme")
plt.ylabel("Time (seconds)")
plt.xticks(rotation=20)
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "plot_distribution.png", dpi=300)
plt.close()

# === OPTIONAL: Speed comparison (throughput MB/s) ===
df["throughput_MBps"] = (df["file_bytes"] / (1024 * 1024)) / df["seconds"]
throughput = df.groupby("scheme")["throughput_MBps"].agg(["mean", "std"])
print("=== Throughput (MB/s) ===")
print(throughput.to_string())

plt.figure(figsize=(10, 6))
sns.barplot(
    data=throughput.reset_index(),
    x="scheme",
    y="mean",
    hue="scheme",
    errorbar=None,
    palette="deep",
    legend=False
)

# Add error bars manually
plt.errorbar(
    x=np.arange(len(throughput)),
    y=throughput["mean"],
    yerr=throughput["std"],
    fmt='none',
    ecolor='black',
    capsize=5,
    elinewidth=1.2
)

plt.title("Mean throughput ± std (MB/s) for 10 MB file")
plt.xlabel("Scheme")
plt.ylabel("Throughput (MB/s)")
plt.xticks(rotation=20)
plt.tight_layout()
plt.savefig(OUTPUT_DIR / "plot_throughput.png", dpi=300)
plt.close()

print(f"\n✅ Plots saved to: {OUTPUT_DIR.resolve()}")