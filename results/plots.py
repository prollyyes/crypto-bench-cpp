#!/usr/bin/env python3
"""
Generate publication-ready PNG plots for the benchmark report.

The script reads results/benchmark_results.csv and produces four figures:
  - plot_all_runs.png        (per-run timings for each payload size)
  - plot_mean_std.png        (mean latency with standard deviation)
  - plot_distribution.png    (per-run scatter distributions)
  - plot_throughput.png      (mean throughput with standard deviation)
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns


def load_data(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    required = {"file_label", "scheme", "run", "seconds", "file_bytes"}
    missing = required.difference(df.columns)
    if missing:
        raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing))}")
    df["file_label"] = df["file_label"].astype(str)
    df["scheme"] = df["scheme"].astype(str)
    df["run"] = df["run"].astype(int)
    df["seconds"] = df["seconds"].astype(float)
    df["throughput_MBps"] = (df["file_bytes"] / (1024 * 1024)) / df["seconds"]
    return df


def plot_all_runs(df: pd.DataFrame, order_files, order_schemes, colors, out_path: Path) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(12, 8), sharex=False, sharey=False)
    axes = axes.flatten()

    for ax, file_label in zip(axes, order_files):
        subset = df[df["file_label"] == file_label]
        for scheme in order_schemes:
            series = subset[subset["scheme"] == scheme].sort_values("run")
            if series.empty:
                continue
            ax.plot(
                series["run"],
                series["seconds"],
                marker="o",
                markersize=4,
                linewidth=1.5,
                color=colors[scheme],
                label=scheme,
            )
        ax.set_title(file_label)
        ax.set_xlabel("Run")
        ax.set_ylabel("Time (s)")
        ax.grid(True, linestyle="--", linewidth=0.5, alpha=0.5)
        ax.margins(x=0.05)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=len(order_schemes), frameon=False, fontsize=10)
    fig.tight_layout(rect=[0, 0.08, 1, 1])
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_bar_chart(stats_df: pd.DataFrame, value_col: str, ylabel: str, order_files, order_schemes,
                   colors, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 5))
    width = 0.18
    x = np.arange(len(order_files))

    for idx, scheme in enumerate(order_schemes):
        rows = stats_df[stats_df["scheme"] == scheme].set_index("file_label").reindex(order_files)
        means = rows["mean"]
        stds = rows["std"].fillna(0.0)
        positions = x + (idx - (len(order_schemes) - 1) / 2) * width
        ax.bar(
            positions,
            means,
            width=width,
            color=colors[scheme],
            edgecolor="black",
            linewidth=0.6,
            label=scheme,
            yerr=stds,
            capsize=4,
            error_kw={"elinewidth": 1.0, "alpha": 0.9},
        )

    ax.set_xticks(x)
    ax.set_xticklabels(order_files)
    ax.set_xlabel("File size")
    ax.set_ylabel(ylabel)
    ax.legend(loc="upper left", frameon=False, fontsize=10)
    ax.grid(True, axis="y", linestyle="--", linewidth=0.5, alpha=0.5)
    ax.margins(x=0.02)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_distribution(df: pd.DataFrame, order_files, order_schemes, colors, out_path: Path) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(12, 8), sharex=False, sharey=False)
    axes = axes.flatten()
    offsets = np.linspace(-0.25, 0.25, len(order_schemes))

    for ax, file_label in zip(axes, order_files):
        subset = df[df["file_label"] == file_label]
        for scheme, offset in zip(order_schemes, offsets):
            samples = subset[subset["scheme"] == scheme]["seconds"]
            if samples.empty:
                continue
            x_positions = np.full_like(samples.values, order_schemes.index(scheme), dtype=float) + offset
            ax.scatter(
                x_positions,
                samples.values,
                color=colors[scheme],
                edgecolors="black",
                linewidths=0.3,
                alpha=0.85,
                s=25,
            )

        ax.set_title(file_label)
        ax.set_ylabel("Time (s)")
        ax.set_xticks(range(len(order_schemes)))
        ax.set_xticklabels(order_schemes, rotation=20)
        ax.grid(True, linestyle="--", linewidth=0.5, alpha=0.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def compute_stats(df: pd.DataFrame, value_col: str) -> pd.DataFrame:
    stats = (
        df.groupby(["file_label", "scheme"])[value_col]
        .agg(["mean", "std"])
        .reset_index()
    )
    stats["std"] = stats["std"].fillna(0.0)
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate PNG plots from benchmark CSV results.")
    parser.add_argument("input", help="Path to benchmark_results.csv")
    parser.add_argument("-o", "--output", default="plots", help="Directory for output figures (default: plots)")
    args = parser.parse_args()

    csv_path = Path(args.input)
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    # remove stale LaTeX snippets if present
    for stale in out_dir.glob("plot_*.tex"):
        stale.unlink()

    df = load_data(csv_path)

    order_files = ["512KB", "1MB", "10MB", "50MB"]
    order_schemes = ["AES-128-GCM", "AES-128-CTR+HMAC", "ChaCha20+HMAC", "ChaCha20-Poly1305"]

    sns.set_theme(style="whitegrid", context="talk")
    palette = sns.color_palette("Set2", n_colors=len(order_schemes))
    colors = dict(zip(order_schemes, palette))

    plot_all_runs(df, order_files, order_schemes, colors, out_dir / "plot_all_runs.png")

    latency_stats = compute_stats(df, "seconds")
    plot_bar_chart(latency_stats, "mean", "Time (s)", order_files, order_schemes, colors, out_dir / "plot_mean_std.png")

    plot_distribution(df, order_files, order_schemes, colors, out_dir / "plot_distribution.png")

    throughput_stats = compute_stats(df, "throughput_MBps")
    plot_bar_chart(
        throughput_stats,
        "mean",
        "Throughput (MB/s)",
        order_files,
        order_schemes,
        colors,
        out_dir / "plot_throughput.png",
    )

    print("Generated PNG plots in", out_dir.resolve())


if __name__ == "__main__":
    main()
