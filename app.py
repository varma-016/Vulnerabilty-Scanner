"""Streamlit UI for the vulnerability scanner."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from main import COMMON_PORTS, render_text_report, scan_target


st.set_page_config(page_title="Vulnerability Scanner", page_icon="🛡️", layout="wide")

st.title("Vulnerability Scanner")
st.caption("Scan a host or web target for open ports, weak headers, and outdated Python packages.")

with st.sidebar:
    st.header("Scan Settings")
    target = st.text_input("Target", value="127.0.0.1", help="Use an IP, hostname, or URL starting with http:// or https://")
    selected_ports = st.multiselect("Ports", COMMON_PORTS, default=[80, 443, 445, 8080])
    report_name = st.text_input("Report base name", value="vulnerability_report")
    run_scan = st.button("Run Scan", type="primary", use_container_width=True)

if run_scan:
    if not target.strip():
        st.error("Enter a target before running the scan.")
        st.stop()

    ports = selected_ports or COMMON_PORTS
    with st.spinner("Running vulnerability checks..."):
        report = scan_target(target.strip(), ports)

    json_path = Path(report_name).with_suffix(".json")
    txt_path = Path(report_name).with_suffix(".txt")
    json_path.write_text(__import__("json").dumps(report, indent=2), encoding="utf-8")
    txt_path.write_text(render_text_report(report), encoding="utf-8")

    metrics = st.columns(4)
    metrics[0].metric("Critical", report["severity_counts"]["critical"])
    metrics[1].metric("High", report["severity_counts"]["high"])
    metrics[2].metric("Medium", report["severity_counts"]["medium"])
    metrics[3].metric("Low", report["severity_counts"]["low"])

    st.subheader("Open Ports")
    st.write(report["open_ports"] or "None found")

    st.subheader("Findings")
    if report["findings"]:
        st.dataframe(report["findings"], use_container_width=True, hide_index=True)
    else:
        st.success("No issues detected by the available checks.")

    st.subheader("Text Report")
    st.code(render_text_report(report), language="text")

    st.success(f"Saved reports to {json_path} and {txt_path}")

st.info("Enter a target in the sidebar and click Run Scan.")