"""
NetScope Standalone CLI Packet Analyzer
---------------------------------------
Lightweight terminal packet sniffer & offline .pcap inspector built with Scapy and Rich.
Shares NetScope's layered dissector (Ethernet -> IP -> TCP/UDP/ICMP -> HTTP/DNS/TLS SNI).

Usage examples:
  python cli_sniffer.py --interface "Wi-Fi" --filter "tcp port 443" --count 25 --output capture.pcap
  python cli_sniffer.py --read-pcap capture.pcap
"""

import argparse
import sys
from pathlib import Path
from typing import Any, List, Optional

# Ensure backend/app is importable when invoked from repo root or backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from app.monitoring.traffic import traffic_monitor
from app.network.packet_analysis import PacketAnalyzer


def build_packet_table(records: List[Any], title: str) -> Table:
    """Builds a formatted Rich terminal table summarizing parsed packet layers."""
    table = Table(title=title, expand=True, show_lines=False)
    table.add_column("#", style="dim", width=5, justify="right")
    table.add_column("Time (UTC)", style="cyan", width=12)
    table.add_column("Proto", style="bold magenta", width=10)
    table.add_column("Source", style="green", no_wrap=True)
    table.add_column("Destination", style="yellow", no_wrap=True)
    table.add_column("Flags", style="blue", width=8)
    table.add_column("Len", justify="right", width=6)
    table.add_column("Layer 7 / Info", style="white", overflow="fold")

    for idx, rec in enumerate(records[-25:], start=max(1, len(records) - 24)):
        src = f"{rec['src_ip']}:{rec['src_port']}" if rec.get("src_port") else rec["src_ip"]
        dst = f"{rec['dst_ip']}:{rec['dst_port']}" if rec.get("dst_port") else rec["dst_ip"]
        ts_short = rec.get("timestamp", "")[-15:-7] if rec.get("timestamp") else "--:--:--"
        info = rec.get("tls_sni") or rec.get("http_info") or rec.get("dns_qname") or rec.get("summary", "")
        table.add_row(
            str(idx),
            ts_short,
            rec.get("app_proto", "OTHER"),
            src,
            dst,
            rec.get("tcp_flags") or "-",
            str(rec.get("length", 0)),
            str(info)[:90],
        )
    return table


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="NetScope CLI Packet Sniffer & Offline PCAP Analyzer (Scapy + Rich)"
    )
    parser.add_argument("-i", "--interface", help="Network interface name or IP to capture on")
    parser.add_argument("-f", "--filter", dest="bpf_filter", help="Optional BPF filter (e.g., 'tcp port 80', 'icmp')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = continuous)")
    parser.add_argument("-o", "--output", help="Optional path to save captured packets as .pcap")
    parser.add_argument("-r", "--read-pcap", help="Inspect an offline .pcap/.pcapng file instead of live sniffing")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    console = Console()
    args = parse_args(argv)
    analyzer = PacketAnalyzer()

    if args.bpf_filter:
        try:
            analyzer.validate_protocol_filter(bpf_filter=args.bpf_filter)
        except ValueError as e:
            console.print(f"[bold red]Invalid BPF filter:[/bold red] {e}")
            return 2

    if args.read_pcap:
        pcap_path = Path(args.read_pcap)
        if not pcap_path.exists():
            console.print(f"[bold red]File not found:[/bold red] {pcap_path}")
            return 1
        try:
            status = analyzer.inspect_pcap_bytes(pcap_path.read_bytes(), filename=pcap_path.name)
        except Exception as e:
            console.print(f"[bold red]Failed to inspect PCAP:[/bold red] {e}")
            return 1

        records = [
            {
                "timestamp": p.timestamp,
                "app_proto": p.protocol,
                "src_ip": p.src_ip,
                "dst_ip": p.dst_ip,
                "src_port": p.src_port,
                "dst_port": p.dst_port,
                "tcp_flags": p.tcp_flags,
                "length": p.length,
                "tls_sni": p.tls_sni,
                "http_info": p.http_info,
                "dns_qname": p.dns_qname,
                "summary": p.summary,
            }
            for p in reversed(status.recent_packets)
        ]
        console.print(build_packet_table(records, f"NetScope Offline PCAP Inspector — {pcap_path.name} ({status.stats.total_packets} packets)"))
        return 0

    supported, backend, reason = analyzer.detect_capture_capabilities()
    if not supported:
        console.print(
            Panel(
                f"[bold yellow]Live packet capture unavailable:[/bold yellow]\n{reason}\n\n"
                "[dim]Tip: Run elevated (sudo / Administrator) or install Npcap in WinPcap API-compatible mode, "
                "or inspect an offline capture using --read-pcap <file.pcap>.[/dim]",
                title="NetScope CLI Privilege Check",
                border_style="yellow",
            )
        )
        return 1

    iface = args.interface or traffic_monitor.get_auto_interface()
    try:
        clean_iface = analyzer.validate_interface_name(iface)
    except ValueError as e:
        console.print(f"[bold red]Invalid interface:[/bold red] {e}")
        return 2

    import scapy.all as scapy
    import scapy.utils as scapy_utils

    resolved_iface = analyzer._resolve_scapy_iface(clean_iface)
    captured_raw: List[Any] = []
    parsed_rows: List[dict] = []

    console.print(
        f"[bold cyan]NetScope CLI Sniffer[/bold cyan] | Interface: [green]{clean_iface}[/green] | "
        f"Backend: [magenta]{backend}[/magenta] | Filter: [yellow]{args.bpf_filter or 'NONE'}[/yellow] | "
        f"Press Ctrl+C to stop"
    )

    try:
        with Live(build_packet_table(parsed_rows, f"Live Capture ({clean_iface})"), console=console, refresh_per_second=4) as live:
            def _on_pkt(pkt: Any) -> None:
                dissected = analyzer._dissect_packet(pkt, iface_name=clean_iface)
                dissected["timestamp"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
                captured_raw.append(pkt)
                parsed_rows.append(dissected)
                live.update(build_packet_table(parsed_rows, f"Live Capture ({clean_iface}) — {len(parsed_rows)} packets"))

            sniff_kwargs: dict = {
                "iface": resolved_iface,
                "prn": _on_pkt,
                "store": False,
            }
            if args.count and args.count > 0:
                sniff_kwargs["count"] = args.count
            if args.bpf_filter:
                sniff_kwargs["filter"] = args.bpf_filter
            scapy.sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        console.print("\n[yellow]Capture interrupted by operator.[/yellow]")
    except Exception as e:
        console.print(f"\n[bold red]Capture error:[/bold red] {e}")
        return 1

    if args.output and captured_raw:
        out_path = Path(args.output)
        scapy_utils.wrpcap(str(out_path), captured_raw)
        console.print(f"[bold green]Saved {len(captured_raw)} packets to {out_path}[/bold green]")

    console.print(f"[bold green]Capture finished.[/bold green] Total packets captured: {len(captured_raw)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
