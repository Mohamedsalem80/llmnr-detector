#!/usr/bin/env python3
"""
LLMNR Attack Data Preprocessor

Extracts packet data from PCAP files using tshark and adds labels.
This is the Python equivalent of the following shell commands:

Clean traffic extraction:
    tshark -r Healthy_packets.pcapng -T fields \
        -e _ws.col.Protocol -e _ws.col.Info \
        -E quote=d -E header=y -E separator=, > clean_llmnr_final.csv
    sed -i '1s/$/,label/' clean_llmnr_final.csv
    sed -i '2,$s/$/,0/' clean_llmnr_final.csv

Attack traffic extraction:
    tshark -r attack_traffic.pcap -Y "smb || smb2 || ntlmssp" -T fields \
        -e _ws.col.Protocol -e _ws.col.Info \
        -E quote=d -E header=y -E separator=, > attack_llmnr_final.csv
    sed -i '1s/$/,label/' attack_llmnr_final.csv
    sed -i '2,$s/$/,1/' attack_llmnr_final.csv

Usage:
    # Extract from PCAP files
    python preprocessor.py --input capture.pcapng --output data.csv --label 0
    python preprocessor.py --input attack.pcap --output attack.csv --label 1 --filter "smb || smb2 || ntlmssp"
    
    # Add label to existing CSV (like sed commands)
    python preprocessor.py --add-label existing.csv --label 0
"""

import subprocess
import shutil
import argparse
import os
import platform


# Fields to extract for LLMNR detection agent
AGENT_FIELDS = [
    '_ws.col.Protocol',
    '_ws.col.Info',
    'ntlmssp',
    'ntlmssp.messagetype',
    'ntlmssp.negotiateextendedsessionsecurity',
    'ntlmssp.auth.username',
    'ntlmssp.auth.domain',
    'ntlmssp.auth.hostname',
    'ntlmssp.auth.ntresponse',
    'smb2.flags.signature'
]


def extract_from_pcap(pcap_path: str, output_csv: str, 
                      filter_expr: str = None, label: int = None) -> None:
    """
    Extract packet fields from PCAP file using tshark for LLMNR detection.
    
    Args:
        pcap_path: Path to input PCAP/PCAPNG file
        output_csv: Path to output CSV file
        filter_expr: Optional Wireshark display filter (e.g., "smb || smb2 || ntlmssp")
        label: Optional label to add (0 or 1). If None, no label column is added.
    """
    # Find tshark executable
    tshark_path = None
    
    # First check PATH
    if shutil.which('tshark'):
        tshark_path = 'tshark'
    # On Windows, check common installation locations
    elif platform.system() == 'Windows':
        common_paths = [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
            r"C:\Wireshark\tshark.exe"
        ]
        for path in common_paths:
            if os.path.exists(path):
                tshark_path = path
                break
    
    if not tshark_path:
        raise RuntimeError("tshark not found. Please install Wireshark from https://www.wireshark.org/download.html")
    
    # Build tshark command with all required fields
    cmd = [tshark_path, '-r', pcap_path, '-T', 'fields']
    
    # Add all fields to extract
    for field in AGENT_FIELDS:
        cmd.extend(['-e', field])
    
    # Add formatting options
    cmd.extend([
        '-E', 'quote=d',
        '-E', 'header=y', 
        '-E', 'separator=,'
    ])
    
    # Add filter if specified
    if filter_expr:
        cmd.extend(['-Y', filter_expr])
    
    print(f"Running: {' '.join(cmd)}")
    
    # Run tshark
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed: {result.stderr}")
    
    # Parse output
    lines = result.stdout.strip().split('\n')
    if len(lines) < 1:
        raise ValueError("No data extracted from PCAP")
    
    # Add label column if specified
    if label is not None:
        header = lines[0] + ',label'
        data_lines = [line + f',{label}' for line in lines[1:] if line.strip()]
    else:
        header = lines[0]
        data_lines = [line for line in lines[1:] if line.strip()]
    
    # Write CSV
    with open(output_csv, 'w', encoding='utf-8') as f:
        f.write(header + '\n')
        f.write('\n'.join(data_lines) + '\n')
    
    print(f"✓ Extracted {len(data_lines)} packets to {output_csv}")


def add_label_to_csv(csv_path: str, label: int) -> None:
    """
    Add label column to existing CSV file.
    Equivalent to:
        sed -i '1s/$/,label/' file.csv
        sed -i '2,$s/$/,{label}/' file.csv
    
    Args:
        csv_path: Path to CSV file
        label: Label value to add (0 or 1)
    """
    with open(csv_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    if len(lines) < 1:
        raise ValueError("CSV file is empty")
    
    # Add ",label" to header
    header = lines[0].rstrip('\n') + ',label\n'
    
    # Add ",{label}" to all data rows
    data_lines = [line.rstrip('\n') + f',{label}\n' for line in lines[1:]]
    
    # Write back
    with open(csv_path, 'w', encoding='utf-8') as f:
        f.write(header)
        f.writelines(data_lines)
    
    print(f"✓ Added label={label} to {len(data_lines)} rows in {csv_path}")


def main():
    parser = argparse.ArgumentParser(
        description='LLMNR Data Preprocessor - Extract PCAP to CSV with labels',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
---------
  # Extract clean traffic (all packets) with label 0
  python preprocessor.py -i Healthy_packets.pcapng -o clean_llmnr_final.csv -l 0

  # Extract attack traffic (filtered) with label 1  
  python preprocessor.py -i attack_traffic.pcap -o attack_llmnr_final.csv -l 1 \\
      -f "smb || smb2 || ntlmssp"

  # Add label to existing CSV file
  python preprocessor.py --add-label existing.csv -l 0

Equivalent shell commands:
--------------------------
  # Clean traffic
  tshark -r Healthy_packets.pcapng -T fields \\
      -e _ws.col.Protocol -e _ws.col.Info \\
      -E quote=d -E header=y -E separator=, > clean_llmnr_final.csv
  sed -i '1s/$/,label/' clean_llmnr_final.csv
  sed -i '2,$s/$/,0/' clean_llmnr_final.csv

  # Attack traffic
  tshark -r attack_traffic.pcap -Y "smb || smb2 || ntlmssp" -T fields \\
      -e _ws.col.Protocol -e _ws.col.Info \\
      -E quote=d -E header=y -E separator=, > attack_llmnr_final.csv
  sed -i '1s/$/,label/' attack_llmnr_final.csv
  sed -i '2,$s/$/,1/' attack_llmnr_final.csv
        """
    )
    
    # Input options
    parser.add_argument('-i', '--input', type=str, 
                        help='Input PCAP/PCAPNG file path')
    parser.add_argument('-o', '--output', type=str,
                        help='Output CSV file path')
    parser.add_argument('-f', '--filter', type=str, default=None,
                        help='Wireshark display filter (e.g., "smb || smb2 || ntlmssp")')
    parser.add_argument('-l', '--label', type=int, choices=[0, 1],
                        help='Label to add: 0=clean, 1=attack')
    
    # Alternative: add label to existing CSV
    parser.add_argument('--add-label', type=str, metavar='CSV_FILE',
                        help='Add label column to existing CSV file')
    
    args = parser.parse_args()
    
    # Mode 1: Add label to existing CSV
    if args.add_label:
        if args.label is None:
            parser.error("--add-label requires --label")
        add_label_to_csv(args.add_label, args.label)
        return
    
    # Mode 2: Extract from PCAP
    if args.input and args.output:
        extract_from_pcap(args.input, args.output, args.filter, args.label)
        return
    
    # No valid arguments
    parser.print_help()


if __name__ == "__main__":
    main()
