"""
LLMNR Attack Detection Web App
===============================
Flask web application for uploading CSV files and detecting LLMNR attacks.

Usage:
    python web_app.py
"""

import os
import tempfile
import shutil
import platform
from pathlib import Path

import pandas as pd
from flask import Flask, flash, redirect, render_template, request, url_for, send_from_directory

from agent import AGENT_FEATURES, create_detector
from preprocessor_pcap import extract_from_pcap

# Initialize Flask app
app = Flask(__name__)
app.secret_key = 'llmnr-detector-secret-key'  # Change in production

# Create detector instance
detector = create_detector()


def check_tshark_available():
    """Check if tshark is available on the system."""
    # First check PATH
    if shutil.which('tshark'):
        return True
    
    # On Windows, check common installation locations
    if platform.system() == 'Windows':
        common_paths = [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
            r"C:\Wireshark\tshark.exe"
        ]
        for path in common_paths:
            if os.path.exists(path):
                return True
    
    return False


@app.route('/')
def index():
    """Render the upload page."""
    return render_template('index.html')


@app.route('/upload', methods=['POST'])
def upload_file():
    """Handle file upload and detection."""
    if 'file' not in request.files:
        flash('No file part')
        return redirect(url_for('index'))

    file = request.files['file']
    if file.filename == '':
        flash('No selected file')
        return redirect(url_for('index'))

    # Check file extension
    file_ext = Path(file.filename).suffix.lower()
    is_windows = platform.system() == 'Windows'
    
    # Allow PCAP files on Windows if tshark is available
    if is_windows and not check_tshark_available():
        allowed_extensions = {'.csv'}  # Only CSV on Windows without tshark
        if file_ext not in allowed_extensions:
            flash('PCAP processing requires Wireshark/tshark. Please install Wireshark from https://www.wireshark.org/download.html and ensure tshark is in your PATH, or use CSV files.')
            return redirect(url_for('index'))
    else:
        allowed_extensions = {'.csv', '.pcap', '.pcapng'}
        if file_ext not in allowed_extensions:
            flash('Please upload a CSV, PCAP, or PCAPNG file')
            return redirect(url_for('index'))

    try:
        # Save uploaded file temporarily
        with tempfile.NamedTemporaryFile(mode='w+b', suffix=file_ext, delete=False) as temp_file:
            file.save(temp_file.name)
            temp_input_path = temp_file.name

        # Process based on file type
        if file_ext == '.csv':
            # Direct CSV processing
            csv_path = temp_input_path
        else:
            # PCAP processing - convert to CSV first
            if not check_tshark_available():
                os.unlink(temp_input_path)
                if platform.system() == 'Windows':
                    flash('PCAP processing requires Wireshark. Please download and install Wireshark from https://www.wireshark.org/download.html, then restart your command prompt and try again.')
                else:
                    flash('PCAP processing requires tshark (Wireshark). Please install Wireshark from https://www.wireshark.org/download.html')
                return redirect(url_for('index'))
            
            csv_path = temp_input_path + '.csv'
            try:
                # Extract packet data from PCAP (no label, we'll detect attacks)
                extract_from_pcap(temp_input_path, csv_path, filter_expr="smb || smb2 || ntlmssp || llmnr")
            except Exception as e:
                os.unlink(temp_input_path)
                flash(f'Failed to process PCAP file: {str(e)}')
                return redirect(url_for('index'))

        # Load and validate CSV
        df = pd.read_csv(csv_path, on_bad_lines='skip')
        df = df.fillna(0)

        # Check required columns (be more lenient for PCAP files)
        missing_cols = [col for col in AGENT_FEATURES if col not in df.columns]
        if missing_cols and file_ext == '.csv':
            # For CSV files, require all columns
            flash(f'Missing required columns: {", ".join(missing_cols)}')
            os.unlink(temp_input_path)
            if csv_path != temp_input_path:
                os.unlink(csv_path)
            return redirect(url_for('index'))
        elif missing_cols and file_ext in {'.pcap', '.pcapng'}:
            # For PCAP files, add missing columns with empty values
            for col in missing_cols:
                df[col] = ''
            print(f"Warning: Added missing columns to PCAP data: {missing_cols}")

        # Run detection
        predictions, confidence, details = detector.detect(df)

        # Prepare results
        total_packets = len(df)
        attacks_detected = int(predictions.sum())
        clean_packets = total_packets - attacks_detected

        # Get attack packets details
        attack_packets = []
        for i, pred in enumerate(predictions):
            if pred == 1:
                packet_info = {
                    'index': i,
                    'protocol': str(df.iloc[i].get('_ws.col.Protocol', 'N/A')),
                    'info': str(df.iloc[i].get('_ws.col.Info', 'N/A')),
                    'confidence': float(confidence[i]),
                    'rules_triggered': details[i].get('rules_triggered', [])
                }
                attack_packets.append(packet_info)

        # Clean up temp files
        os.unlink(temp_input_path)
        if csv_path != temp_input_path:
            os.unlink(csv_path)

        return render_template('results.html',
                             total_packets=total_packets,
                             attacks_detected=attacks_detected,
                             clean_packets=clean_packets,
                             attack_packets=attack_packets,
                             file_type=file_ext.upper()[1:])  # Remove the dot

    except Exception as e:
        flash(f'Error processing file: {str(e)}')
        return redirect(url_for('index'))


@app.route('/download/<filename>')
def download_file(filename):
    """Serve executable files for download."""
    # Path to the executables (assuming they are in the project root)
    project_root = Path(app.root_path).parent.parent
    file_path = project_root / filename
    
    if file_path.exists():
        return send_from_directory(str(file_path.parent), filename, as_attachment=True)
    else:
        flash('File not found')
        return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)