# 🛡️ LLMNR Attack Detector

<div align="center">

![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.20+-orange.svg)
![C++](https://img.shields.io/badge/C++-17-purple.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey.svg)

**AI-Powered Real-Time Detection of LLMNR Poisoning Attacks using LSTM Neural Networks**

[Features](#-features) • [Architecture](#-architecture) • [Installation](#-installation) • [Usage](#-usage) • [Model Training](#-model-training) • [Dataset](#-dataset)

</div>

---

## 📖 Overview

**LLMNR Attack Detector** is a comprehensive security tool that leverages deep learning to detect **Link-Local Multicast Name Resolution (LLMNR) poisoning attacks** in real-time. LLMNR poisoning is a man-in-the-middle attack technique commonly used by tools like [Responder](https://github.com/lgandx/Responder) to capture credentials on local networks.

This project combines:
- 🐍 **Python** for data extraction from PCAP files and model training
- 🧠 **LSTM Neural Networks** for sequential pattern recognition
- ⚡ **C++ Live Detector** for high-performance real-time packet analysis
- 📊 **Multi-platform datasets** covering Windows 7, 8, 10, 11, and Server 2012

---

## ✨ Features

### 🔍 Attack Detection
- **Real-time packet capture** using libpcap/Npcap
- **LSTM-based classification** with behavioral pattern analysis
- **Multi-protocol support**: LLMNR, SMB, NBNS, DNS, TCP/UDP
- **Attack logging** with timestamps and confidence scores

### 📊 Data Preprocessing
- **PCAP extraction**: Uses tshark to extract Protocol and Info fields
- **Label assignment**: Automatically adds binary labels (0=clean, 1=attack)
- **Filter support**: Apply Wireshark display filters during extraction
- **Cross-platform**: Works on Windows and Linux with tshark installed

### 🚀 Multiple Export Formats
- **TensorFlow Lite** for embedded/mobile deployment
- **ONNX** for cross-platform inference
- **Pure C++ weights** for zero-dependency deployment
- **SavedModel** for TensorFlow ecosystem integration

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        LLMNR Attack Detector                            │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐  │
│  │   Raw PCAP   │───▶│ Preprocessor │───▶│   Labeled CSV Dataset    │  │
│  │    Files     │    │   (tshark)   │    │  Protocol, Info, Label   │  │
│  └──────────────┘    └──────────────┘    └────────────┬─────────────┘  │
│                                                       │                 │
│                                                       ▼                 │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐  │
│  │   Exported   │◀───│    LSTM      │◀───│   Training (Notebook)    │  │
│  │    Model     │    │    Model     │    │  One-Hot + LSTM + Dense  │  │
│  └──────┬───────┘    └──────────────┘    └──────────────────────────┘  │
│         │                                                               │
│         ▼                                                               │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                     C++ Live Detector                             │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐   │  │
│  │  │   Npcap/    │  │   Packet    │  │    LSTM Inference +     │   │  │
│  │  │  libpcap    │─▶│   Parser    │─▶│   Attack Classification │   │  │
│  │  └─────────────┘  └─────────────┘  └─────────────────────────┘   │  │
│  └──────────────────────────────────────────────────────────────────┘  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
llmnr-detector/
├── 📂 src/llmnr_detector/           # Python source code
│   ├── preprocessor.py              # PCAP to CSV extraction (tshark wrapper)
│   ├── exporter.py                  # Model export utilities (TFLite, ONNX, C++)
│   └── project_final_FF.ipynb       # Training notebook with EDA & model development
│
├── 📂 data/                         # Processed CSV datasets
│   ├── w7/                          # Windows 7 data
│   ├── w8/                          # Windows 8 data  
│   ├── w10/                         # Windows 10 data
│   ├── w11/                         # Windows 11 data
│   └── ws12/                        # Windows Server 2012 data
│
├── 📂 raw/                          # Raw PCAP/PCAPNG capture files
│   ├── w7/attack_traffic.pcap       # Attack scenarios
│   ├── w10/salem_clean_packets.pcapng
│   └── ...
│
├── 📂 models/                       # Trained Keras models
│   └── lstm_llmnr_model_final.keras
│
├── 📂 npcap-sdk/                    # Npcap SDK for Windows packet capture
│
├── 📄 live_detector.cpp             # C++ real-time detection application
├── 📄 llmnr_lstm_model_weights.json # Exported model weights for C++
├── 📄 encoder_vocabulary.json       # One-hot encoder vocabulary
├── 📄 llmnr_lstm_model.tflite       # TensorFlow Lite model
├── 📄 llmnr_lstm_model_quantized.tflite  # Quantized TFLite model
├── 📄 json.hpp                      # nlohmann/json header for C++
└── 📄 pyproject.toml                # Python project configuration
```

---

## 💻 Installation

### Prerequisites

- **Python 3.11+**
- **Poetry** (recommended) or pip
- **C++17 compatible compiler** (for live detector)
- **Npcap** (Windows) or **libpcap** (Linux)

### Python Environment Setup

```bash
# Clone the repository
git clone https://github.com/Mohamedsalem80/llmnr-detector.git
cd llmnr-detector

# Install dependencies using Poetry
poetry install

# Or using pip
pip install tensorflow pandas numpy matplotlib seaborn scikit-learn
```

### C++ Live Detector Setup

#### Windows (with Npcap SDK included)

```powershell
# Install Npcap from https://npcap.com/#download
# Ensure to install with "WinPcap API-compatible Mode" enabled

# Compile with MinGW-w64
g++ -std=c++17 -O3 live_detector.cpp -o llmnr_detector.exe `
    -I./npcap-sdk/Include `
    -L./npcap-sdk/Lib/x64 `
    -lwpcap -lws2_32
```

#### Linux

```bash
# Install libpcap development files
sudo apt-get install libpcap-dev

# Compile
g++ -std=c++17 -O3 live_detector.cpp -o llmnr_detector -lpcap -lpthread
```

---

## 🚀 Usage

### Real-Time Attack Detection (C++)

```bash
# Run the detector (requires administrator/root privileges)
sudo ./llmnr_detector   # Linux
.\llmnr_detector.exe    # Windows (Run as Administrator)
```

**Interactive Menu:**
```
============================================================
              Welcome to LLMNR Attack Detector
============================================================
        1. LLMNR Attack Detection (AI-Powered)
        2. Packet Sniffing & Logging
        3. Exit
____________________________________________________________
```

**Detection Output Example:**
```
[!] ATTACK DETECTED!
    Time: 2025-12-20 14:23:45
    Source: 192.168.1.100:5355
    Dest: 192.168.1.50:5355
    Protocol: LLMNR
    Info: Standard query response 0x1a2b wpad A 192.168.1.100
    Confidence: 94.32%
```

### Data Preprocessing (Python)

The preprocessor is a Python wrapper around tshark that extracts data and adds labels.

```bash
# Extract clean traffic with label 0
python -m llmnr_detector.preprocessor \
    -i raw/w10/salem_clean_packets.pcapng \
    -o data/w10/clean_llmnr_final.csv \
    -l 0

# Extract attack traffic with filter and label 1
python -m llmnr_detector.preprocessor \
    -i raw/w7/attack_traffic.pcap \
    -o data/w7/attack_llmnr_final.csv \
    -l 1 \
    -f "smb || smb2 || ntlmssp"

# Add label to existing CSV file (like sed command)
python -m llmnr_detector.preprocessor \
    --add-label existing.csv \
    -l 0
```

### Model Export (Python)

```python
from llmnr_detector.exporter import export_all_formats
from tensorflow import keras

# Load trained model
model = keras.models.load_model('models/lstm_llmnr_model_final.keras')

# Export to all formats
export_all_formats(model, 'llmnr_lstm_model')
```

---

## 🧠 Model Training

The LSTM model is trained using the Jupyter notebook at [src/llmnr_detector/project_final_FF.ipynb](src/llmnr_detector/project_final_FF.ipynb).

### Training Pipeline

1. **Data Loading**: Load CSV files with Protocol, Info, and Label columns
2. **One-Hot Encoding**: Encode protocol and info fields into numerical vectors
3. **Model Architecture**:
   ```
   Input (One-Hot) → LSTM (units=N) → Dense (ReLU) → Dense (Sigmoid) → Output
   ```
4. **Training**: Binary cross-entropy loss with early stopping
5. **Export**: Convert to TFLite and C++ weights

### Input Data Format

| Column | Description | Example |
|--------|-------------|----------|
| `_ws.col.Protocol` | Protocol name from Wireshark | `SMB2`, `TCP`, `NTLMSSP` |
| `_ws.col.Info` | Packet info string | `Session Setup Request, NTLMSSP_AUTH` |
| `label` | Binary classification | `0` (clean) or `1` (attack) |

---

## 📊 Dataset

### Data Extraction from PCAP Files

Raw packet captures are converted to CSV format using **tshark** (Wireshark CLI). The extracted data contains only Protocol and Info columns with binary labels.

#### Extract Clean Traffic (All Packets)
```bash
tshark -r Healthy_packets.pcapng -T fields \
    -e _ws.col.Protocol -e _ws.col.Info \
    -E quote=d -E header=y -E separator=, > clean_llmnr_final.csv
```

#### Extract Attack Traffic (SMB/NTLM Focused)
```bash
tshark -r attack_traffic.pcap -Y "smb || smb2 || ntlmssp" -T fields \
    -e _ws.col.Protocol -e _ws.col.Info \
    -E quote=d -E header=y -E separator=, > attack_llmnr_final.csv
```

#### Add Labels to CSV Files
```bash
# Add label column header and 0 (clean) to all data rows
sed -i '1s/$/,label/' clean_llmnr_final.csv
sed -i '2,$s/$/,0/' clean_llmnr_final.csv

# Add label column header and 1 (attack) to all data rows
sed -i '1s/$/,label/' attack_llmnr_final.csv
sed -i '2,$s/$/,1/' attack_llmnr_final.csv
```

#### Resulting CSV Format
```csv
_ws.col.Protocol,_ws.col.Info,label
"HTTP","GET / HTTP/1.1 , NTLMSSP_NEGOTIATE",1
"HTTP","HTTP/1.1 401 Unauthorized , NTLMSSP_CHALLENGE (text/html)",1
"HTTP","GET / HTTP/1.1 , NTLMSSP_AUTH, User: \Mina Magdy Ezzat Ramzy",1
```

### Data Sources

| Dataset | Clean Packets | Attack Packets | Source |
|---------|--------------|----------------|--------|
| Windows 7 | ✅ | ✅ | Lab environment |
| Windows 8 | ✅ | ✅ | Lab environment |
| Windows 10 | ✅ | - | Lab environment |
| Windows 11 | - | ✅ | Lab environment |
| Windows Server 2012 | - | ✅ | Lab environment |

### Attack Scenarios

Attacks were generated using [Responder](https://github.com/lgandx/Responder) to poison LLMNR queries and capture:
- **LLMNR poisoned responses** (attacker responding to name resolution queries)
- **SMB/NTLM credential capture** (victim connecting to attacker's SMB share)

### Labels

| Label | Description |
|-------|-------------|
| 0 | Clean - Normal network traffic |
| 1 | Attack - SMB/NTLM credential capture traffic |

---

## 🛠️ Dependencies

### Python
```toml
tensorflow >= 2.20.0
pandas >= 2.3.3
numpy >= 2.3.5
matplotlib >= 3.10.7
seaborn >= 0.13.2
scikit-learn >= 1.7.2
```

### C++
- **nlohmann/json** (included as `json.hpp`)
- **Npcap SDK** (included for Windows)
- **libpcap** (Linux)
---
