# AEGIS-2.4 — Passive 2.4 GHz RF Jamming & Wi-Fi Attack Detection Node

A low-cost, 100% passive dual-layer wireless intrusion and jamming detector built on an **ESP32-S3** and **nRF24L01+ PA/LNA**, featuring a live web-based **PPI Radar Dashboard** with real-time channel switching.

## Demo Video & Presentation
* **YouTube Demonstration:** [Watch on YouTube](https://www.youtube.com/watch?v=QJavKXaIKbk)
* **Presentation Slides:** [`presentation/AEGIS-2.4_CSE317.pptx`](presentation/AEGIS-2.4_CSE317.pptx)

## Key Features
* **Layer-1 RF Spectrum Sweep:** Scans 126 frequencies (`2400–2525 MHz`) at ~30 sweeps/sec via raw SPI register reads (`RPD > -64 dBm`) to detect wideband barrage jammers and narrowband interference.
* **Layer-2 Wi-Fi Management Frame Sniffer:** Inspects 802.11 Deauthentication, Disassociation, and Beacon frames in promiscuous mode to detect floods, extract attacker MACs, identify hardware vendors (OUI + spoofed-MAC detection), and estimate distance.
* **Live Tactical Radar UI (`192.168.4.1`):** Self-hosted HTML5 Canvas PPI radar with real-time Wi-Fi channel selection (`CH 1–13`) and an offline `#demo` simulation mode.

## Hardware Pinout (ESP32-S3 ↔ nRF24L01+)

| nRF24L01+ Pin | ESP32-S3 Pin | Function |
| :--- | :--- | :--- |
| `VCC` | `3V3` | 3.3V Regulated Power *(Do NOT connect to 5V)* |
| `GND` | `GND` | Common Ground |
| `CE` | `GPIO 1` | Chip Enable (RX Listen Control) |
| `CSN` | `GPIO 2` | SPI Chip Select (Active LOW) |
| `SCK` | `GPIO 42` | FSPI Serial Clock (8 MHz) |
| `MOSI` | `GPIO 41` | Master Out Slave In |
| `MISO` | `GPIO 47` | Master In Slave Out |
| `IRQ` | *Unconnected* | Unused |

## Quick Start
1. Flash `firmware/wifi_sigint_node/wifi_sigint_node.ino` to an **ESP32-S3** using Arduino IDE.
2. Connect to the hotspot **`AEGIS-2.4`** (password: **`diu12345`**).
3. Open **`http://192.168.4.1`** in any browser (or append **`#demo`** for offline UI preview).

## Team — CSE-317 (Fall 2026), Daffodil International University
* **Member 1:** [Name] (`[Student ID]`)
* **Member 2:** [Name] (`[Student ID]`)
