# AetherSniff: Network Packet Sniffer & Protocol Analyzer

AetherSniff is a beginner-friendly, fully working web application for packet capturing, decoding, analysis, and network protocol education. It is written in pure JavaScript, HTML5, and CSS3, and runs completely in the browser with **zero configuration or external dependencies**.

Windows local environments often present setup barriers for packet capture projects (requiring administrator access, raw socket configurations, and external packet-capture drivers like Npcap/WinPcap). AetherSniff avoids these obstacles by combining a **high-fidelity network traffic simulator** with an **educational binary parser** and **Wireshark-compatible PCAP handler**, making it completely robust and instantly functional.

---

## 🚀 How to Run the Project

Since AetherSniff is built using standard client-side technologies, there is no installation or build step.

### Option A: Open directly in your Web Browser (Easiest)
1. Navigate to the project directory: `C:\Users\Apex Computer\.gemini\antigravity\scratch\packet_analyzer`
2. Double-click the `index.html` file to open it in Google Chrome, Microsoft Edge, Firefox, or any modern web browser.

### Option B: Run via a local server (Recommended for full file API compatibility)
If you have Python or Node installed, you can serve it locally:
- **Python**: Run `python -m http.server 8000` in the directory, then navigate to `http://localhost:8000`.
- **Node.js**: Install a static server via `npm install -g serve` and run `serve .`, then navigate to `http://localhost:3000`.

---

## 🛠️ Project Architecture

The codebase is modular, clean, and highly documented. Here is the structure of the files:

*   **`index.html`**: The UI frame. Features a Single Page Application layout divided into four views: Sniffer Dashboard, Analytics Center, Packet Builder, and Study Guide.
*   **`styles.css`**: Design stylesheet. Uses premium dark mode aesthetics, glassmorphism panel containers, micro-interactions, responsive grids, and customized scrollbars.
*   **`packet-parser.js`**: Core protocol parsing engine. Reads raw `Uint8Array` bytes and decodes:
    *   *Layer 2 (Data Link)*: Ethernet II (MAC addresses, EtherType).
    *   *Layer 3 (Network)*: ARP (opcodes, IPs/MACs), IPv4/IPv6 (version, header length, TTL, protocol type, source/dest IPs).
    *   *Layer 4 (Transport)*: TCP (ports, sequence/acknowledgment, flags, window size), UDP (ports, length), ICMP/ICMPv6 (ping requests/replies, dest unreachable).
    *   *Layer 7 (Application)*: DNS (queries, answers, transaction IDs, flags), HTTP (requests, response lines, headers, body).
    *   *Byte-Offset Mapping*: Crucially, the parser logs the exact start/end indices of every header field. This enables the UI to highlight the corresponding bytes in the hex dump when hovered.
*   **`pcap-handler.js`**: Binary capture file handler.
    *   *PCAP Reader*: Decodes standard `.pcap` files. Handles both big-endian (`0xa1b2c3d4`) and little-endian (`0xd4c3b2a1`) files, allowing you to drag-and-drop Wireshark captures directly.
    *   *PCAP Writer*: Packets captured or created in the dashboard can be downloaded as standard `.pcap` binary blobs. You can import these directly into Wireshark, verifying that our packet generation is fully working.
*   **`packet-simulator.js`**: Low-level packet constructor. Generates realistic, varying binary traffic streams representing real-world devices (Gateway, Local PC, Smart TV, external DNS and Web servers).
*   **`canvas-charts.js`**: Custom gradient charts (scrolling Line charts, Doughnut charts, and Bar charts) written using HTML5 Canvas APIs, ensuring high performance.
*   **`app.js`**: Central application state manager. Operates the playback timer, binds table selections, triggers hex-highlight hovers, and compiles custom forms in the Packet Builder.

---

## 📖 Key Networking Concepts Taught by AetherSniff

AetherSniff is designed to make network engineering concepts tangible:

1.  **Encapsulation**: Expand the protocol tree to see how headers wrap around each other. The Ethernet II frame wraps the IP packet, which wraps the TCP segment, which wraps the HTTP text payload.
2.  **Hex Dump Representation**: Computer network interfaces transmit data as raw binary voltage changes. In software, we represent these as hexadecimal values (pairs of numbers from `00` to `FF` representing 8 bits / 1 byte). Hover over fields like **TCP Flags** or **Source IP** to see exactly how those human-readable values map to raw hex bytes.
3.  **The TCP 3-Way Handshake**: In the stream, you will observe the pattern `SYN` ➔ `SYN, ACK` ➔ `ACK`. Trace the sequence and acknowledgment numbers to see how TCP builds a stateful, reliable connection.
4.  **ARP Cache Resolution**: Watch ARP request broadcasts (`Who has 192.168.1.1? Tell 192.168.1.105`) and corresponding replies. Notice how Layer 2 uses MAC addresses (physical hardware addresses) to route data locally, while Layer 3 uses IP addresses (logical addresses) globally.
