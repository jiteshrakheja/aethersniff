/**
 * app.js
 * Core application controller. Coordinates UI views, manages packet capture logs,
 * runs the live traffic generator interval, updates canvas charts, binds hex-highlight hover events,
 * handles PCAP import/export, and runs the packet builder compiler.
 */

// Application State
const App = {
  packets: [],            // Array of: { index, timestamp (ms), data (Uint8Array), parsed (Object) }
  filteredPackets: [],    // Packets that match current search/filters
  selectedPacket: null,   // Currently inspected packet
  
  isCapturing: false,     // Capture status
  captureIntervalId: null,// Interval ID for generator
  speed: 3,               // Packets per second (1 to 10)
  
  // Interface selection
  selectedInterface: 'eth0',

  // Charts data history
  chartHistory: Array.from({ length: 20 }, () => ({ pps: 0, bps: 0 })),
  packetsInLastSecond: 0,
  bytesInLastSecond: 0,
  analyticsIntervalId: null,

  // Protocol distribution counter
  protocolCounts: { TCP: 0, UDP: 0, ICMP: 0, DNS: 0, HTTP: 0, ARP: 0 },
  // IP bandwidth tracker
  ipBytes: {},

  init() {
    this.setupNavigation();
    this.setupControls();
    this.setupImportExport();
    this.setupPacketBuilder();
    this.startAnalyticsTimer();
    
    // Initial draw of charts (draw empty state)
    this.updateCharts();
  },

  // Switch between tabs
  setupNavigation() {
    const tabs = document.querySelectorAll('.tab-btn');
    tabs.forEach(tab => {
      tab.addEventListener('click', () => {
        // Toggle tabs active state
        tabs.forEach(t => t.classList.remove('active'));
        tab.classList.add('active');

        // Toggle panel visibility
        const targetId = tab.getAttribute('data-target');
        document.querySelectorAll('.view-panel').forEach(panel => {
          panel.classList.remove('active');
        });
        document.getElementById(targetId).classList.add('active');

        // Redraw charts if entering Analytics tab
        if (targetId === 'analytics-view') {
          // Allow DOM to layout canvas before drawing
          setTimeout(() => this.updateCharts(), 50);
        }
      });
    });
  },

  // Sniffer start/stop, clear, speed, search, protocol filters
  setupControls() {
    const startBtn = document.getElementById('start-btn');
    const stopBtn = document.getElementById('stop-btn');
    const clearBtn = document.getElementById('clear-btn');
    const speedRange = document.getElementById('speed-range');
    const speedVal = document.getElementById('speed-val');
    const searchBar = document.getElementById('search-bar');
    const statusLed = document.getElementById('status-led');
    const statusText = document.getElementById('status-text');
    const interfaceSelect = document.getElementById('interface-select');

    interfaceSelect.addEventListener('change', (e) => {
      this.selectedInterface = e.target.value;
    });

    startBtn.addEventListener('click', () => {
      this.isCapturing = true;
      startBtn.style.display = 'none';
      stopBtn.style.display = 'inline-flex';
      statusLed.classList.add('active');
      statusText.textContent = 'Capturing...';
      
      this.startCaptureInterval();
    });

    stopBtn.addEventListener('click', () => {
      this.isCapturing = false;
      stopBtn.style.display = 'none';
      startBtn.style.display = 'inline-flex';
      statusLed.classList.remove('active');
      statusText.textContent = 'Stopped';
      
      clearInterval(this.captureIntervalId);
    });

    clearBtn.addEventListener('click', () => {
      this.packets = [];
      this.filteredPackets = [];
      this.selectedPacket = null;
      this.protocolCounts = { TCP: 0, UDP: 0, ICMP: 0, DNS: 0, HTTP: 0, ARP: 0 };
      this.ipBytes = {};
      
      document.getElementById('packet-list').innerHTML = '';
      document.getElementById('packet-count-badge').textContent = '0 packets';
      
      document.getElementById('tree-container').innerHTML = `
        <div style="padding: 20px; text-align: center; color: var(--text-muted); font-size: 13px;">
          Select a packet from the table above to view structured header decodes.
        </div>`;
      
      document.getElementById('hex-viewport').innerHTML = `
        <div style="text-align: center; color: var(--text-muted); padding-top: 40px; font-size: 13px;">
          Raw bytes will render in hexadecimal and ASCII. Hover decoded headers to trace field bytes.
        </div>`;

      this.updateKPIs();
      this.updateCharts();
    });

    speedRange.addEventListener('input', (e) => {
      this.speed = parseInt(e.target.value);
      speedVal.textContent = `${this.speed}/s`;
      if (this.isCapturing) {
        // Restart interval with new speed
        clearInterval(this.captureIntervalId);
        this.startCaptureInterval();
      }
    });

    searchBar.addEventListener('input', () => {
      this.filterAndRenderPackets();
    });

    // Protocol checkboxes
    const checkboxes = ['filter-tcp', 'filter-udp', 'filter-icmp', 'filter-dns', 'filter-http', 'filter-arp'];
    checkboxes.forEach(id => {
      document.getElementById(id).addEventListener('change', () => {
        this.filterAndRenderPackets();
      });
    });
  },

  // Setup PCAP File importing and exporting
  setupImportExport() {
    const fileInput = document.getElementById('pcap-file-input');
    const importTrigger = document.getElementById('import-trigger');
    const exportBtn = document.getElementById('export-btn');

    importTrigger.addEventListener('click', () => fileInput.click());

    fileInput.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;

      const reader = new FileReader();
      reader.onload = (event) => {
        try {
          const buffer = event.target.result;
          const result = PcapHandler.read(buffer);
          
          // Clear current capture log
          document.getElementById('clear-btn').click();
          
          // Import packets
          result.packets.forEach((p, idx) => {
            const parsed = PacketParser.parse(p.data);
            const packetObj = {
              index: idx + 1,
              timestamp: p.timestamp,
              data: p.data,
              parsed: parsed
            };

            this.packets.push(packetObj);
            
            // Update stats
            this.protocolCounts[parsed.summary.protocol] = (this.protocolCounts[parsed.summary.protocol] || 0) + 1;
            const src = parsed.summary.src;
            const len = p.data.length;
            if (src && src.includes('.')) { // only track IP addresses, skip MACs
              this.ipBytes[src] = (this.ipBytes[src] || 0) + len;
            }
          });

          this.filterAndRenderPackets();
          this.updateKPIs();
          this.updateCharts();
          
          alert(`Successfully imported ${result.packets.length} packets from PCAP file.`);
        } catch (err) {
          alert('Failed to parse PCAP file: ' + err.message);
        }
      };
      reader.readAsArrayBuffer(file);
    });

    exportBtn.addEventListener('click', () => {
      if (this.packets.length === 0) {
        alert('No packets captured to export!');
        return;
      }
      
      const blob = PcapHandler.write(this.packets);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aethersniff_capture_${Date.now()}.pcap`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    });
  },

  // Setup live constructor form and validation
  setupPacketBuilder() {
    const buildProto = document.getElementById('build-proto');
    const tcpUdpRow = document.getElementById('build-tcp-udp-row');
    const tcpFlagsGroup = document.getElementById('build-tcp-flags-group');
    const icmpRow = document.getElementById('build-icmp-row');
    const injectBtn = document.getElementById('inject-btn');
    const form = document.getElementById('packet-builder-form');

    // Toggle fields depending on protocol selected
    buildProto.addEventListener('change', (e) => {
      const proto = e.target.value;
      if (proto === 'TCP') {
        tcpUdpRow.style.display = 'grid';
        tcpFlagsGroup.style.display = 'block';
        icmpRow.style.display = 'none';
      } else if (proto === 'UDP') {
        tcpUdpRow.style.display = 'grid';
        tcpFlagsGroup.style.display = 'none';
        icmpRow.style.display = 'none';
      } else if (proto === 'ICMP') {
        tcpUdpRow.style.display = 'none';
        tcpFlagsGroup.style.display = 'none';
        icmpRow.style.display = 'grid';
      }
      this.recompileBuilderPacket();
    });

    // Recompile on inputs change
    form.querySelectorAll('input, select').forEach(element => {
      element.addEventListener('input', () => this.recompileBuilderPacket());
    });

    injectBtn.addEventListener('click', () => {
      const packetData = this.compileCustomPacket();
      if (!packetData) return;

      const parsed = PacketParser.parse(packetData);
      const packetObj = {
        index: this.packets.length + 1,
        timestamp: Date.now(),
        data: packetData,
        parsed: parsed
      };

      this.packets.push(packetObj);
      this.packetsInLastSecond++;
      this.bytesInLastSecond += packetData.length;

      // Update statistics
      this.protocolCounts[parsed.summary.protocol] = (this.protocolCounts[parsed.summary.protocol] || 0) + 1;
      const src = parsed.summary.src;
      if (src && src.includes('.')) {
        this.ipBytes[src] = (this.ipBytes[src] || 0) + packetData.length;
      }

      this.filterAndRenderPackets();
      this.updateKPIs();
      
      // Auto select the newly injected packet and scroll to bottom
      setTimeout(() => {
        const rows = document.querySelectorAll('.packet-row');
        if (rows.length > 0) {
          const lastRow = rows[rows.length - 1];
          lastRow.click();
          lastRow.scrollIntoView({ behavior: 'smooth' });
        }
      }, 50);

      // Flash success notification visually on button
      const oldText = injectBtn.textContent;
      injectBtn.textContent = '✅ Packet Injected Successfully!';
      injectBtn.style.backgroundColor = 'var(--color-http)';
      setTimeout(() => {
        injectBtn.textContent = oldText;
        injectBtn.style.backgroundColor = '';
      }, 1500);
    });

    // Initial compile
    this.recompileBuilderPacket();
  },

  // Helper to compile from Form Inputs
  compileCustomPacket() {
    try {
      const proto = document.getElementById('build-proto').value;
      const srcMac = document.getElementById('build-src-mac').value.split(':').map(h => parseInt(h, 16));
      const dstMac = document.getElementById('build-dst-mac').value.split(':').map(h => parseInt(h, 16));
      const srcIp = document.getElementById('build-src-ip').value.split('.').map(Number);
      const dstIp = document.getElementById('build-dst-ip').value.split('.').map(Number);
      
      // Validations
      if (srcMac.length !== 6 || dstMac.length !== 6 || srcMac.some(isNaN) || dstMac.some(isNaN)) {
        throw new Error('Invalid MAC address length or format.');
      }
      if (srcIp.length !== 4 || dstIp.length !== 4 || srcIp.some(isNaN) || dstIp.some(isNaN)) {
        throw new Error('Invalid IP address length or format.');
      }

      // Format payload string (resolve escapes like \r, \n)
      let payloadStr = document.getElementById('build-payload').value;
      payloadStr = payloadStr.replace(/\\r/g, '\r').replace(/\\n/g, '\n');
      const payloadBytes = new TextEncoder().encode(payloadStr);

      let transportHeaderLen = 20; // TCP default
      if (proto === 'UDP') transportHeaderLen = 8;
      else if (proto === 'ICMP') transportHeaderLen = 8;

      const totalLen = 14 + 20 + transportHeaderLen + payloadBytes.length;
      const packet = new Uint8Array(totalLen);

      // 1. Layer 2: Ethernet II (write MACs & Type 0x0800 for IP)
      packet.set(dstMac, 0);
      packet.set(srcMac, 6);
      PacketSimulator.writeUint16(packet, 12, 0x0800);

      // 2. Layer 3: IPv4 Header
      let ipProto = 6; // TCP
      if (proto === 'UDP') ipProto = 17;
      else if (proto === 'ICMP') ipProto = 1;

      PacketSimulator.writeIPv4Header(packet, 14, new Uint8Array(srcIp), new Uint8Array(dstIp), ipProto, transportHeaderLen + payloadBytes.length);

      // 3. Layer 4: Transport Header
      const offset = 34; // 14 + 20
      if (proto === 'TCP') {
        const srcPort = parseInt(document.getElementById('build-src-port').value);
        const dstPort = parseInt(document.getElementById('build-dst-port').value);
        
        PacketSimulator.writeUint16(packet, offset, srcPort);
        PacketSimulator.writeUint16(packet, offset + 2, dstPort);
        PacketSimulator.writeUint32(packet, offset + 4, 100); // Sequence
        PacketSimulator.writeUint32(packet, offset + 8, 200); // Acknowledgment
        packet[offset + 12] = 5 << 4; // Data offset (5 words = 20 bytes)
        
        // Flags compilation
        let flags = 0;
        if (document.getElementById('build-flag-syn').checked) flags |= 0x02;
        if (document.getElementById('build-flag-ack').checked) flags |= 0x10;
        if (document.getElementById('build-flag-psh').checked) flags |= 0x08;
        if (document.getElementById('build-flag-fin').checked) flags |= 0x01;
        if (document.getElementById('build-flag-rst').checked) flags |= 0x04;
        packet[offset + 13] = flags;

        PacketSimulator.writeUint16(packet, offset + 14, 64240); // Window
        PacketSimulator.writeUint16(packet, offset + 16, 0); // Checksum
        PacketSimulator.writeUint16(packet, offset + 18, 0); // Urgent

        // Write Payload
        packet.set(payloadBytes, offset + 20);

        // TCP Checksum calculation with Pseudo-Header
        const pseudoHeader = new Uint8Array(12);
        pseudoHeader.set(packet.subarray(26, 34), 0); // Src/Dst IPs
        pseudoHeader[9] = 6; // Protocol TCP
        PacketSimulator.writeUint16(pseudoHeader, 10, 20 + payloadBytes.length);

        let pseudoSum = 0;
        for (let i = 0; i < 12; i += 2) {
          pseudoSum += (pseudoHeader[i] << 8) | pseudoHeader[i + 1];
        }
        const chk = PacketSimulator.checksum(packet, offset, 20 + payloadBytes.length, pseudoSum);
        PacketSimulator.writeUint16(packet, offset + 16, chk);
      } 
      else if (proto === 'UDP') {
        const srcPort = parseInt(document.getElementById('build-src-port').value);
        const dstPort = parseInt(document.getElementById('build-dst-port').value);

        PacketSimulator.writeUint16(packet, offset, srcPort);
        PacketSimulator.writeUint16(packet, offset + 2, dstPort);
        PacketSimulator.writeUint16(packet, offset + 4, 8 + payloadBytes.length);
        PacketSimulator.writeUint16(packet, offset + 6, 0); // Checksum (optional)

        packet.set(payloadBytes, offset + 8);
      } 
      else if (proto === 'ICMP') {
        const type = parseInt(document.getElementById('build-icmp-type').value);
        packet[offset] = type;
        packet[offset + 1] = 0; // Code
        PacketSimulator.writeUint16(packet, offset + 2, 0); // Checksum
        PacketSimulator.writeUint16(packet, offset + 4, 0x55aa); // ID
        PacketSimulator.writeUint16(packet, offset + 6, 1); // Seq

        packet.set(payloadBytes, offset + 8);

        // ICMP Checksum
        const chk = PacketSimulator.checksum(packet, offset, 8 + payloadBytes.length);
        PacketSimulator.writeUint16(packet, offset + 2, chk);
      }

      return packet;
    } catch (e) {
      console.error(e);
      return null;
    }
  },

  // Updates the live hex view in Packet Builder tab
  recompileBuilderPacket() {
    const packetData = this.compileCustomPacket();
    const viewport = document.getElementById('builder-hex-viewport');
    
    if (packetData) {
      this.renderHexDump(viewport, packetData);
    } else {
      viewport.innerHTML = '<div style="color: #ef4444; padding: 20px; text-align: center;">Error compiling packet. Check fields format.</div>';
    }
  },

  // Start live simulator interval loop
  startCaptureInterval() {
    const intervalMs = 1000 / this.speed;
    this.captureIntervalId = setInterval(() => {
      // 1. Generate packet
      const rawBytes = PacketSimulator.generateRandomPacket();
      
      // 2. Parse packet
      const parsed = PacketParser.parse(rawBytes);

      // 3. Create packet log object
      const packetObj = {
        index: this.packets.length + 1,
        timestamp: Date.now(),
        data: rawBytes,
        parsed: parsed
      };

      // 4. Record to memory log
      this.packets.push(packetObj);
      this.packetsInLastSecond++;
      this.bytesInLastSecond += rawBytes.length;

      // Keep logs size clean (avoid crashing browser over hours)
      if (this.packets.length > 500) {
        const removed = this.packets.shift();
        // Remove removed packet statistics from counters
        this.protocolCounts[removed.parsed.summary.protocol]--;
        const src = removed.parsed.summary.src;
        if (src && src.includes('.')) {
          this.ipBytes[src] -= removed.data.length;
          if (this.ipBytes[src] <= 0) delete this.ipBytes[src];
        }
      }

      // 5. Update stats
      this.protocolCounts[parsed.summary.protocol] = (this.protocolCounts[parsed.summary.protocol] || 0) + 1;
      const src = parsed.summary.src;
      if (src && src.includes('.')) {
        this.ipBytes[src] = (this.ipBytes[src] || 0) + rawBytes.length;
      }

      // 6. Filter and render table
      this.filterAndRenderPackets(true); // pass true to preserve scroll at bottom if needed
      
      this.updateKPIs();
    }, intervalMs);
  },

  // Start timer to track Packets Per Second metrics for charts
  startAnalyticsTimer() {
    this.analyticsIntervalId = setInterval(() => {
      // Shift histories and add current rates
      this.chartHistory.shift();
      this.chartHistory.push({
        pps: this.packetsInLastSecond,
        bps: this.bytesInLastSecond
      });

      // Reset rates
      this.packetsInLastSecond = 0;
      this.bytesInLastSecond = 0;

      // Update analytics dashboard charts if active
      if (document.getElementById('analytics-view').classList.contains('active')) {
        this.updateCharts();
        this.updateKPIs();
      }
    }, 1000);
  },

  // UI rendering of packet table list (with search filters)
  filterAndRenderPackets(isLiveUpdate = false) {
    const searchVal = document.getElementById('search-bar').value.toLowerCase();
    
    // Read checkbox values
    const filterTCP = document.getElementById('filter-tcp').checked;
    const filterUDP = document.getElementById('filter-udp').checked;
    const filterICMP = document.getElementById('filter-icmp').checked;
    const filterDNS = document.getElementById('filter-dns').checked;
    const filterHTTP = document.getElementById('filter-http').checked;
    const filterARP = document.getElementById('filter-arp').checked;

    this.filteredPackets = this.packets.filter(p => {
      const proto = p.parsed.summary.protocol;
      
      // 1. Protocol Filters
      if (proto === 'TCP' && !filterTCP) return false;
      if (proto === 'UDP' && !filterUDP) return false;
      if (proto === 'ICMP' && !filterICMP) return false;
      if (proto === 'DNS' && !filterDNS) return false;
      if (proto === 'HTTP' && !filterHTTP) return false;
      if (proto === 'ARP' && !filterARP) return false;
      if (proto === 'IPv6' && !filterTCP && !filterUDP && !filterICMP) return false; // fallback

      // 2. Search Text
      if (searchVal) {
        const src = p.parsed.summary.src.toLowerCase();
        const dst = p.parsed.summary.dst.toLowerCase();
        const info = p.parsed.summary.info.toLowerCase();
        const rawHex = Array.from(p.data).map(b => b.toString(16).padStart(2, '0')).join('').toLowerCase();
        
        const matches = src.includes(searchVal) || dst.includes(searchVal) || info.includes(searchVal) || rawHex.includes(searchVal);
        if (!matches) return false;
      }

      return true;
    });

    // Populate Table
    const tbody = document.getElementById('packet-list');
    
    // To speed up DOM live insertions, we can append new rows if it is a live stream,
    // or clear and fully redraw if it's a filter/search action.
    if (isLiveUpdate && this.filteredPackets.length > 0) {
      const lastP = this.filteredPackets[this.filteredPackets.length - 1];
      
      // If table row counts exceed max limit, remove oldest rows to save DOM performance
      while (tbody.rows.length >= 100) {
        tbody.deleteRow(0);
      }
      
      const row = this.createPacketTableRow(lastP);
      tbody.appendChild(row);
      
      // Auto-scroll stream container to bottom if scrolling isn't lock-paused
      const streamContainer = tbody.parentElement.parentElement;
      if (streamContainer.scrollTop + streamContainer.clientHeight >= streamContainer.scrollHeight - 50) {
        streamContainer.scrollTop = streamContainer.scrollHeight;
      }
    } else {
      tbody.innerHTML = '';
      this.filteredPackets.slice(-100).forEach(p => { // only display last 100 in table for DOM speed
        const row = this.createPacketTableRow(p);
        tbody.appendChild(row);
      });
    }

    document.getElementById('packet-count-badge').textContent = `${this.packets.length} packets`;
  },

  createPacketTableRow(p) {
    const tr = document.createElement('tr');
    tr.className = 'packet-row';
    if (this.selectedPacket && this.selectedPacket.index === p.index) {
      tr.classList.add('selected');
    }
    
    tr.addEventListener('click', () => {
      document.querySelectorAll('.packet-row').forEach(row => row.classList.remove('selected'));
      tr.classList.add('selected');
      this.inspectPacket(p);
    });

    const timeOffset = ((p.timestamp - (this.packets[0] ? this.packets[0].timestamp : p.timestamp)) / 1000).toFixed(4);
    
    tr.innerHTML = `
      <td style="color: var(--text-muted);">${p.index}</td>
      <td>${timeOffset}s</td>
      <td><span class="proto-tag ${p.parsed.summary.protocol}">${p.parsed.summary.protocol}</span></td>
      <td>${p.parsed.summary.src}</td>
      <td>${p.parsed.summary.dst}</td>
      <td>${p.data.length} B</td>
      <td style="max-width: 0; text-overflow: ellipsis; overflow: hidden;" title="${p.parsed.summary.info}">${p.parsed.summary.info}</td>
    `;
    return tr;
  },

  // Populate Tree Inspector & Hex Dump panel for selected packet
  inspectPacket(p) {
    this.selectedPacket = p;
    
    // 1. Build Collapsible Tree Details
    const treeContainer = document.getElementById('tree-container');
    treeContainer.innerHTML = '';

    Object.entries(p.parsed.layers).forEach(([layerKey, layer]) => {
      const node = document.createElement('div');
      node.className = 'tree-node expanded'; // expand by default
      
      const header = document.createElement('div');
      header.className = 'tree-header';
      header.innerHTML = `<span class="arrow">▶</span> <strong>${layer.title}</strong>`;
      header.addEventListener('click', () => {
        node.classList.toggle('expanded');
      });
      node.appendChild(header);

      const content = document.createElement('div');
      content.className = 'tree-content';

      Object.entries(layer.fields).forEach(([fieldKey, field]) => {
        const line = document.createElement('div');
        line.className = 'field-line';
        line.innerHTML = `
          <span class="field-label">${field.name}:</span>
          <span class="field-val">${field.value}</span>
        `;
        
        // Hex hover highlight binding
        line.addEventListener('mouseenter', () => {
          line.classList.add('highlight-active');
          this.highlightHexRange(field.start, field.end);
        });

        line.addEventListener('mouseleave', () => {
          line.classList.remove('highlight-active');
          this.clearHexHighlight();
        });

        content.appendChild(line);
      });

      node.appendChild(content);
      treeContainer.appendChild(node);
    });

    // 2. Build Hex Dump View
    const hexViewport = document.getElementById('hex-viewport');
    this.renderHexDump(hexViewport, p.data);
  },

  // Generates complete Hex Dump + ASCII panel in the viewport element
  renderHexDump(element, rawBytes) {
    element.innerHTML = '';
    
    for (let rowStart = 0; rowStart < rawBytes.length; rowStart += 16) {
      const row = document.createElement('div');
      row.className = 'hex-row';

      // 1. Address Offset (4 hex digits)
      const offsetHex = rowStart.toString(16).padStart(4, '0').toUpperCase();
      const offsetSpan = document.createElement('span');
      offsetSpan.className = 'hex-offset';
      offsetSpan.textContent = offsetHex;
      row.appendChild(offsetSpan);

      // 2. Hex values (16 bytes per row)
      const bytesSpan = document.createElement('span');
      bytesSpan.className = 'hex-bytes';
      
      for (let i = 0; i < 16; i++) {
        const byteIndex = rowStart + i;
        const byteSpan = document.createElement('span');
        byteSpan.className = 'hex-byte';
        
        if (byteIndex < rawBytes.length) {
          const val = rawBytes[byteIndex];
          byteSpan.textContent = val.toString(16).padStart(2, '0').toUpperCase();
          byteSpan.setAttribute('data-index', byteIndex);
        } else {
          byteSpan.innerHTML = '&nbsp;&nbsp;'; // empty pad
        }
        bytesSpan.appendChild(byteSpan);
      }
      row.appendChild(bytesSpan);

      // 3. ASCII values
      const asciiSpan = document.createElement('span');
      asciiSpan.className = 'hex-ascii';
      
      for (let i = 0; i < 16; i++) {
        const byteIndex = rowStart + i;
        const charSpan = document.createElement('span');
        charSpan.className = 'hex-char';

        if (byteIndex < rawBytes.length) {
          const val = rawBytes[byteIndex];
          // Standard printable ASCII characters
          const isPrintable = val >= 32 && val <= 126;
          charSpan.textContent = isPrintable ? String.fromCharCode(val) : '.';
          charSpan.setAttribute('data-index', byteIndex);
        }
        asciiSpan.appendChild(charSpan);
      }
      row.appendChild(asciiSpan);

      element.appendChild(row);
    }
  },

  // Highlight specific bytes in the Hex Dump UI
  highlightHexRange(start, end) {
    const bytes = document.querySelectorAll('#hex-viewport .hex-byte');
    const chars = document.querySelectorAll('#hex-viewport .hex-char');
    
    // Apply highlighting class to matching indices
    bytes.forEach(b => {
      const idx = parseInt(b.getAttribute('data-index'));
      if (idx >= start && idx < end) {
        b.classList.add('highlight');
      }
    });

    chars.forEach(c => {
      const idx = parseInt(c.getAttribute('data-index'));
      if (idx >= start && idx < end) {
        c.classList.add('highlight');
      }
    });
  },

  // Clear all highlight classes in Hex Dump UI
  clearHexHighlight() {
    document.querySelectorAll('#hex-viewport .hex-byte').forEach(b => b.classList.remove('highlight'));
    document.querySelectorAll('#hex-viewport .hex-char').forEach(c => c.classList.remove('highlight'));
  },

  // Update KPI card details on Analytics page
  updateKPIs() {
    const totalPackets = this.packets.length;
    const totalBytes = this.packets.reduce((acc, p) => acc + p.data.length, 0);

    // Format bytes size label
    let bytesStr = totalBytes + ' B';
    if (totalBytes >= 1048576) {
      bytesStr = (totalBytes / 1048576).toFixed(2) + ' MB';
    } else if (totalBytes >= 1024) {
      bytesStr = (totalBytes / 1024).toFixed(2) + ' KB';
    }

    // Top protocol
    let topProto = '-';
    let maxCount = 0;
    Object.entries(this.protocolCounts).forEach(([proto, count]) => {
      if (count > maxCount) {
        maxCount = count;
        topProto = proto;
      }
    });

    // Update UI Elements
    document.getElementById('kpi-total-packets').textContent = totalPackets;
    document.getElementById('kpi-total-bytes').textContent = bytesStr;
    document.getElementById('kpi-rate').textContent = `${this.chartHistory[this.chartHistory.length - 1].pps} pps`;
    document.getElementById('kpi-top-proto').textContent = topProto;

    // TCP style highlights for top protocol
    const topProtoEl = document.getElementById('kpi-top-proto');
    topProtoEl.style.color = CanvasCharts.colors[topProto] || 'var(--text-primary)';
  },

  // Draw/Redraw all Canvas Charts
  updateCharts() {
    // 1. Throughput line chart
    const lineCanvas = document.getElementById('pps-chart');
    if (lineCanvas) {
      CanvasCharts.drawLineChart(lineCanvas, this.chartHistory);
    }

    // 2. Protocol doughnut chart
    const doughnutCanvas = document.getElementById('proto-chart');
    if (doughnutCanvas) {
      CanvasCharts.drawDoughnutChart(doughnutCanvas, this.protocolCounts);
    }

    // 3. Bandwidth horizontal bars
    const barCanvas = document.getElementById('bar-chart');
    if (barCanvas) {
      CanvasCharts.drawBarChart(barCanvas, this.ipBytes);
    }
  }
};

// Initialize app when window loads
window.addEventListener('DOMContentLoaded', () => {
  App.init();
});
