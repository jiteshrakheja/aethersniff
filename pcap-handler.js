/**
 * pcap-handler.js
 * Reads and writes standard PCAP format binary files.
 * Handles both big-endian (0xa1b2c3d4) and little-endian (0xd4c3b2a1) PCAP files.
 * Exports captured packets into standard PCAPs that can be opened in Wireshark.
 */

const PcapHandler = {
  // Read PCAP file from an ArrayBuffer
  read(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    const bytes = new Uint8Array(arrayBuffer);
    
    if (arrayBuffer.byteLength < 24) {
      throw new Error('File too small: Not a valid PCAP file.');
    }

    // Read Magic Number (first 4 bytes)
    const magic = view.getUint32(0, false);
    let littleEndian = false;

    if (magic === 0xd4c3b2a1) {
      littleEndian = true;
    } else if (magic !== 0xa1b2c3d4) {
      throw new Error(`Invalid PCAP magic number: 0x${magic.toString(16)}. Expected 0xa1b2c3d4 or 0xd4c3b2a1.`);
    }

    // Read remaining global header fields
    const versionMajor = view.getUint16(4, littleEndian);
    const versionMinor = view.getUint16(6, littleEndian);
    const network = view.getUint32(20, littleEndian);

    // We only support Ethernet link-layer type (1)
    if (network !== 1) {
      console.warn(`Warning: PCAP link type is ${network}. Only Ethernet (1) is fully supported.`);
    }

    const packets = [];
    let offset = 24; // Start of packet records

    while (offset + 16 <= arrayBuffer.byteLength) {
      const tsSec = view.getUint32(offset, littleEndian);
      const tsUsec = view.getUint32(offset + 4, littleEndian);
      const inclLen = view.getUint32(offset + 8, littleEndian);
      const origLen = view.getUint32(offset + 12, littleEndian);

      offset += 16; // Move past packet record header

      if (offset + inclLen > arrayBuffer.byteLength) {
        console.error(`Malformed PCAP: Packet length (${inclLen}) exceeds file bounds.`);
        break;
      }

      // Extract packet data bytes
      const packetData = bytes.subarray(offset, offset + inclLen);
      
      packets.push({
        timestamp: tsSec * 1000 + Math.floor(tsUsec / 1000), // convert to milliseconds
        originalLength: origLen,
        data: new Uint8Array(packetData) // copy bytes
      });

      offset += inclLen;
    }

    return {
      version: `${versionMajor}.${versionMinor}`,
      network: network,
      packets: packets
    };
  },

  // Write PCAP binary file from an array of packet objects
  // Each packet object should have: { timestamp: Number (ms epoch), data: Uint8Array }
  write(packets) {
    // 24 bytes global header + 16 bytes for each packet header + packet data lengths
    let totalSize = 24;
    packets.forEach(p => {
      totalSize += 16 + p.data.length;
    });

    const arrayBuffer = new ArrayBuffer(totalSize);
    const view = new DataView(arrayBuffer);
    const bytes = new Uint8Array(arrayBuffer);

    // 1. Write Global Header (using Big-Endian for compatibility)
    view.setUint32(0, 0xa1b2c3d4, false); // Magic Number
    view.setUint16(4, 2, false);          // Version Major (2)
    view.setUint16(6, 4, false);          // Version Minor (4)
    view.setInt32(8, 0, false);           // Thiszone (0)
    view.setUint32(12, 0, false);         // Sigfigs (0)
    view.setUint32(16, 65535, false);     // Snaplen (65535)
    view.setUint32(20, 1, false);         // Network Link Type (1 = Ethernet)

    let offset = 24;

    // 2. Write Packet Records
    packets.forEach(p => {
      const ms = p.timestamp;
      const tsSec = Math.floor(ms / 1000);
      const tsUsec = (ms % 1000) * 1000;
      const len = p.data.length;

      // Write 16-byte Packet Header
      view.setUint32(offset, tsSec, false);
      view.setUint32(offset + 4, tsUsec, false);
      view.setUint32(offset + 8, len, false);     // Captured length
      view.setUint32(offset + 12, len, false);    // Original wire length

      offset += 16;

      // Write Packet Data
      bytes.set(p.data, offset);
      offset += len;
    });

    return new Blob([arrayBuffer], { type: 'application/octet-stream' });
  }
};

// Export
if (typeof module !== 'undefined' && module.exports) {
  module.exports = PcapHandler;
} else {
  window.PcapHandler = PcapHandler;
}
