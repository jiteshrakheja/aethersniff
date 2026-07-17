/**
 * packet-parser.js
 * Decodes raw binary packets (represented as Uint8Array) into structured, readable objects.
 * Crucially, it tracks the start and end byte offsets of each field to enable interactive
 * highlighting in the Hex Dump UI.
 */

const PacketParser = {
  // Helper to format MAC addresses
  formatMAC(arr, start) {
    const bytes = [];
    for (let i = 0; i < 6; i++) {
      bytes.push(arr[start + i].toString(16).padStart(2, '0').toUpperCase());
    }
    return bytes.join(':');
  },

  // Helper to format IPv4 addresses
  formatIPv4(arr, start) {
    return `${arr[start]}.${arr[start + 1]}.${arr[start + 2]}.${arr[start + 3]}`;
  },

  // Helper to format IPv6 addresses
  formatIPv6(arr, start) {
    const blocks = [];
    for (let i = 0; i < 16; i += 2) {
      const val = (arr[start + i] << 8) | arr[start + i + 1];
      blocks.push(val.toString(16));
    }
    // Simple compression: replace longest run of zeros with :: (optional, simple output here)
    return blocks.join(':').replace(/(^|:)(0:)+0(:|$)/, '::');
  },

  // Read 16-bit integer (big endian)
  readUint16(arr, offset) {
    return (arr[offset] << 8) | arr[offset + 1];
  },

  // Read 32-bit integer (big endian)
  readUint32(arr, offset) {
    return ((arr[offset] << 24) >>> 0) + (arr[offset + 1] << 16) + (arr[offset + 2] << 8) + arr[offset + 3];
  },

  // Parse a domain name in DNS format (handles pointer compression)
  parseDnsName(arr, offset, dnsStart) {
    const labels = [];
    let curr = offset;
    let bytesRead = 0;
    let jumped = false;
    let jumpOffset = 0;

    // Safety guard to prevent infinite loops on malformed packets
    let safetyCounter = 0;
    while (safetyCounter++ < 50) {
      if (curr >= arr.length) break;
      const len = arr[curr];
      if (len === 0) {
        if (!jumped) bytesRead += 1;
        curr += 1;
        break;
      }

      // Check if it's a pointer (compression)
      if ((len & 0xC0) === 0xC0) {
        if (curr + 1 >= arr.length) break;
        const pointerVal = ((len & 0x3F) << 8) | arr[curr + 1];
        if (!jumped) {
          bytesRead += 2;
          jumped = true;
        }
        curr = dnsStart + pointerVal;
        continue;
      }

      // Normal label
      if (curr + 1 + len > arr.length) break;
      const labelBytes = arr.subarray(curr + 1, curr + 1 + len);
      const label = Array.from(labelBytes).map(b => String.fromCharCode(b)).join('');
      labels.push(label);
      
      if (!jumped) bytesRead += 1 + len;
      curr += 1 + len;
    }

    return { name: labels.join('.'), nextOffset: jumped ? offset + bytesRead : curr };
  },

  /**
   * Main entry point to parse a packet.
   * @param {Uint8Array} rawBytes The raw packet binary data.
   */
  parse(rawBytes) {
    const result = {
      length: rawBytes.length,
      layers: {},
      summary: {
        protocol: 'RAW',
        src: 'Unknown',
        dst: 'Unknown',
        info: 'Raw binary packet'
      }
    };

    if (rawBytes.length < 14) {
      result.layers.frame = {
        title: 'Frame',
        fields: {
          length: { name: 'Frame Length', value: `${rawBytes.length} bytes`, start: 0, end: rawBytes.length }
        }
      };
      result.summary.info = 'Malformed: Too short for Ethernet frame';
      return result;
    }

    // --- LAYER 2: ETHERNET II ---
    const ethType = this.readUint16(rawBytes, 12);
    let ethTypeStr = `0x${ethType.toString(16).padStart(4, '0')}`;
    let protoName = 'Unknown';
    if (ethType === 0x0800) protoName = 'IPv4';
    else if (ethType === 0x0806) protoName = 'ARP';
    else if (ethType === 0x86dd) protoName = 'IPv6';

    result.layers.ethernet = {
      title: 'Ethernet II',
      fields: {
        dst: { name: 'Destination MAC', value: this.formatMAC(rawBytes, 0), start: 0, end: 6 },
        src: { name: 'Source MAC', value: this.formatMAC(rawBytes, 6), start: 6, end: 12 },
        type: { name: 'Type', value: `${protoName} (${ethTypeStr})`, start: 12, end: 14 }
      }
    };

    result.summary.src = result.layers.ethernet.fields.src.value;
    result.summary.dst = result.layers.ethernet.fields.dst.value;
    result.summary.protocol = protoName;
    result.summary.info = `Ethernet Frame (Type: ${ethTypeStr})`;

    let nextOffset = 14;

    // --- LAYER 3: IP or ARP ---
    if (ethType === 0x0806) {
      // Address Resolution Protocol (ARP)
      if (rawBytes.length >= 42) {
        const hwType = this.readUint16(rawBytes, 14);
        const protoType = this.readUint16(rawBytes, 16);
        const hwSize = rawBytes[18];
        const protoSize = rawBytes[19];
        const opcode = this.readUint16(rawBytes, 20);
        const opcodeStr = opcode === 1 ? 'Request (1)' : opcode === 2 ? 'Reply (2)' : `Unknown (${opcode})`;
        
        const senderMAC = this.formatMAC(rawBytes, 22);
        const senderIP = this.formatIPv4(rawBytes, 28);
        const targetMAC = this.formatMAC(rawBytes, 32);
        const targetIP = this.formatIPv4(rawBytes, 38);

        result.layers.arp = {
          title: 'Address Resolution Protocol (ARP)',
          fields: {
            hw_type: { name: 'Hardware Type', value: hwType === 1 ? 'Ethernet (1)' : hwType, start: 14, end: 16 },
            proto_type: { name: 'Protocol Type', value: protoType === 0x0800 ? 'IPv4 (0x0800)' : `0x${protoType.toString(16)}`, start: 16, end: 18 },
            hw_size: { name: 'Hardware Size', value: hwSize, start: 18, end: 19 },
            proto_size: { name: 'Protocol Size', value: protoSize, start: 19, end: 20 },
            opcode: { name: 'Opcode', value: opcodeStr, start: 20, end: 22 },
            sender_mac: { name: 'Sender MAC Address', value: senderMAC, start: 22, end: 28 },
            sender_ip: { name: 'Sender IP Address', value: senderIP, start: 28, end: 32 },
            target_mac: { name: 'Target MAC Address', value: targetMAC, start: 32, end: 38 },
            target_ip: { name: 'Target IP Address', value: targetIP, start: 38, end: 42 }
          }
        };

        result.summary.src = senderIP;
        result.summary.dst = targetIP;
        result.summary.protocol = 'ARP';
        
        if (opcode === 1) {
          result.summary.info = `Who has ${targetIP}? Tell ${senderIP}`;
        } else if (opcode === 2) {
          result.summary.info = `${senderIP} is at ${senderMAC}`;
        } else {
          result.summary.info = `ARP Opcode ${opcode}`;
        }
      } else {
        result.layers.arp = { title: 'Address Resolution Protocol (ARP)', fields: { malformed: { name: 'Error', value: 'Truncated ARP Packet', start: 14, end: rawBytes.length } } };
        result.summary.info = 'Malformed ARP Packet';
      }
    } 
    else if (ethType === 0x0800) {
      // IPv4
      if (rawBytes.length >= 34) {
        const verIhl = rawBytes[14];
        const version = verIhl >> 4;
        const ihl = verIhl & 0x0F;
        const headerLen = ihl * 4;
        const totalLen = this.readUint16(rawBytes, 16);
        const ident = this.readUint16(rawBytes, 18);
        const flagsFrag = this.readUint16(rawBytes, 20);
        const flags = flagsFrag >> 13;
        const df = (flags & 2) ? 1 : 0;
        const mf = (flags & 1) ? 1 : 0;
        const fragOffset = flagsFrag & 0x1FFF;
        const ttl = rawBytes[22];
        const ipProto = rawBytes[23];
        const checksum = this.readUint16(rawBytes, 24);
        const srcIP = this.formatIPv4(rawBytes, 26);
        const dstIP = this.formatIPv4(rawBytes, 30);

        let ipProtoName = 'Unknown';
        if (ipProto === 6) ipProtoName = 'TCP';
        else if (ipProto === 17) ipProtoName = 'UDP';
        else if (ipProto === 1) ipProtoName = 'ICMP';

        result.layers.ip = {
          title: `Internet Protocol Version 4 (IPv4), Src: ${srcIP}, Dst: ${dstIP}`,
          fields: {
            version: { name: 'Version', value: version, start: 14, end: 15 },
            ihl: { name: 'Header Length', value: `${headerLen} bytes (${ihl})`, start: 14, end: 15 },
            total_len: { name: 'Total Length', value: totalLen, start: 16, end: 18 },
            ident: { name: 'Identification', value: `0x${ident.toString(16)} (${ident})`, start: 18, end: 20 },
            flags: { name: 'Flags', value: `DF=${df}, MF=${mf}`, start: 20, end: 21 },
            frag_offset: { name: 'Fragment Offset', value: fragOffset, start: 20, end: 22 },
            ttl: { name: 'Time to Live (TTL)', value: ttl, start: 22, end: 23 },
            protocol: { name: 'Protocol', value: `${ipProtoName} (${ipProto})`, start: 23, end: 24 },
            checksum: { name: 'Header Checksum', value: `0x${checksum.toString(16)}`, start: 24, end: 26 },
            src_ip: { name: 'Source IP', value: srcIP, start: 26, end: 30 },
            dst_ip: { name: 'Destination IP', value: dstIP, start: 30, end: 34 }
          }
        };

        result.summary.src = srcIP;
        result.summary.dst = dstIP;
        result.summary.protocol = ipProtoName;
        result.summary.info = `IPv4 Packet (${ipProtoName})`;

        nextOffset = 14 + headerLen;

        // --- LAYER 4: TRANSPORT OVER IPv4 ---
        if (ipProto === 1) {
          // ICMP
          this.parseICMP(rawBytes, nextOffset, result);
        } else if (ipProto === 6) {
          // TCP
          this.parseTCP(rawBytes, nextOffset, result);
        } else if (ipProto === 17) {
          // UDP
          this.parseUDP(rawBytes, nextOffset, result);
        }
      } else {
        result.layers.ip = { title: 'Internet Protocol (IPv4)', fields: { malformed: { name: 'Error', value: 'Truncated IPv4 Packet', start: 14, end: rawBytes.length } } };
        result.summary.info = 'Malformed IPv4 Packet';
      }
    } 
    else if (ethType === 0x86dd) {
      // IPv6
      if (rawBytes.length >= 54) {
        const payloadLen = this.readUint16(rawBytes, 18);
        const nextHeader = rawBytes[20];
        const hopLimit = rawBytes[21];
        const srcIP = this.formatIPv6(rawBytes, 22);
        const dstIP = this.formatIPv6(rawBytes, 38);

        let ipProtoName = 'Unknown';
        if (nextHeader === 6) ipProtoName = 'TCP';
        else if (nextHeader === 17) ipProtoName = 'UDP';
        else if (nextHeader === 58) ipProtoName = 'ICMPv6';

        result.layers.ip = {
          title: `Internet Protocol Version 6 (IPv6), Src: ${srcIP}, Dst: ${dstIP}`,
          fields: {
            version: { name: 'Version', value: 6, start: 14, end: 15 },
            payload_len: { name: 'Payload Length', value: `${payloadLen} bytes`, start: 18, end: 20 },
            next_header: { name: 'Next Header', value: `${ipProtoName} (${nextHeader})`, start: 20, end: 21 },
            hop_limit: { name: 'Hop Limit', value: hopLimit, start: 21, end: 22 },
            src_ip: { name: 'Source IP', value: srcIP, start: 22, end: 38 },
            dst_ip: { name: 'Destination IP', value: dstIP, start: 38, end: 54 }
          }
        };

        result.summary.src = srcIP;
        result.summary.dst = dstIP;
        result.summary.protocol = ipProtoName;
        result.summary.info = `IPv6 Packet (${ipProtoName})`;

        nextOffset = 54;

        // --- LAYER 4: TRANSPORT OVER IPv6 ---
        if (nextHeader === 58) {
          // ICMPv6 (Parse similarly to ICMP for simplicity)
          this.parseICMP(rawBytes, nextOffset, result, true);
        } else if (nextHeader === 6) {
          this.parseTCP(rawBytes, nextOffset, result);
        } else if (nextHeader === 17) {
          this.parseUDP(rawBytes, nextOffset, result);
        }
      } else {
        result.layers.ip = { title: 'Internet Protocol (IPv6)', fields: { malformed: { name: 'Error', value: 'Truncated IPv6 Packet', start: 14, end: rawBytes.length } } };
        result.summary.info = 'Malformed IPv6 Packet';
      }
    }

    return result;
  },

  // Parse ICMP / ICMPv6
  parseICMP(arr, offset, result, isV6 = false) {
    if (arr.length >= offset + 8) {
      const type = arr[offset];
      const code = arr[offset + 1];
      const checksum = this.readUint16(arr, offset + 2);
      
      let typeStr = `Unknown (${type})`;
      if (isV6) {
        if (type === 128) typeStr = 'Echo Request (Ping)';
        else if (type === 129) typeStr = 'Echo Reply (Ping)';
        else if (type === 1) typeStr = 'Destination Unreachable';
      } else {
        if (type === 8) typeStr = 'Echo Request (Ping)';
        else if (type === 0) typeStr = 'Echo Reply (Ping)';
        else if (type === 3) typeStr = 'Destination Unreachable';
      }

      result.layers.icmp = {
        title: isV6 ? 'Internet Control Message Protocol v6 (ICMPv6)' : 'Internet Control Message Protocol (ICMP)',
        fields: {
          type: { name: 'Type', value: typeStr, start: offset, end: offset + 1 },
          code: { name: 'Code', value: code, start: offset + 1, end: offset + 2 },
          checksum: { name: 'Checksum', value: `0x${checksum.toString(16)}`, start: offset + 2, end: offset + 4 },
          rest: { name: 'Rest of Header', value: '4 bytes', start: offset + 4, end: offset + 8 }
        }
      };

      result.summary.protocol = isV6 ? 'ICMPv6' : 'ICMP';
      result.summary.info = isV6 ? `ICMPv6 ${typeStr}` : `ICMP ${typeStr}`;
    } else {
      result.layers.icmp = { title: 'ICMP', fields: { malformed: { name: 'Error', value: 'Truncated ICMP Packet', start: offset, end: arr.length } } };
    }
  },

  // Parse TCP
  parseTCP(arr, offset, result) {
    if (arr.length >= offset + 20) {
      const srcPort = this.readUint16(arr, offset);
      const dstPort = this.readUint16(arr, offset + 2);
      const seq = this.readUint32(arr, offset + 4);
      const ack = this.readUint32(arr, offset + 8);
      const dataOffsetByte = arr[offset + 12];
      const dataOffset = dataOffsetByte >> 4;
      const headerLen = dataOffset * 4;
      const flagsByte = arr[offset + 13];
      
      const flags = {
        urg: (flagsByte & 32) >> 5,
        ack: (flagsByte & 16) >> 4,
        psh: (flagsByte & 8) >> 3,
        rst: (flagsByte & 4) >> 2,
        syn: (flagsByte & 2) >> 1,
        fin: flagsByte & 1
      };

      const flagList = [];
      if (flags.urg) flagList.push('URG');
      if (flags.ack) flagList.push('ACK');
      if (flags.psh) flagList.push('PSH');
      if (flags.rst) flagList.push('RST');
      if (flags.syn) flagList.push('SYN');
      if (flags.fin) flagList.push('FIN');
      const flagsStr = flagList.join(', ') || 'None';

      const window = this.readUint16(arr, offset + 14);
      const checksum = this.readUint16(arr, offset + 16);
      const urgPointer = this.readUint16(arr, offset + 18);

      result.layers.tcp = {
        title: `Transmission Control Protocol (TCP), Src Port: ${srcPort}, Dst Port: ${dstPort}, Seq: ${seq}, Ack: ${ack}`,
        fields: {
          src_port: { name: 'Source Port', value: srcPort, start: offset, end: offset + 2 },
          dst_port: { name: 'Destination Port', value: dstPort, start: offset + 2, end: offset + 4 },
          seq: { name: 'Sequence Number', value: seq, start: offset + 4, end: offset + 8 },
          ack: { name: 'Acknowledgment Number', value: ack, start: offset + 8, end: offset + 12 },
          data_offset: { name: 'Header Length', value: `${headerLen} bytes (${dataOffset})`, start: offset + 12, end: offset + 13 },
          flags: { name: 'Flags', value: `0x${flagsByte.toString(16).padStart(3, '0')} (${flagsStr})`, start: offset + 13, end: offset + 14 },
          window: { name: 'Window Size', value: window, start: offset + 14, end: offset + 16 },
          checksum: { name: 'Checksum', value: `0x${checksum.toString(16)}`, start: offset + 16, end: offset + 18 },
          urg_ptr: { name: 'Urgent Pointer', value: urgPointer, start: offset + 18, end: offset + 20 }
        }
      };

      const payloadOffset = offset + headerLen;
      result.summary.info = `TCP: Port ${srcPort} → Port ${dstPort} [${flagsStr}] Seq=${seq} Ack=${ack}`;

      // Check for Layer 7 protocols (HTTP)
      if (srcPort === 80 || dstPort === 80) {
        this.parseHTTP(arr, payloadOffset, result);
      } else if (arr.length > payloadOffset) {
        // Raw Data payload
        const payloadLength = arr.length - payloadOffset;
        result.layers.payload = {
          title: `Data (${payloadLength} bytes)`,
          fields: {
            raw_data: { name: 'Payload Data', value: `${payloadLength} bytes of raw data`, start: payloadOffset, end: arr.length }
          }
        };
      }
    } else {
      result.layers.tcp = { title: 'TCP', fields: { malformed: { name: 'Error', value: 'Truncated TCP Packet', start: offset, end: arr.length } } };
    }
  },

  // Parse UDP
  parseUDP(arr, offset, result) {
    if (arr.length >= offset + 8) {
      const srcPort = this.readUint16(arr, offset);
      const dstPort = this.readUint16(arr, offset + 2);
      const length = this.readUint16(arr, offset + 4);
      const checksum = this.readUint16(arr, offset + 6);

      result.layers.udp = {
        title: `User Datagram Protocol (UDP), Src Port: ${srcPort}, Dst Port: ${dstPort}`,
        fields: {
          src_port: { name: 'Source Port', value: srcPort, start: offset, end: offset + 2 },
          dst_port: { name: 'Destination Port', value: dstPort, start: offset + 2, end: offset + 4 },
          length: { name: 'Length', value: length, start: offset + 4, end: offset + 6 },
          checksum: { name: 'Checksum', value: `0x${checksum.toString(16)}`, start: offset + 6, end: offset + 8 }
        }
      };

      const payloadOffset = offset + 8;
      result.summary.info = `UDP: Port ${srcPort} → Port ${dstPort} Len=${length - 8}`;

      // Check for Layer 7 protocols (DNS)
      if (srcPort === 53 || dstPort === 53) {
        this.parseDNS(arr, payloadOffset, result);
      } else if (arr.length > payloadOffset) {
        const payloadLength = arr.length - payloadOffset;
        result.layers.payload = {
          title: `Data (${payloadLength} bytes)`,
          fields: {
            raw_data: { name: 'Payload Data', value: `${payloadLength} bytes of raw data`, start: payloadOffset, end: arr.length }
          }
        };
      }
    } else {
      result.layers.udp = { title: 'UDP', fields: { malformed: { name: 'Error', value: 'Truncated UDP Packet', start: offset, end: arr.length } } };
    }
  },

  // Parse DNS
  parseDNS(arr, offset, result) {
    const dnsStart = offset;
    if (arr.length >= offset + 12) {
      const transactionId = this.readUint16(arr, offset);
      const flags = this.readUint16(arr, offset + 2);
      const qr = (flags & 0x8000) >> 15;
      const opCode = (flags & 0x7800) >> 11;
      const rCode = flags & 0x000F;
      const qdCount = this.readUint16(arr, offset + 4);
      const anCount = this.readUint16(arr, offset + 6);
      const nsCount = this.readUint16(arr, offset + 8);
      const arCount = this.readUint16(arr, offset + 10);

      const qrStr = qr === 0 ? 'Query' : 'Response';
      let rCodeStr = `No error (0)`;
      if (rCode === 3) rCodeStr = 'Name Error / NXDOMAIN (3)';
      else if (rCode !== 0) rCodeStr = `Error code ${rCode}`;

      result.layers.dns = {
        title: `Domain Name System (${qrStr})`,
        fields: {
          tx_id: { name: 'Transaction ID', value: `0x${transactionId.toString(16)}`, start: offset, end: offset + 2 },
          flags: { name: 'Flags', value: `0x${flags.toString(16)} (${qrStr}, Opcode=${opCode}, Rcode=${rCodeStr})`, start: offset + 2, end: offset + 4 },
          questions: { name: 'Questions', value: qdCount, start: offset + 4, end: offset + 6 },
          answers: { name: 'Answer RRs', value: anCount, start: offset + 6, end: offset + 8 },
          authority: { name: 'Authority RRs', value: nsCount, start: offset + 8, end: offset + 10 },
          additional: { name: 'Additional RRs', value: arCount, start: offset + 10, end: offset + 12 }
        }
      };

      result.summary.protocol = 'DNS';

      let currOffset = offset + 12;
      let dnsInfo = `DNS ${qrStr}`;

      // Simple query parser (usually parses 1 query for our simulator)
      if (qdCount > 0 && currOffset < arr.length) {
        const queryParsed = this.parseDnsName(arr, currOffset, dnsStart);
        const name = queryParsed.name;
        currOffset = queryParsed.nextOffset;
        
        if (currOffset + 4 <= arr.length) {
          const type = this.readUint16(arr, currOffset);
          const qClass = this.readUint16(arr, currOffset + 2);
          const typeStr = type === 1 ? 'A' : type === 28 ? 'AAAA' : type === 5 ? 'CNAME' : type;
          currOffset += 4;

          result.layers.dns.fields.query_name = { name: 'Query Name', value: name, start: offset + 12, end: currOffset - 4 };
          result.layers.dns.fields.query_type = { name: 'Query Type', value: `${typeStr} (class 0x${qClass.toString(16)})`, start: currOffset - 4, end: currOffset };
          
          dnsInfo = `DNS ${qrStr}: ${typeStr} ${name}`;
        }
      }

      // Simple answer parser for response
      if (qr === 1 && anCount > 0 && currOffset < arr.length) {
        // Skip query details if they were skipped, then parse answers
        // To be beginner-friendly we parse the first answer address if possible
        const ansParsed = this.parseDnsName(arr, currOffset, dnsStart);
        let ansOffset = ansParsed.nextOffset;
        if (ansOffset + 10 <= arr.length) {
          const type = this.readUint16(arr, ansOffset);
          const dataLen = this.readUint16(arr, ansOffset + 8);
          ansOffset += 10;
          if (type === 1 && dataLen === 4 && ansOffset + 4 <= arr.length) {
            // A Record (IPv4)
            const ip = this.formatIPv4(arr, ansOffset);
            result.layers.dns.fields.answer_ip = { name: 'Answer IP Address', value: ip, start: ansOffset, end: ansOffset + 4 };
            dnsInfo += ` → IP: ${ip}`;
          }
        }
      }

      result.summary.info = dnsInfo;
    } else {
      result.layers.dns = { title: 'DNS', fields: { malformed: { name: 'Error', value: 'Truncated DNS Header', start: offset, end: arr.length } } };
    }
  },

  // Parse HTTP
  parseHTTP(arr, offset, result) {
    if (arr.length > offset) {
      // Decode payload as ASCII string
      const payloadBytes = arr.subarray(offset);
      const text = Array.from(payloadBytes).map(b => (b >= 32 && b <= 126) || b === 10 || b === 13 ? String.fromCharCode(b) : '.').join('');
      
      const lines = text.split(/\r?\n/);
      const firstLine = lines[0] || '';
      
      const isRequest = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+/.test(firstLine);
      const isResponse = /^HTTP\/\d\.\d\s+\d{3}\s+/.test(firstLine);

      if (isRequest || isResponse) {
        result.summary.protocol = 'HTTP';
        result.summary.info = `HTTP: ${firstLine}`;

        const headers = {};
        let bodyStart = -1;
        
        // Group fields
        result.layers.http = {
          title: isRequest ? 'Hypertext Transfer Protocol (Request)' : 'Hypertext Transfer Protocol (Response)',
          fields: {
            first_line: { name: isRequest ? 'Request Line' : 'Status Line', value: firstLine, start: offset, end: offset + firstLine.length }
          }
        };

        let currentByte = offset + firstLine.length + 2; // account for CRLF
        for (let i = 1; i < lines.length; i++) {
          const line = lines[i];
          if (line.trim() === '') {
            bodyStart = i + 1;
            break;
          }
          const colonIndex = line.indexOf(':');
          if (colonIndex > -1) {
            const key = line.substring(0, colonIndex).trim();
            const val = line.substring(colonIndex + 1).trim();
            headers[key] = val;
            result.layers.http.fields[`header_${key.toLowerCase()}`] = {
              name: `Header: ${key}`,
              value: val,
              start: currentByte,
              end: currentByte + line.length
            };
          }
          currentByte += line.length + 2;
        }

        if (bodyStart > -1 && bodyStart < lines.length) {
          const bodyText = lines.slice(bodyStart).join('\n');
          if (bodyText.trim() !== '') {
            result.layers.http.fields.body = {
              name: 'HTTP Body Data',
              value: bodyText.length > 200 ? bodyText.substring(0, 200) + '...' : bodyText,
              start: currentByte,
              end: arr.length
            };
          }
        }
      } else {
        // Just raw data if it isn't formatted HTTP
        const payloadLength = arr.length - offset;
        result.layers.payload = {
          title: `Data (${payloadLength} bytes)`,
          fields: {
            raw_data: { name: 'Payload Data', value: `${payloadLength} bytes of raw data`, start: offset, end: arr.length }
          }
        };
      }
    }
  }
};

// Export to window object or commonjs if needed
if (typeof module !== 'undefined' && module.exports) {
  module.exports = PacketParser;
} else {
  window.PacketParser = PacketParser;
}
