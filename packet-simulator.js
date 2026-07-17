/**
 * packet-simulator.js
 * Generates realistic binary network packets (Uint8Array) for TCP, UDP, DNS, HTTP, ICMP, and ARP.
 * Allows testing the packet sniffer dashboard with live streaming traffic.
 */

const PacketSimulator = {
  // Mock devices in the local network
  devices: {
    gateway: { ip: '192.168.1.1', mac: [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E] },
    localPC: { ip: '192.168.1.42', mac: [0xBC, 0x85, 0x56, 0x87, 0x91, 0xAA] },
    phone: { ip: '192.168.1.105', mac: [0x48, 0xD7, 0x05, 0xA1, 0xB2, 0xC3] },
    smartTV: { ip: '192.168.1.201', mac: [0x70, 0xFC, 0x8F, 0x12, 0x34, 0x56] }
  },

  // External servers
  servers: {
    dns: '8.8.8.8',
    google: '142.250.190.46',
    example: '93.184.216.34',
    github: '140.82.121.4'
  },

  // Helper to parse IP string into 4-byte array
  parseIP(ipStr) {
    return new Uint8Array(ipStr.split('.').map(Number));
  },

  // Helper to write a 16-bit integer to Uint8Array (big-endian)
  writeUint16(arr, offset, val) {
    arr[offset] = (val >> 8) & 0xFF;
    arr[offset + 1] = val & 0xFF;
  },

  // Helper to write a 32-bit integer to Uint8Array (big-endian)
  writeUint32(arr, offset, val) {
    arr[offset] = (val >> 24) & 0xFF;
    arr[offset + 1] = (val >> 16) & 0xFF;
    arr[offset + 2] = (val >> 8) & 0xFF;
    arr[offset + 3] = val & 0xFF;
  },

  // Helper to compute standard Internet Checksum (RFC 1071)
  checksum(arr, start, len, initialSum = 0) {
    let sum = initialSum;
    for (let i = 0; i < len - 1; i += 2) {
      sum += (arr[start + i] << 8) | arr[start + i + 1];
    }
    if (len % 2 === 1) {
      sum += arr[start + len - 1] << 8;
    }
    while (sum >> 16) {
      sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (~sum) & 0xFFFF;
  },

  /**
   * Constructs an Ethernet II header at the beginning of the array.
   */
  writeEthernetHeader(arr, srcMac, dstMac, ethType) {
    arr.set(dstMac, 0);
    arr.set(srcMac, 6);
    this.writeUint16(arr, 12, ethType);
  },

  /**
   * Constructs an IPv4 header.
   */
  writeIPv4Header(arr, offset, srcIp, dstIp, proto, payloadLen) {
    const totalLen = 20 + payloadLen;
    arr[offset] = 0x45; // Version 4, IHL 5 (20 bytes)
    arr[offset + 1] = 0x00; // DSCP/ECN
    this.writeUint16(arr, offset + 2, totalLen);
    this.writeUint16(arr, offset + 4, Math.floor(Math.random() * 65535)); // ID
    this.writeUint16(arr, offset + 6, 0x4000); // Flags: Don't Fragment (DF)
    arr[offset + 8] = 64; // TTL
    arr[offset + 9] = proto; // Protocol
    this.writeUint16(arr, offset + 10, 0); // Checksum (set to 0 first)
    arr.set(srcIp, offset + 12);
    arr.set(dstIp, offset + 16);

    // Compute checksum
    const chk = this.checksum(arr, offset, 20);
    this.writeUint16(arr, offset + 10, chk);
  },

  /**
   * Generates a DNS Query packet.
   */
  createDnsQuery(domain = 'google.com') {
    const domainParts = domain.split('.');
    let dnsPayloadLen = 12; // Header size
    domainParts.forEach(part => {
      dnsPayloadLen += 1 + part.length; // length byte + characters
    });
    dnsPayloadLen += 1 + 4; // trailing 0 + Type (2) + Class (2)

    const totalLen = 14 + 20 + 8 + dnsPayloadLen;
    const packet = new Uint8Array(totalLen);

    // L2: Ethernet
    this.writeEthernetHeader(packet, this.devices.localPC.mac, this.devices.gateway.mac, 0x0800);

    // L3: IPv4
    const srcIp = this.parseIP(this.devices.localPC.ip);
    const dstIp = this.parseIP(this.servers.dns);
    this.writeIPv4Header(packet, 14, srcIp, dstIp, 17, 8 + dnsPayloadLen); // UDP = 17

    // L4: UDP (Src Port = random high, Dst Port = 53)
    const srcPort = Math.floor(Math.random() * 16383) + 49152;
    this.writeUint16(packet, 34, srcPort);
    this.writeUint16(packet, 36, 53);
    this.writeUint16(packet, 38, 8 + dnsPayloadLen);
    this.writeUint16(packet, 40, 0); // Checksum (optional in UDP, set to 0)

    // L7: DNS Query
    const dnsOffset = 42;
    const txId = Math.floor(Math.random() * 65535);
    this.writeUint16(packet, dnsOffset, txId);
    this.writeUint16(packet, dnsOffset + 2, 0x0100); // Standard Query, Recursion Desired
    this.writeUint16(packet, dnsOffset + 4, 1); // 1 Question
    this.writeUint16(packet, dnsOffset + 6, 0); // 0 Answers
    this.writeUint16(packet, dnsOffset + 8, 0);
    this.writeUint16(packet, dnsOffset + 10, 0);

    // Write Domain Name
    let curr = dnsOffset + 12;
    domainParts.forEach(part => {
      packet[curr++] = part.length;
      for (let i = 0; i < part.length; i++) {
        packet[curr++] = part.charCodeAt(i);
      }
    });
    packet[curr++] = 0; // Null terminator
    this.writeUint16(packet, curr, 1); // Type A (IPv4)
    this.writeUint16(packet, curr + 2, 1); // Class IN (Internet)

    return packet;
  },

  /**
   * Generates a DNS Response packet.
   */
  createDnsResponse(domain = 'google.com', resolvedIp = '142.250.190.46') {
    const domainParts = domain.split('.');
    let qNameLen = 0;
    domainParts.forEach(part => {
      qNameLen += 1 + part.length;
    });
    qNameLen += 1; // terminator

    // Query field is: qname + type(2) + class(2)
    // Answer field is: pointer(2) + type(2) + class(2) + TTL(4) + RDLen(2) + RData(4)
    const dnsPayloadLen = 12 + (qNameLen + 4) + (2 + 2 + 2 + 4 + 2 + 4);

    const totalLen = 14 + 20 + 8 + dnsPayloadLen;
    const packet = new Uint8Array(totalLen);

    // L2: Ethernet
    this.writeEthernetHeader(packet, this.devices.gateway.mac, this.devices.localPC.mac, 0x0800);

    // L3: IP
    const srcIp = this.parseIP(this.servers.dns);
    const dstIp = this.parseIP(this.devices.localPC.ip);
    this.writeIPv4Header(packet, 14, srcIp, dstIp, 17, 8 + dnsPayloadLen);

    // L4: UDP
    const destPort = Math.floor(Math.random() * 16383) + 49152;
    this.writeUint16(packet, 34, 53); // DNS Server source port
    this.writeUint16(packet, 36, destPort);
    this.writeUint16(packet, 38, 8 + dnsPayloadLen);
    this.writeUint16(packet, 40, 0);

    // L7: DNS Header
    const dnsOffset = 42;
    this.writeUint16(packet, dnsOffset, Math.floor(Math.random() * 65535));
    this.writeUint16(packet, dnsOffset + 2, 0x8180); // Response, Recursion Desired, Recursion Available, No Error
    this.writeUint16(packet, dnsOffset + 4, 1); // 1 Query
    this.writeUint16(packet, dnsOffset + 6, 1); // 1 Answer
    this.writeUint16(packet, dnsOffset + 8, 0);
    this.writeUint16(packet, dnsOffset + 10, 0);

    // Write Query Name
    let curr = dnsOffset + 12;
    domainParts.forEach(part => {
      packet[curr++] = part.length;
      for (let i = 0; i < part.length; i++) {
        packet[curr++] = part.charCodeAt(i);
      }
    });
    packet[curr++] = 0;
    this.writeUint16(packet, curr, 1); // Type A
    this.writeUint16(packet, curr + 2, 1); // Class IN
    curr += 4;

    // Write Answer RR (pointing back to Query Name at offset 12 in DNS payload)
    this.writeUint16(packet, curr, 0xC00C); // Pointer compression to offset 12 (0x0C)
    this.writeUint16(packet, curr + 2, 1); // Type A
    this.writeUint16(packet, curr + 4, 1); // Class IN
    this.writeUint32(packet, curr + 6, 300); // TTL = 300s
    this.writeUint16(packet, curr + 10, 4); // Data Length = 4 bytes
    packet.set(this.parseIP(resolvedIp), curr + 12);

    return packet;
  },

  /**
   * Generates an ARP Request or Reply.
   */
  createArp(opcode = 1) {
    const packet = new Uint8Array(42);
    const dstMac = opcode === 1 ? new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]) : this.devices.localPC.mac;
    
    // L2: Ethernet Header
    this.writeEthernetHeader(packet, this.devices.phone.mac, dstMac, 0x0806);

    // L3: ARP Payload
    this.writeUint16(packet, 14, 1); // HW Type: Ethernet
    this.writeUint16(packet, 16, 0x0800); // Protocol Type: IPv4
    packet[18] = 6; // MAC address size
    packet[19] = 4; // IP address size
    this.writeUint16(packet, 20, opcode); // Opcode (1=Req, 2=Rep)
    packet.set(this.devices.phone.mac, 22);
    packet.set(this.parseIP(this.devices.phone.ip), 28);
    
    if (opcode === 1) {
      packet.set([0, 0, 0, 0, 0, 0], 32); // Target MAC unknown
      packet.set(this.parseIP(this.devices.gateway.ip), 38);
    } else {
      packet.set(this.devices.localPC.mac, 32);
      packet.set(this.parseIP(this.devices.localPC.ip), 38);
    }

    return packet;
  },

  /**
   * Generates an ICMP Echo Request or Reply (Ping).
   */
  createIcmp(type = 8, seqNum = 1) {
    const icmpData = new TextEncoder().encode("abcdefghijklmnopqrstuvwabcdefghi");
    const icmpPayloadLen = 8 + icmpData.length;
    const totalLen = 14 + 20 + icmpPayloadLen;
    const packet = new Uint8Array(totalLen);

    const srcDevice = type === 8 ? this.devices.localPC : this.devices.gateway;
    const dstDevice = type === 8 ? this.devices.gateway : this.devices.localPC;

    // L2: Ethernet
    this.writeEthernetHeader(packet, srcDevice.mac, dstDevice.mac, 0x0800);

    // L3: IPv4
    this.writeIPv4Header(packet, 14, this.parseIP(srcDevice.ip), this.parseIP(dstDevice.ip), 1, icmpPayloadLen); // ICMP = 1

    // L4: ICMP Header
    const icmpOffset = 34;
    packet[icmpOffset] = type; // Type (8=Request, 0=Reply)
    packet[icmpOffset + 1] = 0; // Code
    this.writeUint16(packet, icmpOffset + 2, 0); // Checksum (set to 0)
    this.writeUint16(packet, icmpOffset + 4, 0x1234); // Identifier
    this.writeUint16(packet, icmpOffset + 6, seqNum); // Sequence Number
    packet.set(icmpData, icmpOffset + 8); // Data payload

    // Compute ICMP Checksum
    const chk = this.checksum(packet, icmpOffset, icmpPayloadLen);
    this.writeUint16(packet, icmpOffset + 2, chk);

    return packet;
  },

  /**
   * Generates an HTTP Request or Response (TCP stream).
   */
  createHttp(isRequest = true, uri = '/', host = 'example.com', responseBody = null) {
    let payloadStr = '';
    if (isRequest) {
      payloadStr = `GET ${uri} HTTP/1.1\r\n` +
                   `Host: ${host}\r\n` +
                   `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n` +
                   `Accept: text/html,application/xhtml+xml\r\n` +
                   `Connection: keep-alive\r\n\r\n`;
    } else {
      const body = responseBody || `<html>\n<head><title>Welcome</title></head>\n<body>\n<h1>Success!</h1>\n<p>Connected to ${host}</p>\n</body>\n</html>`;
      payloadStr = `HTTP/1.1 200 OK\r\n` +
                   `Content-Type: text/html; charset=UTF-8\r\n` +
                   `Content-Length: ${body.length}\r\n` +
                   `Server: Apache/2.4.41 (Ubuntu)\r\n` +
                   `Connection: keep-alive\r\n\r\n` +
                   body;
    }

    const payloadBytes = new TextEncoder().encode(payloadStr);
    const tcpHeaderLen = 20;
    const totalLen = 14 + 20 + tcpHeaderLen + payloadBytes.length;
    const packet = new Uint8Array(totalLen);

    const clientMac = this.devices.localPC.mac;
    const routerMac = this.devices.gateway.mac;

    // L2: Ethernet Header
    if (isRequest) {
      this.writeEthernetHeader(packet, clientMac, routerMac, 0x0800);
    } else {
      this.writeEthernetHeader(packet, routerMac, clientMac, 0x0800);
    }

    // L3: IPv4
    const clientIp = this.parseIP(this.devices.localPC.ip);
    const serverIp = this.parseIP(this.servers.example);
    if (isRequest) {
      this.writeIPv4Header(packet, 14, clientIp, serverIp, 6, tcpHeaderLen + payloadBytes.length); // TCP = 6
    } else {
      this.writeIPv4Header(packet, 14, serverIp, clientIp, 6, tcpHeaderLen + payloadBytes.length);
    }

    // L4: TCP Header
    const tcpOffset = 34;
    const srcPort = isRequest ? 51234 : 80;
    const dstPort = isRequest ? 80 : 51234;
    this.writeUint16(packet, tcpOffset, srcPort);
    this.writeUint16(packet, tcpOffset + 2, dstPort);
    this.writeUint32(packet, tcpOffset + 4, isRequest ? 1001 : 2001); // Seq num
    this.writeUint32(packet, tcpOffset + 8, isRequest ? 2001 : 1002); // Ack num
    packet[tcpOffset + 12] = (tcpHeaderLen / 4) << 4; // Data Offset
    packet[tcpOffset + 13] = 0x18; // Flags: PSH, ACK (0x08 | 0x10)
    this.writeUint16(packet, tcpOffset + 14, 64240); // Window size
    this.writeUint16(packet, tcpOffset + 16, 0); // Checksum (0 first)
    this.writeUint16(packet, tcpOffset + 18, 0); // Urgent pointer

    packet.set(payloadBytes, tcpOffset + tcpHeaderLen);

    // Compute TCP Pseudo-Header Checksum (For a beginner-friendly project, we can just put a simple checksum or compute it)
    // To make Wireshark happy, we can compute a pseudo-header checksum.
    // Pseudo Header: Src IP (4), Dst IP (4), Reserved (1) + Proto (1) = 6, TCP Length (2) = tcpHeaderLen + payloadLen
    const ipOffset = 14;
    const pseudoHeader = new Uint8Array(12);
    pseudoHeader.set(packet.subarray(ipOffset + 12, ipOffset + 20), 0); // Src/Dst IPs
    pseudoHeader[9] = 6; // Protocol
    this.writeUint16(pseudoHeader, 10, tcpHeaderLen + payloadBytes.length);

    let pseudoSum = 0;
    for (let i = 0; i < 12; i += 2) {
      pseudoSum += (pseudoHeader[i] << 8) | pseudoHeader[i + 1];
    }

    const chk = this.checksum(packet, tcpOffset, tcpHeaderLen + payloadBytes.length, pseudoSum);
    this.writeUint16(packet, tcpOffset + 16, chk);

    return packet;
  },

  /**
   * Generates a TCP handshake packet (SYN, SYN-ACK, or ACK).
   */
  createTcpHandshake(flagsType = 'SYN') {
    const tcpHeaderLen = 20;
    const totalLen = 14 + 20 + tcpHeaderLen;
    const packet = new Uint8Array(totalLen);

    const clientMac = this.devices.localPC.mac;
    const routerMac = this.devices.gateway.mac;
    const clientIp = this.parseIP(this.devices.localPC.ip);
    const serverIp = this.parseIP(this.servers.github);

    const clientPort = 55432;
    const serverPort = 443;

    // L2 & L3 setup
    if (flagsType === 'SYN' || flagsType === 'ACK') {
      this.writeEthernetHeader(packet, clientMac, routerMac, 0x0800);
      this.writeIPv4Header(packet, 14, clientIp, serverIp, 6, tcpHeaderLen);
    } else { // SYN-ACK
      this.writeEthernetHeader(packet, routerMac, clientMac, 0x0800);
      this.writeIPv4Header(packet, 14, serverIp, clientIp, 6, tcpHeaderLen);
    }

    const tcpOffset = 34;
    const srcPort = (flagsType === 'SYN' || flagsType === 'ACK') ? clientPort : serverPort;
    const dstPort = (flagsType === 'SYN' || flagsType === 'ACK') ? serverPort : clientPort;

    this.writeUint16(packet, tcpOffset, srcPort);
    this.writeUint16(packet, tcpOffset + 2, dstPort);

    // Sequences & ACKs
    if (flagsType === 'SYN') {
      this.writeUint32(packet, tcpOffset + 4, 5000); // Initial Client Seq
      this.writeUint32(packet, tcpOffset + 8, 0); // No Ack
    } else if (flagsType === 'SYN-ACK') {
      this.writeUint32(packet, tcpOffset + 4, 8000); // Initial Server Seq
      this.writeUint32(packet, tcpOffset + 8, 5001); // Ack SYN seq + 1
    } else { // ACK
      this.writeUint32(packet, tcpOffset + 4, 5001); // Client Seq
      this.writeUint32(packet, tcpOffset + 8, 8001); // Ack Server seq + 1
    }

    packet[tcpOffset + 12] = (tcpHeaderLen / 4) << 4; // Data offset
    
    // Flags
    let flagsVal = 0;
    if (flagsType === 'SYN') flagsVal = 0x02;
    else if (flagsType === 'SYN-ACK') flagsVal = 0x12; // SYN + ACK
    else if (flagsType === 'ACK') flagsVal = 0x10;
    packet[tcpOffset + 13] = flagsVal;

    this.writeUint16(packet, tcpOffset + 14, 65535); // Window
    this.writeUint16(packet, tcpOffset + 16, 0);
    this.writeUint16(packet, tcpOffset + 18, 0);

    // Compute Checksum
    const ipOffset = 14;
    const pseudoHeader = new Uint8Array(12);
    pseudoHeader.set(packet.subarray(ipOffset + 12, ipOffset + 20), 0);
    pseudoHeader[9] = 6;
    this.writeUint16(pseudoHeader, 10, tcpHeaderLen);

    let pseudoSum = 0;
    for (let i = 0; i < 12; i += 2) {
      pseudoSum += (pseudoHeader[i] << 8) | pseudoHeader[i + 1];
    }

    const chk = this.checksum(packet, tcpOffset, tcpHeaderLen, pseudoSum);
    this.writeUint16(packet, tcpOffset + 16, chk);

    return packet;
  },

  /**
   * Generates a random packet from our simulation set.
   */
  generateRandomPacket() {
    const rand = Math.random();
    
    if (rand < 0.15) {
      // ARP
      return this.createArp(Math.random() < 0.5 ? 1 : 2);
    } 
    else if (rand < 0.3) {
      // DNS Query / Response
      const domains = ['google.com', 'github.com', 'wikipedia.org', 'netflix.com', 'weather.com'];
      const domain = domains[Math.floor(Math.random() * domains.length)];
      if (Math.random() < 0.5) {
        return this.createDnsQuery(domain);
      } else {
        const ips = ['142.250.190.46', '140.82.121.4', '198.35.26.96', '54.237.226.90', '184.29.131.25'];
        const ip = ips[Math.floor(Math.random() * ips.length)];
        return this.createDnsResponse(domain, ip);
      }
    } 
    else if (rand < 0.45) {
      // ICMP Ping
      const type = Math.random() < 0.5 ? 8 : 0;
      const seq = Math.floor(Math.random() * 10) + 1;
      return this.createIcmp(type, seq);
    } 
    else if (rand < 0.7) {
      // TCP Handshakes
      const handshakeTypes = ['SYN', 'SYN-ACK', 'ACK'];
      const type = handshakeTypes[Math.floor(Math.random() * handshakeTypes.length)];
      return this.createTcpHandshake(type);
    } 
    else {
      // HTTP GET / Response
      const paths = ['/', '/index.html', '/style.css', '/api/data', '/favicon.ico'];
      const path = paths[Math.floor(Math.random() * paths.length)];
      const hosts = ['example.com', 'myblog.org', 'testsite.net'];
      const host = hosts[Math.floor(Math.random() * hosts.length)];
      return this.createHttp(Math.random() < 0.5, path, host);
    }
  }
};

// Export
if (typeof module !== 'undefined' && module.exports) {
  module.exports = PacketSimulator;
} else {
  window.PacketSimulator = PacketSimulator;
}
