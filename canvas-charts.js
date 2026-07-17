/**
 * canvas-charts.js
 * Renders high-performance, beautiful charts (Line, Doughnut, and Bar) using HTML5 Canvas.
 * No external dependencies required, making it 100% offline-friendly and lightweight.
 */

const CanvasCharts = {
  // Common coloring matching app's layout
  colors: {
    TCP: '#00e5ff',
    UDP: '#ff9100',
    ICMP: '#ff4081',
    DNS: '#b200ff',
    HTTP: '#00e676',
    ARP: '#ffea00',
    grid: 'rgba(255, 255, 255, 0.08)',
    text: '#94a3b8',
    background: '#13151a'
  },

  // Renders a smooth scrolling line chart for traffic rate (PPS / BPS)
  // dataHistory is an array: [{ pps: number, bps: number }]
  drawLineChart(canvas, dataHistory) {
    const ctx = canvas.getContext('2d');
    const width = canvas.width = canvas.parentElement.clientWidth * window.devicePixelRatio;
    const height = canvas.height = canvas.parentElement.clientHeight * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    const w = width / window.devicePixelRatio;
    const h = height / window.devicePixelRatio;

    // Clear canvas
    ctx.fillStyle = this.colors.background;
    ctx.fillRect(0, 0, w, h);

    const padding = { top: 20, right: 20, bottom: 30, left: 50 };
    const chartW = w - padding.left - padding.right;
    const chartH = h - padding.top - padding.bottom;

    // Draw Grid Lines & Axes Labels
    ctx.strokeStyle = this.colors.grid;
    ctx.lineWidth = 1;
    ctx.fillStyle = this.colors.text;
    ctx.font = '10px Outfit, sans-serif';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';

    const yTicks = 4;
    // Find max PPS to scale
    const maxPPS = Math.max(...dataHistory.map(d => d.pps), 10);

    for (let i = 0; i <= yTicks; i++) {
      const y = padding.top + chartH - (i / yTicks) * chartH;
      const val = Math.round((i / yTicks) * maxPPS);
      
      // Draw grid line
      ctx.beginPath();
      ctx.moveTo(padding.left, y);
      ctx.lineTo(w - padding.right, y);
      ctx.stroke();

      // Draw Y-axis label
      ctx.fillText(val + ' pps', padding.left - 10, y);
    }

    // Draw X-axis
    ctx.beginPath();
    ctx.moveTo(padding.left, padding.top + chartH);
    ctx.lineTo(w - padding.right, padding.top + chartH);
    ctx.stroke();

    if (dataHistory.length < 2) return;

    // Plot Line
    ctx.beginPath();
    const points = [];
    const stepX = chartW / (dataHistory.length - 1);
    
    dataHistory.forEach((d, idx) => {
      const x = padding.left + idx * stepX;
      const y = padding.top + chartH - (d.pps / maxPPS) * chartH;
      points.push({ x, y });
    });

    // Draw filled area under line with gradient
    const grad = ctx.createLinearGradient(0, padding.top, 0, padding.top + chartH);
    grad.addColorStop(0, 'rgba(0, 229, 255, 0.3)');
    grad.addColorStop(1, 'rgba(0, 229, 255, 0.0)');

    ctx.beginPath();
    ctx.moveTo(points[0].x, padding.top + chartH);
    points.forEach(p => ctx.lineTo(p.x, p.y));
    ctx.lineTo(points[points.length - 1].x, padding.top + chartH);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Draw Line
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length; i++) {
      // Bezier curve for smooth rendering
      const xc = (points[i].x + points[i - 1].x) / 2;
      const yc = (points[i].y + points[i - 1].y) / 2;
      ctx.quadraticCurveTo(points[i - 1].x, points[i - 1].y, xc, yc);
    }
    ctx.lineTo(points[points.length - 1].x, points[points.length - 1].y);
    ctx.strokeStyle = this.colors.TCP;
    ctx.lineWidth = 2.5;
    ctx.shadowColor = 'rgba(0, 229, 255, 0.5)';
    ctx.shadowBlur = 8;
    ctx.stroke();
    
    // Clear shadow settings
    ctx.shadowBlur = 0;

    // Draw last data point tooltip/dot
    const lastP = points[points.length - 1];
    ctx.beginPath();
    ctx.arc(lastP.x, lastP.y, 4, 0, Math.PI * 2);
    ctx.fillStyle = '#ffffff';
    ctx.strokeStyle = this.colors.TCP;
    ctx.lineWidth = 2;
    ctx.fill();
    ctx.stroke();
  },

  // Renders a doughnut chart for protocol distribution
  // protoCounts is an object: { TCP: 50, UDP: 20, ... }
  drawDoughnutChart(canvas, protoCounts) {
    const ctx = canvas.getContext('2d');
    const width = canvas.width = canvas.parentElement.clientWidth * window.devicePixelRatio;
    const height = canvas.height = canvas.parentElement.clientHeight * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    const w = width / window.devicePixelRatio;
    const h = height / window.devicePixelRatio;

    // Clear canvas
    ctx.fillStyle = this.colors.background;
    ctx.fillRect(0, 0, w, h);

    const total = Object.values(protoCounts).reduce((a, b) => a + b, 0);
    const centerX = w / 2 - 40;
    const centerY = h / 2;
    const radius = Math.min(centerX, centerY) - 20;

    if (total === 0) {
      // Draw empty placeholder
      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
      ctx.lineWidth = 25;
      ctx.stroke();
      ctx.fillStyle = this.colors.text;
      ctx.font = '12px Outfit, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('No traffic captured', centerX, centerY);
      return;
    }

    let startAngle = -Math.PI / 2;
    
    Object.entries(protoCounts).forEach(([proto, count]) => {
      if (count === 0) return;
      
      const sliceAngle = (count / total) * Math.PI * 2;
      const endAngle = startAngle + sliceAngle;

      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, startAngle, endAngle);
      ctx.strokeStyle = this.colors[proto] || '#ffffff';
      ctx.lineWidth = 25;
      ctx.lineCap = 'round';
      ctx.stroke();

      startAngle = endAngle;
    });

    // Draw center total count
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 16px Outfit, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(total, centerX, centerY - 6);
    
    ctx.fillStyle = this.colors.text;
    ctx.font = '10px Outfit, sans-serif';
    ctx.fillText('PACKETS', centerX, centerY + 12);

    // Draw Legends on the right side
    let legendY = centerY - (Object.keys(protoCounts).length * 15) / 2;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.font = '11px Outfit, sans-serif';

    Object.entries(protoCounts).forEach(([proto, count]) => {
      const pct = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
      const color = this.colors[proto] || '#ffffff';

      // Draw color square
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(w - 110, legendY, 5, 0, Math.PI * 2);
      ctx.fill();

      // Text label
      ctx.fillStyle = '#ffffff';
      ctx.fillText(`${proto}`, w - 100, legendY);

      // Percentage and count
      ctx.fillStyle = this.colors.text;
      ctx.fillText(`${pct}% (${count})`, w - 60, legendY);

      legendY += 18;
    });
  },

  // Renders a horizontal bar chart of top talkers (IP bandwidth)
  // ipBytes is an object: { "192.168.1.42": 15000, ... }
  drawBarChart(canvas, ipBytes) {
    const ctx = canvas.getContext('2d');
    const width = canvas.width = canvas.parentElement.clientWidth * window.devicePixelRatio;
    const height = canvas.height = canvas.parentElement.clientHeight * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    const w = width / window.devicePixelRatio;
    const h = height / window.devicePixelRatio;

    // Clear canvas
    ctx.fillStyle = this.colors.background;
    ctx.fillRect(0, 0, w, h);

    const sortedIPs = Object.entries(ipBytes)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5); // top 5 talkers

    if (sortedIPs.length === 0) {
      ctx.fillStyle = this.colors.text;
      ctx.font = '12px Outfit, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('No data available', w / 2, h / 2);
      return;
    }

    const maxBytes = Math.max(...sortedIPs.map(x => x[1]), 1);
    const padding = { top: 15, right: 70, bottom: 15, left: 100 };
    const chartW = w - padding.left - padding.right;
    const barHeight = 12;
    const gap = 16;

    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    ctx.font = '11px Outfit, sans-serif';

    sortedIPs.forEach(([ip, bytesCount], idx) => {
      const y = padding.top + idx * (barHeight + gap);
      
      // Draw IP label
      ctx.fillStyle = '#ffffff';
      ctx.fillText(ip, padding.left - 10, y + barHeight / 2);

      // Draw background bar track
      ctx.fillStyle = 'rgba(255, 255, 255, 0.04)';
      ctx.beginPath();
      ctx.roundRect(padding.left, y, chartW, barHeight, 4);
      ctx.fill();

      // Draw progress bar with gradient
      const pctW = (bytesCount / maxBytes) * chartW;
      const grad = ctx.createLinearGradient(padding.left, 0, padding.left + pctW, 0);
      grad.addColorStop(0, 'rgba(0, 229, 255, 0.4)');
      grad.addColorStop(1, 'rgba(0, 229, 255, 0.9)');

      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.roundRect(padding.left, y, pctW, barHeight, 4);
      ctx.fill();

      // Draw value text
      ctx.fillStyle = this.colors.text;
      ctx.textAlign = 'left';
      let valueStr = bytesCount + ' B';
      if (bytesCount >= 1048576) {
        valueStr = (bytesCount / 1048576).toFixed(1) + ' MB';
      } else if (bytesCount >= 1024) {
        valueStr = (bytesCount / 1024).toFixed(1) + ' KB';
      }
      ctx.fillText(valueStr, padding.left + pctW + 8, y + barHeight / 2);
      ctx.textAlign = 'right'; // restore
    });
  }
};

// Export
if (typeof module !== 'undefined' && module.exports) {
  module.exports = CanvasCharts;
} else {
  window.CanvasCharts = CanvasCharts;
}
