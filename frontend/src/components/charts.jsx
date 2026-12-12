import { Chart as ChartJS, LineElement, PointElement, LinearScale, CategoryScale, Filler, Tooltip, Legend } from 'chart.js';
import { Line } from 'react-chartjs-2';
import { fmtTime } from '../engine/util.js';

ChartJS.register(LineElement, PointElement, LinearScale, CategoryScale, Filler, Tooltip, Legend);

// Verdict palette validated for colour-vision deficiency on the dark surface (dataviz validator);
// every series also differs by line style and point shape so colour is never the only cue.
export const SERIES = [
  { key: 'benign', label: 'Benign', color: '#12B0A0', dash: [], point: 'circle' },
  { key: 'suspicious', label: 'Suspicious', color: '#D8870A', dash: [7, 4], point: 'triangle' },
  { key: 'malicious', label: 'Malicious', color: '#EF4444', dash: [], point: 'rectRot', width: 2.5 },
  { key: 'blocked', label: 'Blocked', color: '#7C8BB0', dash: [2, 3], point: 'crossRot' },
];

export function TrendChart({ data, tall }) {
  const chartData = {
    labels: data.map((b) => fmtTime(b.t).slice(0, 5)),
    datasets: SERIES.map((s) => ({
      label: s.label, data: data.map((b) => b[s.key]), borderColor: s.color, backgroundColor: s.color,
      borderDash: s.dash, borderWidth: s.width || 2, pointStyle: s.point, pointRadius: 0, pointHoverRadius: 6,
      pointHitRadius: 12, tension: 0.35, fill: false,
    })),
  };
  const options = {
    responsive: true, maintainAspectRatio: false, animation: false,
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: { position: 'top', align: 'end', labels: { color: '#C3CBEA', usePointStyle: true, boxWidth: 8, boxHeight: 8, padding: 14, font: { size: 12 } } },
      tooltip: {
        backgroundColor: '#0A1024', borderColor: '#2A3A70', borderWidth: 1, titleColor: '#E8EDFF', bodyColor: '#C3CBEA',
        usePointStyle: true, padding: 10,
        callbacks: { title: (items) => `${fmtTime(data[items[0].dataIndex].t)} (30 s window)` },
      },
    },
    scales: {
      x: { ticks: { color: '#8F9CC6', maxRotation: 0, autoSkip: true, maxTicksLimit: 7, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' }, border: { color: '#2A3A70' } },
      y: { beginAtZero: true, ticks: { color: '#8F9CC6', precision: 0, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.06)' }, border: { display: false }, title: { display: true, text: 'Events per 30 s', color: '#66739E', font: { size: 11 } } },
    },
  };
  return <div className={`chart-box ${tall ? 'tall' : ''}`}><Line data={chartData} options={options} aria-label="Threat trend line chart" role="img" /></div>;
}
