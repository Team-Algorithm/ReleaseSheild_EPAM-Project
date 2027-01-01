export function StatProgressItem({
  value,
  label,
  percent,
  color = '#ffffff',
}: {
  value: number;
  label: string;
  percent: number;
  color?: string;
}) {
  const clampedPercent = Math.min(100, Math.max(0, percent));

  return (
    <div className="rs-stat-progress">
      <div className="rs-stat-progress-top">
        <span className="rs-stat-progress-value">{value.toLocaleString()}</span>
        <span className="rs-stat-progress-label">{label}</span>
      </div>
      <div className="rs-stat-progress-track">
        <div
          className="rs-stat-progress-fill"
          style={{ width: `${clampedPercent}%`, backgroundColor: color }}
        />
      </div>
    </div>
  );
}
