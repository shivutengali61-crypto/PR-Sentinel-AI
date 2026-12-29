export function ScoreRing({
  score,
  size = 112,
  label = "Security Score",
}: {
  score: number;
  size?: number;
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const strokeWidth = 9;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const color =
    clamped >= 85
      ? "#10B981"
      : clamped >= 65
        ? "#F59E0B"
        : clamped >= 40
          ? "#F97316"
          : "#F43F5E";

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="#1F2A3A"
            strokeWidth={strokeWidth}
            fill="none"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            fill="none"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tracking-tight text-ink">
            {clamped}
          </span>
          <span className="text-[10px] uppercase tracking-wider text-ink-muted">
            / 100
          </span>
        </div>
      </div>
      {label ? <span className="text-xs text-ink-muted">{label}</span> : null}
    </div>
  );
}
