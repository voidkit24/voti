import React from 'react';
import type { Verdict } from '@/types/contracts';

export const VERDICT_COLORS: Record<Verdict, string> = {
  MALICIOUS: '#ef4444',
  SUSPICIOUS: '#f97316',
  SAFE: '#10b981',
  UNKNOWN: '#64748b',
};

interface ScoreDialProps {
  score: number;
  verdict: Verdict;
  size?: number;
}

/** Composite threat score gauge (270° arc, 0–100). */
export function ScoreDial({ score, verdict, size = 96 }: ScoreDialProps) {
  const r = 40;
  const circumference = 2 * Math.PI * r;
  const arc = circumference * 0.75;
  const filled = arc * (Math.min(Math.max(score, 0), 100) / 100);
  const color = VERDICT_COLORS[verdict];

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }} role="img" aria-label={`Threat score ${score} of 100`}>
      <svg viewBox="0 0 100 100" className="w-full h-full rotate-[135deg]">
        <circle cx="50" cy="50" r={r} fill="none" stroke="rgba(168,85,247,0.15)" strokeWidth="8" strokeDasharray={`${arc} ${circumference}`} />
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeDasharray={`${filled} ${circumference}`}
          style={{ filter: `drop-shadow(0 0 4px ${color})`, transition: 'stroke-dasharray 400ms ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center font-mono">
        <span className="text-2xl font-black leading-none" style={{ color }}>
          {score}
        </span>
        <span className="text-[9px] text-zinc-500 tracking-widest">/ 100</span>
      </div>
    </div>
  );
}
