"use client";

import { useEffect, useRef } from "react";

export interface TermLine {
  text: string;
  cls?: string;
}

export default function Terminal({ lines, title = "reconx — live output" }: { lines: TermLine[]; title?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines.length]);
  return (
    <div className="rx-terminal">
      <div className="rx-terminal-head">
        <span className="rx-terminal-dot" style={{ background: "#fb7185" }} />
        <span className="rx-terminal-dot" style={{ background: "#fbbf24" }} />
        <span className="rx-terminal-dot" style={{ background: "#34d399" }} />
        <span style={{ marginLeft: 8 }}><i className="fa-solid fa-terminal" style={{ marginRight: 8 }} />{title}</span>
      </div>
      <div className="rx-terminal-body" ref={ref}>
        {lines.length === 0 ? <span className="t-dim">$ awaiting scan… results stream here in real time</span> : null}
        {lines.map((l, i) => (
          <div key={i} className={l.cls ?? ""}>{l.text}</div>
        ))}
      </div>
    </div>
  );
}
