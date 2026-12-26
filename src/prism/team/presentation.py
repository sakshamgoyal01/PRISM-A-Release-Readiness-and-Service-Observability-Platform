"""Shared presentation for the workspace and standalone monitoring views."""

STYLE = """
:root {
  --ink: #172d38;
  --muted: #465e6a;
  --line: #cddbe0;
  --teal: #075c53;
}
body {background:#f2f6f7;color:var(--ink);font-family:system-ui,sans-serif}
a {text-underline-offset:.18em}
:focus-visible {outline:3px solid #bd6900;outline-offset:3px}
.team-page {margin:0;max-width:none;padding:0}
.team-page nav {background:#17353e;padding:.9rem max(1rem,calc((100vw - 70rem)/2))}
.team-page nav a {color:#fff;font-weight:650;text-decoration:none}
.team-page main {max-width:70rem;margin:auto;padding:1.5rem 1rem 4rem;overflow-wrap:anywhere}
.team-page h1 {font-size:clamp(1.8rem,4vw,2.7rem);letter-spacing:-.04em;margin:.35em 0}
.health-grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr));gap:1px;
  border:1px solid var(--line);border-radius:.75rem;overflow:hidden;background:var(--line);margin:1rem 0}
.health-grid div {background:#fff;padding:.8rem 1rem}
.health-grid dt,.monitor .context,.monitor caption,.monitor .source-kind {font-size:.85rem;color:var(--muted)}
.health-grid dd {margin:.25rem 0 0;font-weight:600;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.monitor {line-height:1.5;overflow-wrap:anywhere}
.monitor .context {margin:0 0 .6rem}
.monitor .actions {display:flex;align-items:center;flex-wrap:wrap;gap:.65rem;margin:.95rem 0}
.monitor .actions form {margin:0}
.monitor .actions a,.monitor button {display:inline-block;font:inherit;font-weight:600;padding:.5rem .85rem;
  background:white;color:var(--teal);border:1px solid #aebfc3;border-radius:.5rem;text-decoration:none;cursor:pointer}
.monitor button {background:var(--teal);color:white;border-color:var(--teal)}
.monitor .actions a:hover,.monitor button:hover {box-shadow:0 0 0 2px #8cb3b0}
.endpoint-form {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr));gap:.7rem 1rem}
.endpoint-form label {display:grid;gap:.2rem}
.endpoint-form input,.endpoint-form select {font:inherit;width:100%;box-sizing:border-box;padding:.45rem}
.endpoint-form details,.endpoint-form button {grid-column:1/-1}
.endpoint-form button {justify-self:start}
.monitor .sources {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr));gap:.8rem;align-items:start}
.monitor section,.monitor details {min-width:0;padding:1rem;background:white;border:1px solid var(--line);border-radius:.7rem;margin:1rem 0}
.monitor .sources section {margin:0;border-top:3px solid #46847c}
.monitor h2,.monitor h3 {margin:.4rem 0 .65rem;line-height:1.25}
.monitor .source-kind {margin:0}
.monitor .reading {font-size:1.45rem;font-weight:650;line-height:1.25;margin:.7rem 0}
.monitor .status {display:inline-block;background:#edf2f4;color:#354d59;border-radius:.4rem;padding:.2rem .55rem;font-size:.85rem}
.monitor .attention {background:#fff1d6;color:#704509}
.monitor summary {font-weight:600;cursor:pointer}
.monitor details details,.monitor section details {margin:.7rem 0 0;padding:.7rem}
.monitor pre {max-height:24rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.monitor .history-table {overflow-x:auto}
.monitor table {border-collapse:collapse;width:100%;font-size:.9rem}
.monitor caption {text-align:left;padding:.5rem 0}
.monitor th,.monitor td {text-align:left;vertical-align:top;padding:.55rem;border-bottom:1px solid var(--line)}
.monitor th {background:#edf3f5}
@media(max-width:600px) {
  .health-grid {grid-template-columns:repeat(2,minmax(0,1fr))}
  .monitor .history-table thead {position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
  .monitor .history-table tr {display:block;padding:.5rem 0;border-bottom:1px solid var(--line)}
  .monitor .history-table td {display:grid;grid-template-columns:6rem minmax(0,1fr);gap:.4rem;padding:.2rem 0;border:0}
  .monitor .history-table td::before {content:attr(data-label);color:var(--muted);font-weight:600}
  .monitor .actions a,.monitor button {min-height:44px;box-sizing:border-box}
}
"""
