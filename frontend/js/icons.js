// Inline SVG icon set (24px grid, stroke style). No external requests, CSP-safe.
const NS = "http://www.w3.org/2000/svg";
const shield = "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z";
const ring = "M4 12a8 8 0 1 0 3-6.2M4 4v5h5";
const D = {
  lock: [["rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }], ["path", "M8 11V7a4 4 0 0 1 8 0v4"]],
  unlock: [["rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }], ["path", "M8 11V7a4 4 0 0 1 7.6-1.7"]],
  key: [["circle", { cx: 8, cy: 15, r: 4 }], ["path", "M11 12l9-9M17 6l3 3M14 9l2 2"]],
  search: [["circle", { cx: 11, cy: 11, r: 7 }], ["path", "M16.5 16.5L21 21"]],
  plus: [["path", "M12 5v14M5 12h14"]],
  copy: [["rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }], ["path", "M5 15V6a2 2 0 0 1 2-2h9"]],
  check: [["path", "M5 12.5l4.5 4.5L19 7.5"]],
  eye: [["path", "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"], ["circle", { cx: 12, cy: 12, r: 3 }]],
  "eye-off": [["path", "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"], ["circle", { cx: 12, cy: 12, r: 3 }], ["path", "M4 4l16 16"]],
  external: [["path", "M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"]],
  more: [["circle", { cx: 5, cy: 12, r: 1.4, fill: "currentColor" }], ["circle", { cx: 12, cy: 12, r: 1.4, fill: "currentColor" }], ["circle", { cx: 19, cy: 12, r: 1.4, fill: "currentColor" }]],
  star: [["path", "M12 3l2.8 6 6.2.7-4.6 4.3 1.4 6.5L12 17.2 6.2 20.5l1.4-6.5L3 9.7 9.2 9z"]],
  "star-fill": [["path", { d: "M12 3l2.8 6 6.2.7-4.6 4.3 1.4 6.5L12 17.2 6.2 20.5l1.4-6.5L3 9.7 9.2 9z", fill: "currentColor" }]],
  trash: [["path", "M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"]],
  restore: [["path", ring]],
  history: [["path", ring], ["path", "M12 8v4l3 2"]],
  pencil: [["path", "M4 20l4-1L19.5 7.5a2.1 2.1 0 0 0-3-3L5 16z"], ["path", "M14.5 6.5l3 3"]],
  user: [["circle", { cx: 12, cy: 8, r: 4 }], ["path", "M4 21a8 8 0 0 1 16 0"]],
  globe: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", "M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"]],
  card: [["rect", { x: 3, y: 5, width: 18, height: 14, rx: 2 }], ["path", "M3 10h18M7 15h4"]],
  note: [["path", "M6 3h9l4 4v14H6z"], ["path", "M14 3v5h5M9 13h6M9 17h6"]],
  download: [["path", "M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14"]],
  upload: [["path", "M12 16V5M7.5 9.5L12 5l4.5 4.5M5 20h14"]],
  dice: [["rect", { x: 4, y: 4, width: 16, height: 16, rx: 3 }], ["circle", { cx: 9, cy: 9, r: 1, fill: "currentColor" }], ["circle", { cx: 15, cy: 9, r: 1, fill: "currentColor" }], ["circle", { cx: 9, cy: 15, r: 1, fill: "currentColor" }], ["circle", { cx: 15, cy: 15, r: 1, fill: "currentColor" }]],
  x: [["path", "M6 6l12 12M18 6L6 18"]],
  alert: [["path", "M12 3l10 18H2z"], ["path", "M12 10v5M12 18v.01"]],
  info: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", "M12 11v5M12 8v.01"]],
  clock: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", "M12 7v5l3 2"]],
  phone: [["rect", { x: 7, y: 2, width: 10, height: 20, rx: 2 }], ["path", "M11 18h2"]],
  monitor: [["rect", { x: 3, y: 4, width: 18, height: 12, rx: 2 }], ["path", "M8 20h8M12 16v4"]],
  list: [["path", "M8 6h13M8 12h13M8 18h13M3 6v.01M3 12v.01M3 18v.01"]],
  grid: [["rect", { x: 3, y: 3, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 14, y: 3, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 3, y: 14, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 14, y: 14, width: 7, height: 7, rx: 1.5 }]],
  logout: [["path", "M9 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h4M16 8l4 4-4 4M20 12H9"]],
  command: [["path", "M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z"]],
  chevron: [["path", "M9 6l6 6-6 6"]],
  back: [["path", "M15 6l-6 6 6 6"]],
  tag: [["path", "M3 4h8l10 10-7 7L4 11z"], ["circle", { cx: 8, cy: 8, r: 1.3 }]],
  shield: [["path", shield]],
  "shield-check": [["path", shield], ["path", "M8.5 12l2.5 2.5 4.5-5"]],
  "shield-alert": [["path", shield], ["path", "M12 8v5M12 16v.01"]],
  sliders: [["path", "M4 7h10M18 7h2M4 17h2M10 17h10"], ["circle", { cx: 16, cy: 7, r: 2 }], ["circle", { cx: 8, cy: 17, r: 2 }]],
  sun: [["circle", { cx: 12, cy: 12, r: 4 }], ["path", "M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"]],
  moon: [["path", "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"]],
  folder: [["path", "M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"]],
  caps: [["path", "M12 4l-7 8h4v4h6v-4h4zM9 20h6"]],
  printer: [["path", "M7 9V3h10v6M6 17H4v-6h16v6h-2M7 14h10v7H7z"]],
  layers: [["path", "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5"]],
  refresh: [["path", "M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5"]],
  wifioff: [["path", "M3 3l18 18M8.5 16a5 5 0 0 1 7 0M5 12.5a10 10 0 0 1 4-2.4M19 12.5a10 10 0 0 0-3-2M12 20v.01"]]
};

export function icon(name, size = 18, cls = "") {
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", size); svg.setAttribute("height", size);
  svg.setAttribute("fill", "none"); svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75"); svg.setAttribute("stroke-linecap", "round"); svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true"); svg.setAttribute("focusable", "false");
  if (cls) svg.setAttribute("class", cls);
  for (const [tag, spec] of D[name] || D.info) {
    const el = document.createElementNS(NS, tag);
    const attrs = typeof spec === "string" ? { d: spec } : spec;
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.append(el);
  }
  return svg;
}
export const iconNames = Object.keys(D);
